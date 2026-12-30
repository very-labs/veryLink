#define _POSIX_C_SOURCE 200809L
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE 1
#elif defined(__linux__)
#define _GNU_SOURCE 1
#endif

#include "vlink_local_ipc.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_MSC_VER)
#include <windows.h>
#include <intrin.h>
#else
#include <stdatomic.h>
#endif

#define VLINK_SHM_MAGIC    0x564C534Du
#define VLINK_SHM_VERSION  1u
#define VLINK_IPC_HDR_LEN  6u
#define VLINK_IPC_COALESCE 4096u

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v & 0xffu);
}

static uint32_t get_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

/* Portable acquire/release 32-bit atomic helpers (ReadAcquire/WriteRelease on MSVC avoids write bus lock!) */
static uint32_t load_u32_acq(const uint32_t *p) {
#if defined(_MSC_VER)
    return (uint32_t)ReadAcquire((volatile LONG *)p);
#else
    return atomic_load_explicit((const _Atomic uint32_t *)p, memory_order_acquire);
#endif
}

static void store_u32_rel(uint32_t *p, uint32_t v) {
#if defined(_MSC_VER)
    WriteRelease((volatile LONG *)p, (LONG)v);
#else
    atomic_store_explicit((_Atomic uint32_t *)p, v, memory_order_release);
#endif
}

/* ============================================================================
 * Tier 2: Pure Lock-Free SPSC Shared-Memory Ring (macOS / Linux / Windows)
 * ============================================================================ */

static int is_pow2_u32(uint32_t v) {
    return v >= 4096u && (v & (v - 1u)) == 0u;
}

static int valid_shm_name(const char *s) {
    if (!s || !*s) return 0;
    size_t n = 0;
    for (; s[n]; ++n) {
        unsigned char c = (unsigned char)s[n];
        if (n >= 28u) return 0; /* Keep <= 30 bytes with leading '/' for macOS PSHMNAMLEN (31) */
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '_'))
            return 0;
    }
    return n > 0;
}

size_t vlink_shm_ring_required_bytes(uint32_t capacity_pow2) {
    if (!is_pow2_u32(capacity_pow2)) return 0;
    return sizeof(vlink_shm_ring_hdr) + (size_t)capacity_pow2;
}

int vlink_shm_ring_init(vlink_shm_ring *ring, void *backing, size_t bytes, uint32_t capacity_pow2) {
    if (!ring || !backing || !is_pow2_u32(capacity_pow2)) return -1;
    size_t req = vlink_shm_ring_required_bytes(capacity_pow2);
    if (!req || bytes < req || ((uintptr_t)backing % 4u) != 0u) return -1;
    vlink_shm_ring_hdr *h = (vlink_shm_ring_hdr *)backing;
    memset(h, 0, sizeof *h);
    h->version = VLINK_SHM_VERSION;
    h->capacity = capacity_pow2;
    h->mask = capacity_pow2 - 1u;
    /* Publish magic LAST with release semantics so attach's acquire load sees initialized header */
    store_u32_rel(&h->magic, VLINK_SHM_MAGIC);
    ring->hdr = h;
    ring->data = (uint8_t *)backing + sizeof(vlink_shm_ring_hdr);
    ring->capacity = capacity_pow2;
    ring->mask = capacity_pow2 - 1u;
    ring->total_bytes = req;
    return 0;
}

int vlink_shm_ring_attach(vlink_shm_ring *ring, void *backing, size_t bytes) {
    if (!ring || !backing || bytes < sizeof(vlink_shm_ring_hdr) + 4096u ||
        ((uintptr_t)backing % 4u) != 0u) return -1;
    vlink_shm_ring_hdr *h = (vlink_shm_ring_hdr *)backing;
    if (load_u32_acq(&h->magic) != VLINK_SHM_MAGIC) return -1;
    uint32_t ver = h->version;
    uint32_t cap = h->capacity;
    uint32_t msk = h->mask;
    if (ver != VLINK_SHM_VERSION || !is_pow2_u32(cap) || msk != cap - 1u) return -1;
    size_t req = sizeof(vlink_shm_ring_hdr) + (size_t)cap;
    if (bytes < req) return -1;
    ring->hdr = h;
    ring->data = (uint8_t *)backing + sizeof(vlink_shm_ring_hdr);
    /* Cache validated geometry privately so a peer modifying SHM header cannot cause OOB access */
    ring->capacity = cap;
    ring->mask = msk;
    ring->total_bytes = req;
    return 0;
}

uint32_t vlink_shm_ring_readable(const vlink_shm_ring *ring) {
    if (!ring || !ring->hdr) return 0;
    uint32_t w = load_u32_acq(&ring->hdr->write_pos);
    uint32_t r = load_u32_acq(&ring->hdr->read_pos);
    uint32_t used = w - r;
    return used <= ring->capacity ? used : 0u;
}

uint32_t vlink_shm_ring_writable(const vlink_shm_ring *ring) {
    if (!ring || !ring->hdr) return 0;
    uint32_t w = load_u32_acq(&ring->hdr->write_pos);
    uint32_t r = load_u32_acq(&ring->hdr->read_pos);
    uint32_t used = w - r;
    return used <= ring->capacity ? (ring->capacity - used) : 0u;
}

static void ring_copy_in(vlink_shm_ring *ring, uint32_t pos, const uint8_t *src, uint32_t n) {
    uint32_t cap = ring->capacity;
    uint32_t idx = pos & ring->mask;
    uint32_t first = cap - idx;
    if (first > n) first = n;
    memcpy(ring->data + idx, src, first);
    if (n > first) memcpy(ring->data, src + first, n - first);
}

static void ring_copy_out(const vlink_shm_ring *ring, uint32_t pos, uint8_t *dst, uint32_t n) {
    uint32_t cap = ring->capacity;
    uint32_t idx = pos & ring->mask;
    uint32_t first = cap - idx;
    if (first > n) first = n;
    memcpy(dst, ring->data + idx, first);
    if (n > first) memcpy(dst + first, ring->data, n - first);
}

int vlink_shm_ring_push(vlink_shm_ring *ring, uint8_t lane, uint8_t msg_type,
                        const void *payload, uint32_t len) {
    if (!ring || !ring->hdr || (len > 0 && !payload) || len > VLINK_IPC_MAX_FRAME) return -1;
    uint32_t cap = ring->capacity;
    uint32_t need = VLINK_IPC_HDR_LEN + len;
    if (need > cap) return -1;

    uint32_t w = load_u32_acq(&ring->hdr->write_pos);
    uint32_t r = load_u32_acq(&ring->hdr->read_pos);
    uint32_t used = w - r;
    if (used > cap) return -1;
    if (used > cap - need) return 0; /* Full */

    uint8_t hdr[VLINK_IPC_HDR_LEN];
    hdr[0] = lane;
    hdr[1] = msg_type;
    put_be32(hdr + 2, len);
    ring_copy_in(ring, w, hdr, VLINK_IPC_HDR_LEN);
    if (len > 0) ring_copy_in(ring, w + VLINK_IPC_HDR_LEN, (const uint8_t *)payload, len);
    store_u32_rel(&ring->hdr->write_pos, w + need);
    return 1;
}

int vlink_shm_ring_pop(vlink_shm_ring *ring, uint8_t *out_lane, uint8_t *out_msg_type,
                       void *buf, uint32_t cap, uint32_t *out_len) {
    if (!ring || !ring->hdr || !out_len || (cap > 0 && !buf)) return -1;
    uint32_t rcap = ring->capacity;
    uint32_t w = load_u32_acq(&ring->hdr->write_pos);
    uint32_t r = load_u32_acq(&ring->hdr->read_pos);
    uint32_t avail = w - r;
    if (avail > rcap) return -1; /* Corrupt ring indices */
    if (avail < VLINK_IPC_HDR_LEN) return 0; /* Empty */

    uint8_t hdr[VLINK_IPC_HDR_LEN];
    ring_copy_out(ring, r, hdr, VLINK_IPC_HDR_LEN);
    uint32_t len = get_be32(hdr + 2);
    *out_len = len;
    if (len > VLINK_IPC_MAX_FRAME || len > rcap - VLINK_IPC_HDR_LEN ||
        len > cap || len > avail - VLINK_IPC_HDR_LEN) return -1;
    if (len > 0) ring_copy_out(ring, r + VLINK_IPC_HDR_LEN, (uint8_t *)buf, len);
    store_u32_rel(&ring->hdr->read_pos, r + VLINK_IPC_HDR_LEN + len);
    if (out_lane) *out_lane = hdr[0];
    if (out_msg_type) *out_msg_type = hdr[1];
    return 1;
}

/* ============================================================================
 * Tier 1 + SHM Region: OS Implementations (POSIX UDS+shm / Win32 Pipe+FileMapping)
 * ============================================================================ */

#if !defined(_WIN32)
#include "lease.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#if defined(__APPLE__)
#include <libproc.h>
#endif

struct vlink_ipc_server {
    int fd;
    int wake_r;
    int wake_w;
    int lock_fd;
    uint32_t flags;
    char path[sizeof(((struct sockaddr_un *)0)->sun_path)];
};

struct vlink_ipc_conn {
    int fd;
    uint32_t unusable; /* 0: live, 1: failed, 2: leased to app IPC */
    uint32_t legacy;
    uint32_t quantum;
    vlink_ipc_peer_cred cred;
};

struct vlink_shm_region {
    void *base;
    size_t size;
    int owner;
    char shm_name[32];
};

int vlink_shm_region_create(const char *name, uint32_t capacity_pow2, uint32_t flags,
                            vlink_shm_region **out_reg, vlink_shm_ring *out_ring) {
    (void)flags;
    if (!valid_shm_name(name) || !out_reg || !out_ring) return -1;
    *out_reg = NULL;
    size_t sz = vlink_shm_ring_required_bytes(capacity_pow2);
    if (!sz) return -1;
    char sname[32];
    snprintf(sname, sizeof sname, "/%s", name);
    /* Preserve O_EXCL mutual exclusion: never blindly unlink another active owner's live SHM! */
    int fd = shm_open(sname, O_RDWR | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return -1;
    if (ftruncate(fd, (off_t)sz) != 0) {
        close(fd);
        (void)shm_unlink(sname);
        return -1;
    }
    void *base = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (base == MAP_FAILED) {
        (void)shm_unlink(sname);
        return -1;
    }
    if (vlink_shm_ring_init(out_ring, base, sz, capacity_pow2) != 0) {
        munmap(base, sz);
        (void)shm_unlink(sname);
        memset(out_ring, 0, sizeof *out_ring);
        return -1;
    }
    vlink_shm_region *reg = (vlink_shm_region *)calloc(1, sizeof *reg);
    if (!reg) {
        munmap(base, sz);
        (void)shm_unlink(sname);
        memset(out_ring, 0, sizeof *out_ring);
        return -1;
    }
    reg->base = base;
    reg->size = sz;
    reg->owner = 1;
    strcpy(reg->shm_name, sname);
    *out_reg = reg;
    return 0;
}

int vlink_shm_region_attach(const char *name, uint32_t capacity_pow2,
                            vlink_shm_region **out_reg, vlink_shm_ring *out_ring) {
    if (!valid_shm_name(name) || !out_reg || !out_ring) return -1;
    *out_reg = NULL;
    size_t sz = vlink_shm_ring_required_bytes(capacity_pow2);
    if (!sz) return -1;
    char sname[32];
    snprintf(sname, sizeof sname, "/%s", name);
    int fd = shm_open(sname, O_RDWR, 0);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_uid != geteuid() || (size_t)st.st_size < sz) {
        close(fd);
        return -1;
    }
    void *base = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (base == MAP_FAILED) return -1;
    if (vlink_shm_ring_attach(out_ring, base, sz) != 0) {
        munmap(base, sz);
        return -1;
    }
    vlink_shm_region *reg = (vlink_shm_region *)calloc(1, sizeof *reg);
    if (!reg) { munmap(base, sz); return -1; }
    reg->base = base;
    reg->size = sz;
    reg->owner = 0;
    strcpy(reg->shm_name, sname);
    *out_reg = reg;
    return 0;
}

void vlink_shm_region_close(vlink_shm_region *reg) {
    if (!reg) return;
    if (reg->base && reg->size) munmap(reg->base, reg->size);
    if (reg->owner && reg->shm_name[0]) (void)shm_unlink(reg->shm_name);
    free(reg);
}

static uint64_t ipc_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static void configure_fd(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    int fdfl = fcntl(fd, F_GETFD, 0);
    if (fdfl >= 0) (void)fcntl(fd, F_SETFD, fdfl | FD_CLOEXEC);
#ifdef SO_NOSIGPIPE
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#endif
}

static int verify_peer_cred_posix(int fd, uint32_t flags, vlink_ipc_peer_cred *out) {
    memset(out, 0, sizeof *out);
#if defined(__APPLE__)
    uid_t euid = (uid_t)-1;
    gid_t egid = (gid_t)-1;
    if (getpeereid(fd, &euid, &egid) != 0) return -1;
    pid_t pid = 0;
    socklen_t plen = sizeof pid;
#ifdef LOCAL_PEERPID
    (void)getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &plen);
#endif
    out->uid = (uint32_t)euid;
    out->gid = (uint32_t)egid;
    out->pid = pid > 0 ? (uint32_t)pid : 0u;
    (void)flags;
    /* POSIX local IPC always enforces same-UID kernel verification (never disabled by Win flags). */
    if (euid != geteuid()) return -1;
    out->verified = 1;
    return 0;
#elif defined(__linux__)
    struct ucred uc;
    socklen_t ulen = sizeof uc;
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &uc, &ulen) != 0 ||
        ulen != sizeof uc || uc.uid == (uid_t)-1) return -1;
    out->pid = uc.pid > 0 ? (uint32_t)uc.pid : 0u;
    out->uid = (uint32_t)uc.uid;
    out->gid = (uint32_t)uc.gid;
    (void)flags;
    if (uc.uid != geteuid()) return -1;
    out->verified = 1;
    return 0;
#else
    (void)fd; (void)flags;
    return -1;
#endif
}

int vlink_ipc_listen(const char *endpoint, uint32_t flags, vlink_ipc_server **out_srv) {
    if (!endpoint || !*endpoint || !out_srv) return -1;
    *out_srv = NULL;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof sa);
    size_t elen = strlen(endpoint);
    if (elen >= sizeof sa.sun_path) return -1;

    int lock_fd = -1;
    if (flags & VLINK_IPC_EXCLUSIVE_FIRST_INSTANCE) {
        char lock_path[sizeof sa.sun_path + 8u];
        snprintf(lock_path, sizeof lock_path, "%s.lock", endpoint);
        /* O_NOFOLLOW + fstat(S_ISREG && uid==euid) prevents /tmp symlink attacks; never unlink lockfile */
        lock_fd = open(lock_path, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (lock_fd < 0) return -1;
        struct stat lst;
        if (fstat(lock_fd, &lst) != 0 || !S_ISREG(lst.st_mode) || lst.st_uid != geteuid() ||
            flock(lock_fd, LOCK_EX | LOCK_NB) != 0) {
            close(lock_fd);
            return -1;
        }
    }

    int wpipe[2] = {-1, -1};
    if (pipe(wpipe) != 0) {
        if (lock_fd >= 0) close(lock_fd);
        return -1;
    }
    configure_fd(wpipe[0]);
    configure_fd(wpipe[1]);

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        close(wpipe[0]); close(wpipe[1]);
        if (lock_fd >= 0) close(lock_fd);
        return -1;
    }
    configure_fd(fd);

    struct stat st;
    if (lstat(endpoint, &st) == 0) {
        if (!S_ISSOCK(st.st_mode) || st.st_uid != geteuid()) {
            close(fd); close(wpipe[0]); close(wpipe[1]);
            if (lock_fd >= 0) close(lock_fd);
            return -1;
        }
        (void)unlink(endpoint);
    }

    sa.sun_family = AF_UNIX;
    memcpy(sa.sun_path, endpoint, elen + 1u);
    mode_t old_um = umask(0177);
    int brc = bind(fd, (struct sockaddr *)&sa, sizeof sa);
    (void)umask(old_um);
    if (brc != 0) {
        close(fd); close(wpipe[0]); close(wpipe[1]);
        if (lock_fd >= 0) close(lock_fd);
        return -1;
    }
    if (chmod(endpoint, 0600) != 0 || listen(fd, 16) != 0) {
        close(fd); (void)unlink(endpoint);
        close(wpipe[0]); close(wpipe[1]);
        if (lock_fd >= 0) close(lock_fd);
        return -1;
    }

    vlink_ipc_server *srv = (vlink_ipc_server *)calloc(1, sizeof *srv);
    if (!srv) {
        close(fd); (void)unlink(endpoint);
        close(wpipe[0]); close(wpipe[1]);
        if (lock_fd >= 0) close(lock_fd);
        return -1;
    }
    srv->fd = fd;
    srv->wake_r = wpipe[0];
    srv->wake_w = wpipe[1];
    srv->lock_fd = lock_fd;
    srv->flags = flags ? flags : VLINK_IPC_SAME_UID_ONLY;
    memcpy(srv->path, endpoint, elen + 1u);
    *out_srv = srv;
    return 0;
}

void vlink_ipc_server_wake(vlink_ipc_server *srv) {
    if (!srv || srv->wake_w < 0) return;
    uint8_t b = 1;
    ssize_t n = write(srv->wake_w, &b, 1);
    (void)n;
}

static void drain_wake_pipe(int fd) {
    if (fd < 0) return;
    uint8_t drain[32];
    for (;;) {
        ssize_t n = read(fd, drain, sizeof drain);
        if (n > 0) continue;
        if (n < 0 && errno == EINTR) continue;
        break;
    }
}

int vlink_ipc_accept(vlink_ipc_server *srv, int timeout_ms, vlink_ipc_conn **out_conn) {
    if (!srv || srv->fd < 0 || !out_conn) return -1;
    *out_conn = NULL;
    if (timeout_ms <= 0) {
        drain_wake_pipe(srv->wake_r);
    } else {
        struct pollfd pfds[2] = {
            {.fd = srv->fd, .events = POLLIN},
            {.fd = srv->wake_r, .events = POLLIN}
        };
        int pr = poll(pfds, (srv->wake_r >= 0) ? 2 : 1, timeout_ms);
        if (pr == 0) return 0;
        if (pr < 0) return (errno == EINTR) ? 0 : -1;
        if (srv->wake_r >= 0 && (pfds[1].revents & POLLIN)) {
            drain_wake_pipe(srv->wake_r);
            if (!(pfds[0].revents & POLLIN)) return 0; /* Woken cleanly for shutdown/reload! */
        }
    }
    int cfd = accept(srv->fd, NULL, NULL);
    if (cfd < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return 0;
        return -1;
    }
    configure_fd(cfd);
    vlink_ipc_peer_cred cred;
    if (verify_peer_cred_posix(cfd, srv->flags, &cred) != 0) {
        close(cfd);
        return -1;
    }
    vlink_ipc_conn *c = (vlink_ipc_conn *)calloc(1, sizeof *c);
    if (!c) { close(cfd); return -1; }
    c->fd = cfd;
    c->cred = cred;
    *out_conn = c;
    return 1;
}

int vlink_ipc_server_fd(const vlink_ipc_server *srv) { return srv ? srv->fd : -1; }
void vlink_ipc_server_close(vlink_ipc_server *srv) {
    if (!srv) return;
    /* Caller must wake & join any accept thread BEFORE calling close (documented in header). */
    if (srv->fd >= 0) close(srv->fd);
    if (srv->wake_r >= 0) close(srv->wake_r);
    if (srv->wake_w >= 0) close(srv->wake_w);
    if (srv->path[0]) (void)unlink(srv->path);
    if (srv->lock_fd >= 0) close(srv->lock_fd);
    free(srv);
}

int vlink_ipc_connect(const char *endpoint, uint32_t flags, int timeout_ms, vlink_ipc_conn **out_conn) {
    if (!endpoint || !*endpoint || !out_conn) return -1;
    *out_conn = NULL;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof sa);
    if (strlen(endpoint) >= sizeof sa.sun_path) return -1;

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    configure_fd(fd);

    sa.sun_family = AF_UNIX;
    memcpy(sa.sun_path, endpoint, strlen(endpoint) + 1u);
    int rc = connect(fd, (struct sockaddr *)&sa, sizeof sa);
    if (rc < 0) {
        if (timeout_ms <= 0 || (errno != EINPROGRESS && errno != EAGAIN)) { close(fd); return -1; }
        struct pollfd pfd = {.fd = fd, .events = POLLOUT};
        int pr = poll(&pfd, 1, timeout_ms);
        int so_err = 0;
        socklen_t sl = sizeof so_err;
        if (pr != 1 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &sl) != 0 || so_err != 0) {
            close(fd);
            return -1;
        }
    }

    uint32_t eff_flags = flags ? flags : VLINK_IPC_SAME_UID_ONLY;
    vlink_ipc_peer_cred cred;
    if (verify_peer_cred_posix(fd, eff_flags, &cred) != 0) { close(fd); return -1; }
    vlink_ipc_conn *c = (vlink_ipc_conn *)calloc(1, sizeof *c);
    if (!c) { close(fd); return -1; }
    c->fd = fd;
    c->cred = cred;
    *out_conn = c;
    return 0;
}

int vlink_ipc_peer_credentials(const vlink_ipc_conn *conn, vlink_ipc_peer_cred *out_cred) {
    if (!conn || !out_cred) return -1;
    *out_cred = conn->cred;
    return 0;
}

int vlink_ipc_peer_image_path(const vlink_ipc_conn *conn, char *buf, size_t cap) {
    if (!conn || !buf || cap < 2 || !conn->cred.verified || conn->cred.pid == 0) return -1;
    buf[0] = '\0';
#if defined(__APPLE__)
    char tmp[PROC_PIDPATHINFO_MAXSIZE];
    int n = proc_pidpath((int)conn->cred.pid, tmp, (uint32_t)sizeof tmp);
    if (n <= 0 || (size_t)n >= cap) return -1;
    memcpy(buf, tmp, (size_t)n);
    buf[n] = '\0';
    return 0;
#elif defined(__linux__)
    char proc_link[64];
    snprintf(proc_link, sizeof proc_link, "/proc/%u/exe", conn->cred.pid);
    /* Pass full `cap` so `(size_t)n >= cap` accurately detects truncation instead of silently clipping! */
    ssize_t n = readlink(proc_link, buf, cap);
    if (n <= 0 || (size_t)n >= cap) {
        buf[0] = '\0';
        return -1;
    }
    buf[n] = '\0';
    return 0;
#else
    return -1;
#endif
}

int vlink_ipc_poll_disconnect(const vlink_ipc_conn *conn, int timeout_ms) {
    if (!conn || conn->fd < 0) return -1;
    struct pollfd pfd = {.fd = conn->fd, .events = POLLIN};
    int pr = poll(&pfd, 1, timeout_ms < 0 ? 0 : timeout_ms);
    if (pr == 0) return 0;
    if (pr < 0) return (errno == EINTR) ? 0 : -1;
    if (pfd.revents & POLLNVAL) return -1;
    uint8_t peek = 0;
    ssize_t n;
    do {
        n = recv(conn->fd, &peek, 1, MSG_PEEK | MSG_DONTWAIT);
    } while (n < 0 && errno == EINTR);
    if (n > 0) return 2;  /* Readable data pending (not consumed) */
    if (n == 0) return 1; /* Peer EOF / disconnected */
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
        return (pfd.revents & (POLLHUP | POLLERR)) ? 1 : 0;
    }
    if (errno == ECONNRESET || errno == EPIPE || errno == ENOTCONN) return 1;
    return -1;
}

int vlink_ipc_conn_fd(const vlink_ipc_conn *conn) { return conn ? conn->fd : -1; }

uint32_t vl_ipc_quantum(const vlink_ipc_conn *conn) {
    return conn->quantum ? conn->quantum : 65536u;
}

int vlink_ipc_configure(vlink_ipc_conn *conn, vlink_ipc_profile profile, vlink_ipc_tuning *out) {
    if (!conn || !out || !conn->cred.verified || (unsigned)profile > VLINK_IPC_PROFILE_BULK ||
        conn->quantum || load_u32_acq(&conn->legacy) || load_u32_acq(&conn->unusable)) return -1;
    int request = profile == VLINK_IPC_PROFILE_MIXED || profile == VLINK_IPC_PROFILE_BULK ? 131072 : 0;
    uint32_t chunk = profile == VLINK_IPC_PROFILE_INTERACTIVE ? 4096u :
                     profile == VLINK_IPC_PROFILE_MIXED ? 16384u : 65536u;
    if (request) {
        (void)setsockopt(conn->fd, SOL_SOCKET, SO_SNDBUF, &request, sizeof request);
        (void)setsockopt(conn->fd, SOL_SOCKET, SO_RCVBUF, &request, sizeof request);
    }
    int snd, rcv;
    socklen_t size = sizeof snd;
    if (getsockopt(conn->fd, SOL_SOCKET, SO_SNDBUF, &snd, &size) || size != sizeof snd || snd <= 0)
        return -1;
    size = sizeof rcv;
    if (getsockopt(conn->fd, SOL_SOCKET, SO_RCVBUF, &rcv, &size) || size != sizeof rcv || rcv <= 0)
        return -1;
    conn->quantum = chunk;
    out->requested_bytes = (uint32_t)request;
    out->send_bytes = (uint32_t)snd;
    out->receive_bytes = (uint32_t)rcv;
    out->chunk_bytes = chunk;
    return 0;
}

int vl_ipc_use_legacy(vlink_ipc_conn *conn) {
    if (!conn || conn->fd < 0 || load_u32_acq(&conn->unusable)) return -1;
    if (!load_u32_acq(&conn->legacy)) store_u32_rel(&conn->legacy, 1);
    return 0;
}

int vl_ipc_claim(vlink_ipc_conn *conn) {
    if (!conn || conn->fd < 0 || !conn->cred.verified || load_u32_acq(&conn->unusable) ||
        load_u32_acq(&conn->legacy)) return -1;
    store_u32_rel(&conn->unusable, 2);
    return 0;
}

void vl_ipc_release(vlink_ipc_conn *conn) {
    if (conn->fd >= 0) close(conn->fd);
    free(conn);
}

void vlink_ipc_conn_close(vlink_ipc_conn *conn) {
    if (conn && load_u32_acq(&conn->unusable) != 2) vl_ipc_release(conn);
}

static int write_all_bounded(int fd, const uint8_t *buf, size_t len, uint64_t deadline) {
    size_t off = 0;
    while (off < len) {
#ifdef MSG_NOSIGNAL
        ssize_t n = send(fd, buf + off, len - off, MSG_NOSIGNAL);
#else
        ssize_t n = send(fd, buf + off, len - off, 0);
#endif
        if (n > 0) { off += (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue; /* Always retry interrupted syscall immediately */
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            uint64_t now = ipc_now_ms();
            if (now >= deadline) return (off == 0) ? -2 : -1;
            struct pollfd pfd = {.fd = fd, .events = POLLOUT};
            int pr = poll(&pfd, 1, (int)(deadline - now));
            if (pr == 0) return (off == 0) ? -2 : -1;
            if (pr < 0 && errno != EINTR) return -1;
            continue;
        }
        return -1;
    }
    return 0;
}

static int read_exact_bounded(int fd, uint8_t *buf, size_t len, uint64_t deadline) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = recv(fd, buf + off, len - off, 0);
        if (n > 0) { off += (size_t)n; continue; }
        if (n == 0) return -1;
        if (errno == EINTR) continue; /* Always retry interrupted syscall immediately */
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            uint64_t now = ipc_now_ms();
            if (now >= deadline) return (off == 0) ? 0 : -1;
            struct pollfd pfd = {.fd = fd, .events = POLLIN};
            int pr = poll(&pfd, 1, (int)(deadline - now));
            if (pr == 0) return (off == 0) ? 0 : -1;
            if (pr < 0 && errno != EINTR) return -1;
            continue;
        }
        return -1;
    }
    return 1;
}

static int frame_result(vlink_ipc_conn *conn, int rc) {
    if (rc == -1) store_u32_rel(&conn->unusable, 1);
    return rc;
}

int vlink_ipc_send_frame(vlink_ipc_conn *conn, uint8_t lane, uint8_t msg_type,
                         const void *payload, uint32_t len, int timeout_ms) {
    if ((len > 0 && !payload) || len > VLINK_IPC_MAX_FRAME || vl_ipc_use_legacy(conn)) return -1;
    uint64_t deadline = ipc_now_ms() + (timeout_ms > 0 ? (uint64_t)timeout_ms : 0ULL);
    /* Coalesce small frames (<= 4 KiB) into ONE single send() syscall for minimum RTT (~5-10 us)! */
    if (len <= VLINK_IPC_COALESCE) {
        uint8_t pkt[VLINK_IPC_HDR_LEN + VLINK_IPC_COALESCE];
        pkt[0] = lane;
        pkt[1] = msg_type;
        put_be32(pkt + 2, len);
        if (len > 0) memcpy(pkt + VLINK_IPC_HDR_LEN, payload, len);
        return frame_result(conn, write_all_bounded(conn->fd, pkt, VLINK_IPC_HDR_LEN + (size_t)len, deadline));
    }
    uint8_t hdr[VLINK_IPC_HDR_LEN];
    hdr[0] = lane;
    hdr[1] = msg_type;
    put_be32(hdr + 2, len);
    int rc = write_all_bounded(conn->fd, hdr, sizeof hdr, deadline);
    if (rc != 0) return frame_result(conn, rc);
    return frame_result(conn, write_all_bounded(conn->fd, (const uint8_t *)payload, len, deadline) == 0 ? 0 : -1);
}

int vlink_ipc_recv_frame(vlink_ipc_conn *conn, uint8_t *out_lane, uint8_t *out_msg_type,
                         void *buf, uint32_t cap, uint32_t *out_len, int timeout_ms) {
    if (!out_len || (cap > 0 && !buf) || vl_ipc_use_legacy(conn)) return -1;
    uint64_t deadline = ipc_now_ms() + (timeout_ms > 0 ? (uint64_t)timeout_ms : 0ULL);
    uint8_t hdr[VLINK_IPC_HDR_LEN];
    int rc = read_exact_bounded(conn->fd, hdr, sizeof hdr, deadline);
    if (rc <= 0) return frame_result(conn, rc);
    uint32_t len = get_be32(hdr + 2);
    if (len > VLINK_IPC_MAX_FRAME || len > cap) return frame_result(conn, -1);
    if (len > 0 && read_exact_bounded(conn->fd, (uint8_t *)buf, len, deadline) != 1) return frame_result(conn, -1);
    if (out_lane) *out_lane = hdr[0];
    if (out_msg_type) *out_msg_type = hdr[1];
    *out_len = len;
    return 1;
}

#else /* _WIN32: Named Pipe + FileMapping with CancelIoEx sync wait, LPAC SDDL, cached events */
#include <windows.h>
#include <sddl.h>

struct vlink_ipc_server {
    char pipe_name[260];
    uint32_t flags;
    HANDLE pending;
    HANDLE accept_ev;
    HANDLE wake_ev;
};

struct vlink_ipc_conn {
    HANDLE h;
    uint32_t unusable;
    HANDLE read_ev;
    HANDLE write_ev;
    HANDLE peer_proc; /* Pinned OpenProcess handle at accept/connect time to eliminate PID-reuse TOCTOU */
    vlink_ipc_peer_cred cred;
};

struct vlink_shm_region {
    HANDLE map_h;
    void *base;
    size_t size;
};

static const char *ipc_sddl_for_flags(uint32_t flags) {
    /* Include both AC (ALL APPLICATION PACKAGES) and S-1-15-2-2 (LPAC: Edge/Chrome IME sandboxes) */
    return (flags & VLINK_IPC_ALLOW_APPCONTAINER)
        ? "D:(A;;GA;;;SY)(A;;GA;;;OW)(A;;GRGW;;;AC)(A;;GRGW;;;S-1-15-2-2)S:(ML;;NW;;;LW)"
        : "D:(A;;GA;;;SY)(A;;GA;;;OW)";
}

int vlink_shm_region_create(const char *name, uint32_t capacity_pow2, uint32_t flags,
                            vlink_shm_region **out_reg, vlink_shm_ring *out_ring) {
    if (!valid_shm_name(name) || !out_reg || !out_ring) return -1;
    *out_reg = NULL;
    size_t sz = vlink_shm_ring_required_bytes(capacity_pow2);
    if (!sz) return -1;
    char mname[48];
    snprintf(mname, sizeof mname, "Local\\%s", name);
    SECURITY_ATTRIBUTES sa;
    memset(&sa, 0, sizeof sa);
    sa.nLength = sizeof sa;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(ipc_sddl_for_flags(flags), SDDL_REVISION_1, &sa.lpSecurityDescriptor, NULL))
        return -1;
    HANDLE mh = CreateFileMappingA(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE,
                                   (DWORD)((uint64_t)sz >> 32), (DWORD)(sz & 0xffffffffu), mname);
    DWORD create_err = GetLastError();
    LocalFree(sa.lpSecurityDescriptor);
    if (!mh) return -1;
    if (create_err == ERROR_ALREADY_EXISTS) {
        CloseHandle(mh); /* Reject pre-created mapping hijack */
        return -1;
    }
    void *base = MapViewOfFile(mh, FILE_MAP_ALL_ACCESS, 0, 0, sz);
    if (!base) { CloseHandle(mh); return -1; }
    if (vlink_shm_ring_init(out_ring, base, sz, capacity_pow2) != 0) {
        UnmapViewOfFile(base); CloseHandle(mh); return -1;
    }
    vlink_shm_region *reg = (vlink_shm_region *)calloc(1, sizeof *reg);
    if (!reg) { UnmapViewOfFile(base); CloseHandle(mh); return -1; }
    reg->map_h = mh; reg->base = base; reg->size = sz;
    *out_reg = reg;
    return 0;
}

int vlink_shm_region_attach(const char *name, uint32_t capacity_pow2,
                            vlink_shm_region **out_reg, vlink_shm_ring *out_ring) {
    if (!valid_shm_name(name) || !out_reg || !out_ring) return -1;
    *out_reg = NULL;
    size_t sz = vlink_shm_ring_required_bytes(capacity_pow2);
    if (!sz) return -1;
    char mname[48];
    snprintf(mname, sizeof mname, "Local\\%s", name);
    HANDLE mh = OpenFileMappingA(FILE_MAP_READ | FILE_MAP_WRITE, FALSE, mname);
    if (!mh) return -1;
    void *base = MapViewOfFile(mh, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, sz);
    if (!base) { CloseHandle(mh); return -1; }
    if (vlink_shm_ring_attach(out_ring, base, sz) != 0) {
        UnmapViewOfFile(base); CloseHandle(mh);
        memset(out_ring, 0, sizeof *out_ring);
        return -1;
    }
    vlink_shm_region *reg = (vlink_shm_region *)calloc(1, sizeof *reg);
    if (!reg) {
        UnmapViewOfFile(base); CloseHandle(mh);
        memset(out_ring, 0, sizeof *out_ring);
        return -1;
    }
    reg->map_h = mh; reg->base = base; reg->size = sz;
    *out_reg = reg;
    return 0;
}

void vlink_shm_region_close(vlink_shm_region *reg) {
    if (!reg) return;
    if (reg->base) UnmapViewOfFile(reg->base);
    if (reg->map_h) CloseHandle(reg->map_h);
    free(reg);
}

static HANDLE create_pipe_instance(const char *name, uint32_t flags, int first_instance) {
    SECURITY_ATTRIBUTES sa;
    memset(&sa, 0, sizeof sa);
    sa.nLength = sizeof sa;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(ipc_sddl_for_flags(flags), SDDL_REVISION_1, &sa.lpSecurityDescriptor, NULL))
        return INVALID_HANDLE_VALUE;
    DWORD open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED |
                      (first_instance ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0u);
    HANDLE h = CreateNamedPipeA(
        name, open_mode,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_UNLIMITED_INSTANCES, 65536, 65536, 50, &sa);
    LocalFree(sa.lpSecurityDescriptor);
    return h;
}

static vlink_ipc_conn *win_conn_alloc(HANDLE h, uint32_t pid) {
    vlink_ipc_conn *c = (vlink_ipc_conn *)calloc(1, sizeof *c);
    if (!c) { CloseHandle(h); return NULL; }
    c->read_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    c->write_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (!c->read_ev || !c->write_ev) {
        if (c->read_ev) CloseHandle(c->read_ev);
        if (c->write_ev) CloseHandle(c->write_ev);
        CloseHandle(h);
        free(c);
        return NULL;
    }
    c->h = h;
    c->peer_proc = (pid != 0) ? OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)pid) : NULL;
    c->cred.pid = pid;
    c->cred.verified = pid != 0 ? 1 : 0;
    return c;
}

int vlink_ipc_listen(const char *endpoint, uint32_t flags, vlink_ipc_server **out_srv) {
    if (!endpoint || !*endpoint || !out_srv) return -1;
    size_t elen = strlen(endpoint);
    if (elen >= 260) return -1;
    *out_srv = NULL;
    /* Always enforce FILE_FLAG_FIRST_PIPE_INSTANCE on listen (explicitly satisfies EXCLUSIVE_FIRST_INSTANCE) */
    HANDLE h = create_pipe_instance(endpoint, flags, 1);
    if (h == INVALID_HANDLE_VALUE) return -1;
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    /* Auto-reset wake_ev prevents lost-wake races between ResetEvent and concurrent server_wake() */
    HANDLE wev = CreateEventA(NULL, FALSE, FALSE, NULL);
    if (!ev || !wev) {
        if (ev) CloseHandle(ev);
        if (wev) CloseHandle(wev);
        CloseHandle(h);
        return -1;
    }
    vlink_ipc_server *srv = (vlink_ipc_server *)calloc(1, sizeof *srv);
    if (!srv) { CloseHandle(wev); CloseHandle(ev); CloseHandle(h); return -1; }
    memcpy(srv->pipe_name, endpoint, elen + 1u);
    srv->flags = flags;
    srv->pending = h;
    srv->accept_ev = ev;
    srv->wake_ev = wev;
    *out_srv = srv;
    return 0;
}

void vlink_ipc_server_wake(vlink_ipc_server *srv) {
    if (srv && srv->wake_ev) (void)SetEvent(srv->wake_ev);
}

int vlink_ipc_accept(vlink_ipc_server *srv, int timeout_ms, vlink_ipc_conn **out_conn) {
    if (!srv || !out_conn) return -1;
    *out_conn = NULL;
    if (srv->wake_ev && WaitForSingleObject(srv->wake_ev, 0) == WAIT_OBJECT_0) {
        return 0; /* Auto-reset wake_ev consumed cleanly */
    }
    if (srv->pending == INVALID_HANDLE_VALUE) {
        srv->pending = create_pipe_instance(srv->pipe_name, srv->flags, 0);
        if (srv->pending == INVALID_HANDLE_VALUE) return -1;
    }
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    ResetEvent(srv->accept_ev);
    ov.hEvent = srv->accept_ev;
    BOOL ok = ConnectNamedPipe(srv->pending, &ov);
    DWORD err = ok ? ERROR_SUCCESS : GetLastError();
    if (!ok && err == ERROR_IO_PENDING) {
        HANDLE hs[2] = { srv->accept_ev, srv->wake_ev };
        DWORD w = WaitForMultipleObjects(2, hs, FALSE, timeout_ms > 0 ? (DWORD)timeout_ms : 0);
        if (w != WAIT_OBJECT_0) {
            (void)CancelIoEx(srv->pending, &ov);
            DWORD dummy = 0;
            BOOL completed = GetOverlappedResult(srv->pending, &ov, &dummy, TRUE);
            if (w == WAIT_TIMEOUT && completed) {
                /* Client legitimately connected right before CancelIoEx took effect — accept it! */
                err = ERROR_SUCCESS;
            } else {
                if (completed) (void)DisconnectNamedPipe(srv->pending);
                return (w == WAIT_OBJECT_0 + 1 || w == WAIT_TIMEOUT) ? 0 : -1;
            }
        } else {
            DWORD dummy = 0;
            if (!GetOverlappedResult(srv->pending, &ov, &dummy, FALSE)) {
                (void)DisconnectNamedPipe(srv->pending);
                return -1;
            }
            err = ERROR_SUCCESS;
        }
    }
    if (err != ERROR_SUCCESS && err != ERROR_PIPE_CONNECTED) {
        (void)DisconnectNamedPipe(srv->pending);
        return -1;
    }

    HANDLE client_h = srv->pending;
    srv->pending = create_pipe_instance(srv->pipe_name, srv->flags, 0);

    ULONG pid = 0;
    if (!GetNamedPipeClientProcessId(client_h, &pid) || pid == 0) {
        CloseHandle(client_h);
        return -1;
    }
    vlink_ipc_conn *c = win_conn_alloc(client_h, (uint32_t)pid);
    if (!c) return -1;
    *out_conn = c;
    return 1;
}

int vlink_ipc_server_fd(const vlink_ipc_server *srv) { (void)srv; return -1; }
void vlink_ipc_server_close(vlink_ipc_server *srv) {
    if (!srv) return;
    /* Caller must wake & join any accept thread BEFORE calling close (documented in header). */
    if (srv->pending != INVALID_HANDLE_VALUE) CloseHandle(srv->pending);
    if (srv->accept_ev) CloseHandle(srv->accept_ev);
    if (srv->wake_ev) CloseHandle(srv->wake_ev);
    free(srv);
}

int vlink_ipc_connect(const char *endpoint, uint32_t flags, int timeout_ms, vlink_ipc_conn **out_conn) {
    (void)flags;
    if (!endpoint || !out_conn) return -1;
    *out_conn = NULL;
    /* timeout_ms == 0 skips WaitNamedPipeA completely for <1 ms IME non-blocking keystroke safety */
    if (timeout_ms > 0 && !WaitNamedPipeA(endpoint, (DWORD)timeout_ms)) return -1;
    HANDLE h = CreateFileA(endpoint, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                           FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    ULONG pid = 0;
    if (!GetNamedPipeServerProcessId(h, &pid) || pid == 0) {
        CloseHandle(h);
        return -1;
    }
    vlink_ipc_conn *c = win_conn_alloc(h, (uint32_t)pid);
    if (!c) return -1;
    *out_conn = c;
    return 0;
}

int vlink_ipc_peer_credentials(const vlink_ipc_conn *conn, vlink_ipc_peer_cred *out_cred) {
    if (!conn || !out_cred) return -1;
    *out_cred = conn->cred;
    return 0;
}

int vlink_ipc_peer_image_path(const vlink_ipc_conn *conn, char *buf, size_t cap) {
    if (!conn || !buf || cap < 2 || !conn->peer_proc) return -1;
    buf[0] = '\0';
    WCHAR wpath[1024];
    DWORD wlen = (DWORD)(sizeof(wpath) / sizeof(wpath[0]));
    if (!QueryFullProcessImageNameW(conn->peer_proc, 0, wpath, &wlen) || wlen == 0) return -1;
    int need = WideCharToMultiByte(CP_UTF8, 0, wpath, (int)wlen, NULL, 0, NULL, NULL);
    if (need <= 0 || (size_t)need >= cap) return -1;
    int written = WideCharToMultiByte(CP_UTF8, 0, wpath, (int)wlen, buf, need, NULL, NULL);
    if (written <= 0 || (size_t)written >= cap) { buf[0] = '\0'; return -1; }
    buf[written] = '\0';
    return 0;
}

int vlink_ipc_poll_disconnect(const vlink_ipc_conn *conn, int timeout_ms) {
    if (!conn || !conn->h || conn->h == INVALID_HANDLE_VALUE) return -1;
    ULONGLONG deadline = GetTickCount64() + (timeout_ms > 0 ? (ULONGLONG)timeout_ms : 0ULL);
    for (;;) {
        DWORD avail = 0;
        if (!PeekNamedPipe(conn->h, NULL, 0, NULL, &avail, NULL)) {
            DWORD e = GetLastError();
            return (e == ERROR_BROKEN_PIPE || e == ERROR_PIPE_NOT_CONNECTED || e == ERROR_NO_DATA) ? 1 : -1;
        }
        if (avail > 0) return 2;
        ULONGLONG now = GetTickCount64();
        if (now >= deadline) return 0;
        DWORD slice = (DWORD)(deadline - now);
        if (slice > 5u) slice = 5u;
        Sleep(slice);
    }
}

int vlink_ipc_conn_fd(const vlink_ipc_conn *conn) { (void)conn; return -1; }
int vlink_ipc_configure(vlink_ipc_conn *conn, vlink_ipc_profile profile, vlink_ipc_tuning *out) {
    (void)conn; (void)profile; (void)out;
    return -1;
}
void vlink_ipc_conn_close(vlink_ipc_conn *conn) {
    if (!conn) return;
    if (conn->h != INVALID_HANDLE_VALUE) CloseHandle(conn->h);
    if (conn->peer_proc) CloseHandle(conn->peer_proc);
    if (conn->read_ev) CloseHandle(conn->read_ev);
    if (conn->write_ev) CloseHandle(conn->write_ev);
    free(conn);
}

static int win_io_exact(HANDLE h, HANDLE ev, void *buf, DWORD len, int is_write, ULONGLONG deadline) {
    DWORD off = 0;
    while (off < len) {
        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        ResetEvent(ev);
        ov.hEvent = ev;
        DWORD done = 0;
        BOOL ok = is_write
            ? WriteFile(h, (const uint8_t *)buf + off, len - off, &done, &ov)
            : ReadFile(h, (uint8_t *)buf + off, len - off, &done, &ov);
        if (!ok) {
            if (GetLastError() != ERROR_IO_PENDING) return -1;
            ULONGLONG now = GetTickCount64();
            DWORD wait_ms = (now < deadline) ? (DWORD)(deadline - now) : 0u;
            DWORD w = WaitForSingleObject(ev, wait_ms);
            if (w != WAIT_OBJECT_0) {
                (void)CancelIoEx(h, &ov);
                DWORD c_done = 0;
                /* If I/O completed right before CancelIoEx took effect, preserve data instead of dropping! */
                if (GetOverlappedResult(h, &ov, &c_done, TRUE) && c_done > 0) {
                    off += c_done;
                    continue;
                }
                return (w == WAIT_TIMEOUT && off == 0) ? 0 : -1;
            }
            if (!GetOverlappedResult(h, &ov, &done, FALSE)) return -1;
        }
        if (done == 0) return -1;
        off += done;
    }
    return 1;
}

static int frame_result(vlink_ipc_conn *conn, int rc) {
    if (rc == -1) store_u32_rel(&conn->unusable, 1);
    return rc;
}

int vlink_ipc_send_frame(vlink_ipc_conn *conn, uint8_t lane, uint8_t msg_type,
                         const void *payload, uint32_t len, int timeout_ms) {
    if (!conn || conn->h == INVALID_HANDLE_VALUE || load_u32_acq(&conn->unusable) ||
        (len > 0 && !payload) || len > VLINK_IPC_MAX_FRAME) return -1;
    ULONGLONG deadline = GetTickCount64() + (timeout_ms > 0 ? (ULONGLONG)timeout_ms : 0ULL);
    if (len <= VLINK_IPC_COALESCE) {
        uint8_t pkt[VLINK_IPC_HDR_LEN + VLINK_IPC_COALESCE];
        pkt[0] = lane; pkt[1] = msg_type; put_be32(pkt + 2, len);
        if (len > 0) memcpy(pkt + VLINK_IPC_HDR_LEN, payload, len);
        int rc = win_io_exact(conn->h, conn->write_ev, pkt, (DWORD)(VLINK_IPC_HDR_LEN + len), 1, deadline);
        return frame_result(conn, rc == 1 ? 0 : (rc == 0 ? -2 : -1));
    }
    uint8_t hdr[VLINK_IPC_HDR_LEN];
    hdr[0] = lane; hdr[1] = msg_type; put_be32(hdr + 2, len);
    int rc = win_io_exact(conn->h, conn->write_ev, hdr, sizeof hdr, 1, deadline);
    if (rc == 0) return -2;
    if (rc < 0) return frame_result(conn, -1);
    return frame_result(conn, win_io_exact(conn->h, conn->write_ev, (void *)payload, (DWORD)len, 1, deadline) == 1 ? 0 : -1);
}

int vlink_ipc_recv_frame(vlink_ipc_conn *conn, uint8_t *out_lane, uint8_t *out_msg_type,
                         void *buf, uint32_t cap, uint32_t *out_len, int timeout_ms) {
    if (!conn || conn->h == INVALID_HANDLE_VALUE || load_u32_acq(&conn->unusable) || !out_len || (cap > 0 && !buf)) return -1;
    ULONGLONG deadline = GetTickCount64() + (timeout_ms > 0 ? (ULONGLONG)timeout_ms : 0ULL);
    uint8_t hdr[VLINK_IPC_HDR_LEN];
    int rc = win_io_exact(conn->h, conn->read_ev, hdr, sizeof hdr, 0, deadline);
    if (rc <= 0) return frame_result(conn, rc);
    uint32_t len = get_be32(hdr + 2);
    if (len > VLINK_IPC_MAX_FRAME || len > cap) return frame_result(conn, -1);
    if (len > 0 && win_io_exact(conn->h, conn->read_ev, buf, (DWORD)len, 0, deadline) != 1) return frame_result(conn, -1);
    if (out_lane) *out_lane = hdr[0];
    if (out_msg_type) *out_msg_type = hdr[1];
    *out_len = len;
    return 1;
}
#endif
