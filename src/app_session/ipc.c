#if defined(__APPLE__)
#define _DARWIN_C_SOURCE 1
#elif defined(__linux__)
#define _GNU_SOURCE 1
#endif
#include "internal.h"
#include <vlink_app_ipc.h>
#include <vlink_ipc_outbox.h>

#if defined(__APPLE__) || defined(__linux__)
#include "local_ipc/lease.h"
#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(__linux__)
#include <sys/random.h>
#endif
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

enum { HEADER = 6, ID_BYTES = 16, SHM_MARK = 0x564c4131 };
/* Reserved application-ring words: the writer opts in before HELLO, sends
 * at most one hint to the reader, and may request a hint on the next pop. */
enum { WAKE_OFFER = 8, WAKE_PENDING = 9, WAKE_SPACE = 10 };
typedef struct ipc_io {
    vlink_ipc_conn *conn;
    int fd;
    char uid[16];
    uint32_t tx_off, quantum;
    /* Unconsumed wire bytes. Normally split between header and payload;
     * while rx_buffered they are contiguous in the slot at tail_at. */
    uint32_t have;
    uint8_t header[HEADER];
    uint16_t tail_at;
    vlink_shm_ring tx, rx;
    uint8_t ids[2 * ID_BYTES];
    int control_pending, wake_fd;
} ipc_io;

/* Only application rings use reserved header words. The host initializes
 * before publishing. IDs detect crossed mappings; they are NOT credentials.
 * Claims are one-shot, even after the last message has been consumed. */
static _Atomic uint32_t *word(uint32_t *p) { return (_Atomic uint32_t *)p; }

static int fresh(const vlink_shm_ring *src, vlink_shm_ring *copy) {
    if (!src || vlink_shm_ring_attach(copy, src->hdr, src->total_bytes) ||
        src->data != copy->data || src->capacity != copy->capacity ||
        src->mask != copy->mask || src->total_bytes != copy->total_bytes) return 0;
    return !atomic_load(word(&copy->hdr->write_pos)) && !atomic_load(word(&copy->hdr->read_pos));
}

static int describe_rings(ipc_io *io, const vlink_shm_ring *tx, const vlink_shm_ring *rx) {
    if (!fresh(tx, &io->tx) || !fresh(rx, &io->rx)) return 0;
    uintptr_t a = (uintptr_t)tx->hdr, b = (uintptr_t)rx->hdr;
    if (a <= b ? b - a < tx->total_bytes : a - b < rx->total_bytes) return 0;
    if (atomic_load(word(&tx->hdr->pad0[0])) != SHM_MARK ||
        atomic_load(word(&rx->hdr->pad0[0])) != SHM_MARK ||
        atomic_load(word(&tx->hdr->pad0[7])) || atomic_load(word(&rx->hdr->pad0[7]))) return 0;
    memcpy(io->ids, &tx->hdr->pad0[3], ID_BYTES);
    memcpy(io->ids + ID_BYTES, &rx->hdr->pad0[3], ID_BYTES);
    return memcmp(io->ids, io->ids + ID_BYTES, ID_BYTES) != 0;
}

static int take_role(uint32_t *slot) {
    uint32_t empty = 0;
    return atomic_compare_exchange_strong(word(slot), &empty, 1);
}

static int claim(ipc_io *io, vlink_ipc_conn *conn) {
    if (!io->tx.hdr) return vl_ipc_claim(conn);
    uint32_t *writer = &io->tx.hdr->pad0[1], *reader = &io->rx.hdr->pad0[2];
    if (!take_role(writer)) return -1;
    if (take_role(reader)) {
        if (!vl_ipc_claim(conn)) return 0;
        atomic_store(word(reader), 0);
    }
    atomic_store(word(writer), 0);
    return -1;
}

static vlink_result io_failure(ssize_t n) {
    if (!n) return VLINK_E_CLOSED;
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return VLINK_E_WOULD_BLOCK;
    return errno == EPIPE || errno == ECONNRESET ? VLINK_E_CLOSED : VLINK_E_IO;
}

/* Both new data and space on the reverse ring use the same doorbell. A
 * publication is already committed: never report WOULD_BLOCK and retry it
 * if the private notification channel fails. A peer that has already closed
 * the binding is handled by the control socket (including a buffered END). */
static vlink_result wake_peer(ipc_io *io) {
    if (atomic_exchange(word(&io->tx.hdr->pad0[WAKE_PENDING]), 1)) return VLINK_OK;
    int flags = MSG_DONTWAIT;
#ifdef MSG_NOSIGNAL
    flags |= MSG_NOSIGNAL;
#endif
    ssize_t n;
    do { n = send(io->wake_fd, "\1", 1, flags); } while (n < 0 && errno == EINTR);
    if (n == 1 || atomic_load(word(&io->tx.hdr->pad0[7]))) return VLINK_OK;
    return VLINK_E_IO;
}

/* Receive before clearing: a peer may have set PENDING but not yet sent.
 * The exchange acquires every coalesced publication before this turn checks
 * both rings. A later publication observes zero and sends a fresh hint. */
static vlink_result take_wake(ipc_io *io) {
    uint8_t hint[2];
    ssize_t n = recv(io->wake_fd, hint, sizeof hint, MSG_DONTWAIT);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return VLINK_OK;
    if (n == 1 && hint[0] == 1 && atomic_exchange(word(&io->rx.hdr->pad0[WAKE_PENDING]), 0))
        return VLINK_OK;
    return atomic_load(word(&io->rx.hdr->pad0[7])) ? VLINK_OK : VLINK_E_IO;
}

static vlink_result ipc_identify(vlink_app_session *s) {
    ipc_io *io = s->io;
    vlink_ipc_peer_cred peer;
    if (vlink_ipc_peer_credentials(io->conn, &peer) || !peer.verified || peer.uid != (uint32_t)geteuid())
        return VLINK_E_IDENTITY;
    if (!s->identified) {
        snprintf(io->uid, sizeof io->uid, "%u", (unsigned)peer.uid);
        s->peer.evidence = VLINK_APP_LOCAL_UID;
        s->peer.local_principal = io->uid;
        s->peer.pid = peer.pid;
    }
    if ((s->status.features & VLINK_APP_SHM) && !s->end_received) {
        uint8_t byte;
        ssize_t n = recv(io->fd, &byte, 1, MSG_DONTWAIT | MSG_PEEK);
        if (n <= 0) {
            vlink_result r = io_failure(n);
            if (r != VLINK_E_WOULD_BLOCK) return r;
        }
        io->control_pending = n > 0;
    }
    return s->ring_wake ? take_wake(io) : VLINK_OK;
}

/* END travels on the control socket, but cannot overtake ring entries. */
static int try_ring(ipc_io *io, uint8_t type, const void *data, uint32_t len) {
    if (type == VL_APP_END) return vlink_shm_ring_writable(&io->tx) == io->tx.capacity;
    return vlink_shm_ring_push(&io->tx, VLINK_IPC_CONTROL, type, data, len);
}

/* At most one control write per round. The queue retains the current
 * payload until both header and body have been accepted. */
static vlink_result ipc_write(vlink_app_session *s, uint8_t type, const void *data, uint32_t len) {
    ipc_io *io = s->io;
    if (type == VL_APP_HELLO && (s->offered & VLINK_APP_SHM)) {
        memcpy(s->hello + len, io->ids, sizeof io->ids);
        len += sizeof io->ids;
    } else if (s->status.features & VLINK_APP_SHM) {
        int rc = try_ring(io, type, data, len);
        if (!rc && s->ring_wake) {
            /* Pair with the consumer's exchange. A pop before registration
             * is visible on retry; one after registration signals us. */
            _Atomic uint32_t *waiting = word(&io->tx.hdr->pad0[WAKE_SPACE]);
            atomic_exchange(waiting, 1);
            rc = try_ring(io, type, data, len);
            if (rc) atomic_store(waiting, 0);
        }
        if (rc <= 0) return rc ? VLINK_E_INTEGRITY : VLINK_E_WOULD_BLOCK;
        if (type == VL_APP_DATA) return s->ring_wake ? wake_peer(io) : VLINK_OK;
    }
    uint8_t header[HEADER] = {VLINK_IPC_CONTROL, type};
    vl_app_put32(header + 2, len);
    struct iovec parts[2];
    unsigned count = 0;
    uint32_t off = io->tx_off, room = io->quantum;
    if (off < HEADER) {
        parts[count++] = (struct iovec){header + off, HEADER - off};
        room -= HEADER - off;
        off = HEADER;
    }
    off -= HEADER;
    if (off < len) {
        uint32_t n = len - off < room ? len - off : room;
        parts[count++] = (struct iovec){(uint8_t *)data + off, n};
    }
    struct msghdr msg = {0};
    msg.msg_iov = parts;
    msg.msg_iovlen = count;
    int flags = MSG_DONTWAIT;
#ifdef MSG_NOSIGNAL
    flags |= MSG_NOSIGNAL;
#endif
    ssize_t written = sendmsg(io->fd, &msg, flags);
    if (written <= 0) return io_failure(written);
    io->tx_off += (uint32_t)written;
    if (io->tx_off < HEADER + len) return VLINK_E_WOULD_BLOCK;
    io->tx_off = 0;
    return VLINK_OK;
}

/* The window after the header must fit a 16-bit slot offset. Larger frames
 * continue at offset zero with the ordinary 32-bit progress counter. */
static ssize_t read_window(ipc_io *io, uint8_t *data, uint32_t limit) {
    uint32_t room = io->quantum - HEADER;
    if (room > UINT16_MAX) room = UINT16_MAX;
    if (room > limit) room = limit;
    struct iovec parts[2] = {{io->header + io->have, HEADER - io->have}, {data, room}};
    struct msghdr msg = {0};
    msg.msg_iov = parts;
    msg.msg_iovlen = 2;
    return recvmsg(io->fd, &msg, MSG_DONTWAIT);
}

static vlink_result ipc_read(vlink_app_session *s, vl_message_slot *slot) {
    ipc_io *io = s->io;
    if (s->status.features & VLINK_APP_SHM) {
        uint8_t lane;
        int rc = vlink_shm_ring_pop(&io->rx, &lane, &slot->type, slot->data, s->status.max_message, &slot->len);
        if (rc < 0 || (rc && (lane != VLINK_IPC_CONTROL || slot->type != VL_APP_DATA)))
            return VLINK_E_INTEGRITY;
        if (rc) {
            if (s->ring_wake && atomic_exchange(word(&io->rx.hdr->pad0[WAKE_SPACE]), 0))
                return wake_peer(io);
            return VLINK_OK;
        }
        if (!io->control_pending) return VLINK_E_WOULD_BLOCK;
    }
    /* read_one only enters with an empty slot. Parse at most one frame,
     * and do not touch the tail again until the application consumes it. */
    uint32_t start = 0;
    if (s->rx_buffered) {
        s->rx_buffered = 0;
        memcpy(io->header, slot->data + io->tail_at, io->have < HEADER ? io->have : HEADER);
        if (io->have >= HEADER) start = io->tail_at + HEADER;
    }
    int combined = 0;
    if (io->have < HEADER) {
        /* Only a driver can schedule bytes no longer visible to poll().
         * HELLO, shared-ring control and standalone reads remain exact. */
        combined = s->access == VL_APP_DRIVING && s->status.state != VLINK_APP_AUTHORIZING &&
                   !(s->status.features & VLINK_APP_SHM);
        ssize_t n = combined ? read_window(io, slot->data, s->status.max_message)
                             : recv(io->fd, io->header + io->have, HEADER - io->have, MSG_DONTWAIT);
        if (n <= 0) return io_failure(n);
        io->have += (uint32_t)n;
        if (io->have < HEADER) return VLINK_E_WOULD_BLOCK;
    }
    uint32_t size = vl_app_get32(io->header + 2);
    uint8_t tag = io->header[1];
    if (io->header[0] != VLINK_IPC_CONTROL || size > slot->cap) return VLINK_E_REJECTED;
    if (s->status.state == VLINK_APP_AUTHORIZING) {
        if (tag != VL_APP_HELLO || size < VL_APP_HELLO_FIXED + 1 || size > VL_APP_HELLO_STORAGE)
            return VLINK_E_REJECTED;
    } else if (!(tag == VL_APP_END && !size) &&
               !(tag == VL_APP_DATA && !(s->status.features & VLINK_APP_SHM) && size <= s->status.max_message)) {
        return VLINK_E_REJECTED;
    }
    uint32_t off = io->have - HEADER;
    if (off < size) {
        /* Keep the original per-turn body budget even when the header used
         * the first six bytes of a full window. Don't probe after a short
         * socket read: the next readable wake will resume the frame. */
        if (combined && io->have < io->quantum) return VLINK_E_WOULD_BLOCK;
        uint32_t room = combined ? io->quantum - off : io->quantum;
        /* Only the last, incomplete payload in a window can need moving. */
        if (start && off) memmove(slot->data, slot->data + start, off);
        start = 0;
        uint32_t chunk = size - off < room ? size - off : room;
        ssize_t n = recv(io->fd, slot->data + off, chunk, MSG_DONTWAIT);
        if (n <= 0) return io_failure(n);
        io->have += (uint32_t)n;
        if (io->have < HEADER + size) return VLINK_E_WOULD_BLOCK;
    }
    io->have -= HEADER + size;
    if (io->have && tag == VL_APP_DATA) {
        io->tail_at = (uint16_t)(start + size);
        s->rx_buffered = 1;
    }
    if (tag == VL_APP_HELLO && (vl_app_get32(slot->data + 5) & VLINK_APP_SHM)) {
        if (size < VL_APP_HELLO_FIXED + 1 + sizeof io->ids) return VLINK_E_REJECTED;
        size -= sizeof io->ids;
        if ((s->offered & VLINK_APP_SHM) &&
            (memcmp(slot->data + size, io->ids + ID_BYTES, ID_BYTES) ||
             memcmp(slot->data + size + ID_BYTES, io->ids, ID_BYTES))) return VLINK_E_INTEGRITY;
        if ((s->offered & VLINK_APP_SHM) && io->wake_fd >= 0)
            s->ring_wake = atomic_load(word(&io->rx.hdr->pad0[WAKE_OFFER])) == 1;
    }
    slot->type = tag;
    slot->len = size;
    s->rx_offset = (uint16_t)start;
    return VLINK_OK;
}

static int ipc_drained(vlink_app_session *s) { return !((ipc_io *)s->io)->tx_off; }

static void ipc_close(vlink_app_session *s) {
    ipc_io *io = s->io;
    if (io->tx.hdr) {
        atomic_store(word(&io->tx.hdr->pad0[7]), 1);
        atomic_store(word(&io->rx.hdr->pad0[7]), 1);
    }
    vl_ipc_release(io->conn);
    free(io);
}

static const vl_app_ops ipc_ops = {
    .identify = ipc_identify, .write = ipc_write, .read = ipc_read, .drained = ipc_drained,
    .close = ipc_close, .interest = vlink_app_ipc_interest
};
#endif

vlink_result vlink_app_ipc_prepare_ring(vlink_shm_ring *ring) {
#if defined(__APPLE__) || defined(__linux__)
    vlink_shm_ring copy;
    if (!fresh(ring, &copy) || atomic_load(word(&copy.hdr->pad0[0])) ||
        atomic_load(word(&copy.hdr->pad0[1])) || atomic_load(word(&copy.hdr->pad0[2])))
        return VLINK_E_INVALID_ARGUMENT;
    uint8_t id[ID_BYTES];
#if defined(__APPLE__)
    arc4random_buf(id, sizeof id);
#else
    if (getrandom(id, sizeof id, GRND_NONBLOCK) != (ssize_t)sizeof id) return VLINK_E_IO;
#endif
    memcpy(&copy.hdr->pad0[3], id, sizeof id);
    atomic_store(word(&copy.hdr->pad0[0]), SHM_MARK);
    return VLINK_OK;
#else
    (void)ring;
    return VLINK_E_UNSUPPORTED;
#endif
}

static vlink_result bind_ipc(vlink_ipc_conn *conn, const vlink_app_options *opt,
                             const vlink_shm_ring *tx, const vlink_shm_ring *rx,
                             vlink_app_session **out) {
    if (!out) return VLINK_E_INVALID_ARGUMENT;
    *out = NULL;
    if (!conn || !opt || opt->struct_size < sizeof *opt) return VLINK_E_INVALID_ARGUMENT;
#if defined(__APPLE__) || defined(__linux__)
    int fd = vlink_ipc_conn_fd(conn);
    vlink_ipc_peer_cred peer;
    if (vlink_ipc_peer_credentials(conn, &peer) || !peer.verified || peer.uid != (uint32_t)geteuid())
        return VLINK_E_IDENTITY;
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || !(flags & O_NONBLOCK)) return VLINK_E_UNSUPPORTED;
#ifndef MSG_NOSIGNAL
    int safe = 0;
    socklen_t bytes = sizeof safe;
    if (getsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &safe, &bytes) || !safe) return VLINK_E_UNSUPPORTED;
#endif
    ipc_io config = {0};
    uint32_t features = VLINK_APP_MESSAGE, limit = VLINK_IPC_MAX_FRAME;
    if (tx || rx) {
        if (!((opt->required_features | opt->optional_features) & VLINK_APP_SHM) ||
            !describe_rings(&config, tx, rx)) return VLINK_E_INVALID_ARGUMENT;
        features |= VLINK_APP_SHM;
        if (tx->capacity - HEADER < limit) limit = tx->capacity - HEADER;
        if (rx->capacity - HEADER < limit) limit = rx->capacity - HEADER;
    }
    vlink_result r = vl_app_create(opt, &ipc_ops, features, limit, sizeof(ipc_io), out);
    if (r) return r;
    ipc_io *io = malloc(sizeof *io);
    if (io) *io = config;
    if (!io || claim(io, conn)) {
        r = io ? VLINK_E_WOULD_BLOCK : VLINK_E_NO_MEMORY;
        free(io);
        vlink_app_destroy(*out);
        *out = NULL;
        return r;
    }
    io->conn = conn;
    io->fd = fd;
    io->wake_fd = -1;
    io->quantum = vl_ipc_quantum(conn);
    (*out)->io = io;
    return VLINK_OK;
#else
    (void)tx; (void)rx;
    return VLINK_E_UNSUPPORTED;
#endif
}

vlink_result vlink_app_bind_ipc(vlink_ipc_conn *conn, const vlink_app_options *opt,
                                vlink_app_session **out) {
    return bind_ipc(conn, opt, NULL, NULL, out);
}

vlink_result vlink_app_bind_ipc_shm(vlink_ipc_conn *conn, const vlink_app_options *opt,
                                    const vlink_shm_ring *tx, const vlink_shm_ring *rx,
                                    vlink_app_session **out) {
    if (!tx || !rx) {
        if (out) *out = NULL;
        return VLINK_E_INVALID_ARGUMENT;
    }
    return bind_ipc(conn, opt, tx, rx, out);
}

vlink_result vlink_app_ipc_set_wake_fd(vlink_app_session *s, int wake_fd) {
    if (!s || wake_fd < 0 || vl_app_blocked(s)) return VLINK_E_INVALID_ARGUMENT;
#if defined(__APPLE__) || defined(__linux__)
    if (s->ops != &ipc_ops) return VLINK_E_UNSUPPORTED;
    ipc_io *io = s->io;
    if (!io) return VLINK_E_CLOSED;
    if (!io->tx.hdr) return VLINK_E_UNSUPPORTED;
    if (s->identified || io->wake_fd >= 0) return VLINK_E_WOULD_BLOCK;
    int flags = fcntl(wake_fd, F_GETFL), type;
    struct sockaddr_storage peer;
    socklen_t bytes = sizeof type, size = sizeof peer;
    if (flags < 0 || !(flags & O_NONBLOCK) ||
        getsockopt(wake_fd, SOL_SOCKET, SO_TYPE, &type, &bytes) || type != SOCK_DGRAM ||
        getpeername(wake_fd, (struct sockaddr *)&peer, &size) || peer.ss_family != AF_UNIX)
        return VLINK_E_INVALID_ARGUMENT;
    io->wake_fd = wake_fd;
    atomic_store(word(&io->tx.hdr->pad0[WAKE_OFFER]), 1);
    return VLINK_OK;
#else
    return VLINK_E_UNSUPPORTED;
#endif
}

vlink_result vlink_app_ipc_interest(const vlink_app_session *s, int *fd, uint32_t *interest) {
    if (!s || !fd || !interest || vl_app_blocked(s)) return VLINK_E_INVALID_ARGUMENT;
    *fd = -1;
    *interest = 0;
#if defined(__APPLE__) || defined(__linux__)
    if (s->ops != &ipc_ops) return VLINK_E_UNSUPPORTED;
    if (!s->io) return VLINK_E_CLOSED;
    const ipc_io *io = s->io;
    *fd = io->fd;
    if (s->owner.rx.state == VL_SLOT_EMPTY && !s->end_received) *interest |= VLINK_APP_IPC_READ;
    int shm = (s->status.features & VLINK_APP_SHM) != 0;
    if (shm) *interest |= s->ring_wake ? VLINK_APP_IPC_WAKE : VLINK_APP_IPC_PUMP;
    int end_due = s->status.state == VLINK_APP_DRAINING && !s->end_sent && !s->tx.first;
    if (!s->hello_sent || (!shm && s->tx.first) ||
        (end_due && (!shm || vlink_shm_ring_writable(&io->tx) == io->tx.capacity)))
        *interest |= VLINK_APP_IPC_WRITE;
    return VLINK_OK;
#else
    return VLINK_E_UNSUPPORTED;
#endif
}
