#include "identity/identity.h"
#include "platform/vlink_os.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "monocypher.h"

#define MAX_PEERS 64

struct vlink_identity {
    char home[512];
    char name[256];
    uint8_t secret[32];
    uint8_t pub[32];
    vlink_peer peers[MAX_PEERS];
    size_t npeers;
};

static int mkdir_p(const char *path) {
    char tmp[512];
    size_t i;
    size_t len = strlen(path);

    if (len == 0 || len >= sizeof tmp) return -1;
    memcpy(tmp, path, len + 1);
    for (i = 1; i < len; i++) {
        if (tmp[i] == '/' || tmp[i] == '\\') {
            char sep = tmp[i];
            tmp[i] = 0;
#ifdef _WIN32
            if (!(i == 2 && tmp[1] == ':') && _mkdir(tmp) != 0 && errno != EEXIST) return -1;
#else
            if (mkdir(tmp, 0700) != 0 && errno != EEXIST) return -1;
#endif
            tmp[i] = sep;
        }
    }
#ifdef _WIN32
    if (_mkdir(tmp) != 0 && errno != EEXIST) return -1;
#else
    if (mkdir(tmp, 0700) != 0 && errno != EEXIST) return -1;
#endif
    return 0;
}

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void to_hex(const uint8_t *in, size_t len, char *out) {
    static const char H[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < len; i++) {
        out[i * 2] = H[in[i] >> 4];
        out[i * 2 + 1] = H[in[i] & 0x0f];
    }
    out[len * 2] = 0;
}

static int from_hex(const char *in, uint8_t *out, size_t len) {
    size_t i;
    for (i = 0; i < len; i++) {
        int a = hexval(in[i * 2]);
        int b = hexval(in[i * 2 + 1]);
        if (a < 0 || b < 0) return -1;
        out[i] = (uint8_t)((a << 4) | b);
    }
    return 0;
}

static void path_join(const vlink_identity *id, const char *leaf, char *out, size_t cap) {
    snprintf(out, cap, "%s/%s", id->home, leaf);
}

/* Name is stored percent-escaped on one line so spaces/tabs cannot break the
 * record format. */
static void escape_name(const char *in, char *out, size_t cap) {
    size_t n = 0;
    const unsigned char *p = (const unsigned char *)in;
    while (*p && n + 4 < cap) {
        unsigned char c = *p++;
        if (c == '%' || c == '\t' || c == '\n' || c < 0x20) {
            snprintf(out + n, cap - n, "%%%02X", c);
            n += 3;
        } else {
            out[n++] = (char)c;
        }
    }
    out[n] = 0;
}

static void unescape_name(const char *in, char *out, size_t cap) {
    size_t n = 0;
    while (*in && n + 1 < cap) {
        if (in[0] == '%' && in[1] && in[2]) {
            int a = hexval(in[1]);
            int b = hexval(in[2]);
            if (a >= 0 && b >= 0) {
                out[n++] = (char)((a << 4) | b);
                in += 3;
                continue;
            }
        }
        out[n++] = *in++;
    }
    out[n] = 0;
}

/* Write through a 0600 temp file and rename: a crash mid-write must never
 * leave a truncated key file (which used to be read as "no key" and silently
 * rotated the device identity). */
static int write_private(const char *path, const char *data, size_t len) {
    char tmp[600];
    snprintf(tmp, sizeof tmp, "%s.tmp", path);
#ifdef _WIN32
    HANDLE h = CreateFileA(tmp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    DWORD written = 0;
    BOOL ok = WriteFile(h, data, (DWORD)len, &written, NULL) && written == (DWORD)len && FlushFileBuffers(h);
    CloseHandle(h);
    if (!ok) {
        DeleteFileA(tmp);
        return -1;
    }
    if (!MoveFileExA(tmp, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileA(tmp);
        return -1;
    }
    return 0;
#else
    FILE *f;
    int fd;
    fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) {
        unlink(tmp);
        fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    }
    if (fd < 0) return -1;
    if (write(fd, data, len) != (ssize_t)len) {
        close(fd);
        unlink(tmp);
        return -1;
    }
    if (fsync(fd) != 0) {
        close(fd);
        unlink(tmp);
        return -1;
    }
    if (close(fd) != 0) {
        unlink(tmp);
        return -1;
    }
    if (rename(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }
    {
        char dir[600];
        int dfd;
        snprintf(dir, sizeof dir, "%s", path);
        {
            char *slash = strrchr(dir, '/');
            if (slash) {
                *slash = 0;
                dfd = open(dir, O_RDONLY);
                if (dfd >= 0) {
                    (void)fsync(dfd);
                    close(dfd);
                }
            }
        }
    }
    f = NULL;
    (void)f;
    return 0;
#endif
}

static int save_identity(vlink_identity *id) {
    char path[600];
    char hex[65];
    char buf[512];
    int n;

    path_join(id, "identity", path, sizeof path);
    to_hex(id->secret, 32, hex);
    n = snprintf(buf, sizeof buf, "vlink-identity/1\nname=%s\nsecret=%s\n", id->name, hex);
    if (n < 0 || (size_t)n >= sizeof buf) return -1;
    return write_private(path, buf, (size_t)n);
}

static int save_peers(const vlink_identity *id) {
    char path[600];
    char buf[8192];
    size_t used = 0;
    size_t i;
    int n;

    path_join(id, "peers", path, sizeof path);
    n = snprintf(buf + used, sizeof buf - used, "vlink-peers/1\n");
    if (n < 0) return -1;
    used += (size_t)n;
    for (i = 0; i < id->npeers; i++) {
        char hex[65];
        char name[600];
        char via[64];
        to_hex(id->peers[i].pub, 32, hex);
        escape_name(id->peers[i].name, name, sizeof name);
        escape_name(id->peers[i].via, via, sizeof via);
        n = snprintf(buf + used, sizeof buf - used, "%s\t%llu\t%s\t%s\n", hex,
                     (unsigned long long)id->peers[i].added, via, name);
        if (n < 0 || (size_t)n >= sizeof buf - used) return -1;
        used += (size_t)n;
    }
    return write_private(path, buf, used);
}

static int load_peers(vlink_identity *id) {
    char path[600];
    char line[1024];
    FILE *f;

    path_join(id, "peers", path, sizeof path);
    f = fopen(path, "r");
    if (!f) return 0; /* none yet */
    if (!fgets(line, sizeof line, f)) {
        fclose(f);
        return 0;
    }
    if (strncmp(line, "vlink-peers/1", 13) != 0) {
        fclose(f);
        return -1;
    }
    while (id->npeers < MAX_PEERS && fgets(line, sizeof line, f)) {
        char hex[65];
        char via[16];
        char name[600];
        unsigned long long added;
        vlink_peer *p;
        size_t len = strlen(line);
        if (len > 0 && line[len - 1] == '\n') line[len - 1] = 0;
        if (line[0] == 0) continue;
        memset(hex, 0, sizeof hex);
        memset(via, 0, sizeof via);
        name[0] = 0;
        if (sscanf(line, "%64s\t%llu\t%15s\t%599[^\n]", hex, &added, via, name) < 3) continue;
        if (strlen(hex) != 64) continue;
        p = &id->peers[id->npeers];
        memset(p, 0, sizeof *p);
        if (from_hex(hex, p->pub, 32) != 0) continue;
        p->added = (uint64_t)added;
        snprintf(p->via, sizeof p->via, "%s", via);
        unescape_name(name, p->name, sizeof p->name);
        id->npeers++;
    }
    fclose(f);
    return 0;
}

static int load_or_create(vlink_identity *id, vlink_rand_fn rng, void *rng_ctx, char *err,
                          size_t err_len) {
    char path[600];
    char line[512];
    FILE *f;
    int have_secret = 0;

    path_join(id, "identity", path, sizeof path);
    f = fopen(path, "r");
    if (!f) {
        /* Only a missing file means "first run". */
        if (errno != ENOENT) {
            if (err && err_len) snprintf(err, err_len, "identity-unreadable");
            return -1;
        }
    }
    if (f) {
        if (fgets(line, sizeof line, f) && strncmp(line, "vlink-identity/1", 16) == 0) {
            while (fgets(line, sizeof line, f)) {
                if (strncmp(line, "name=", 5) == 0) {
                    size_t len = strlen(line + 5);
                    if (len > 0 && line[5 + len - 1] == '\n') len--;
                    if (len >= sizeof id->name) len = sizeof id->name - 1;
                    memcpy(id->name, line + 5, len);
                    id->name[len] = 0;
                } else if (strncmp(line, "secret=", 7) == 0 && strlen(line + 7) >= 64) {
                    if (from_hex(line + 7, id->secret, 32) == 0) have_secret = 1;
                }
            }
        }
        fclose(f);
    }

    if (!have_secret) {
        uint64_t a = rng ? rng(rng_ctx) : 0;
        uint64_t b = rng ? rng(rng_ctx) : 0;
        uint64_t c = rng ? rng(rng_ctx) : 0;
        uint64_t d = rng ? rng(rng_ctx) : 0;
        uint8_t seed[32];
        size_t i;
        memcpy(seed, &a, 8);
        memcpy(seed + 8, &b, 8);
        memcpy(seed + 16, &c, 8);
        memcpy(seed + 24, &d, 8);
        /* The secret is used as an X25519 scalar; clamping happens inside
         * crypto_x25519_public_key. */
        memcpy(id->secret, seed, 32);
        crypto_wipe(seed, sizeof seed);
        for (i = 0; i < 32; i++) {
            if (id->secret[i] != 0) break;
        }
        if (i == 32) {
            if (err && err_len) snprintf(err, err_len, "no-random");
            return -1;
        }
        if (save_identity(id) != 0) {
            if (err && err_len) snprintf(err, err_len, "write");
            return -1;
        }
    }

    crypto_x25519_public_key(id->pub, id->secret);
    if (load_peers(id) != 0) {
        if (err && err_len) snprintf(err, err_len, "peers");
        return -1;
    }
    return 0;
}

vlink_identity *vlink_identity_open(const char *home, const char *name, vlink_rand_fn rng,
                                    void *rng_ctx, char *err, size_t err_len) {
    vlink_identity *id;

    if (!home || !name || strlen(home) >= sizeof id->home) {
        if (err && err_len) snprintf(err, err_len, "bad-argument");
        return NULL;
    }
    if (mkdir_p(home) != 0) {
        if (err && err_len) snprintf(err, err_len, "home");
        return NULL;
    }

    id = (vlink_identity *)calloc(1, sizeof *id);
    if (!id) return NULL;
    snprintf(id->home, sizeof id->home, "%s", home);
    snprintf(id->name, sizeof id->name, "%s", name);

    if (load_or_create(id, rng, rng_ctx, err, err_len) != 0) {
        free(id);
        return NULL;
    }
    return id;
}

void vlink_identity_close(vlink_identity *id) {
    if (!id) return;
    crypto_wipe(id, sizeof *id);
    free(id);
}

const char *vlink_identity_name(const vlink_identity *id) { return id->name; }
const uint8_t *vlink_identity_pub(const vlink_identity *id) { return id->pub; }
const uint8_t *vlink_identity_secret(const vlink_identity *id) { return id->secret; }

void vlink_identity_pub_hex(const vlink_identity *id, char out[65]) { to_hex(id->pub, 32, out); }

int vlink_identity_parse_id(const char *text, uint8_t pub[32]) {
    if (!text || strlen(text) != 64) return -1;
    return from_hex(text, pub, 32);
}

vlink_result vlink_peer_device_id(const vlink_peer *peer, char out[65]) {
    if (!peer || !out) return VLINK_E_INVALID_ARGUMENT;
    to_hex(peer->pub, 32, out);
    return VLINK_OK;
}

size_t vlink_identity_peer_count(const vlink_identity *id) { return id->npeers; }

int vlink_identity_peer_at(const vlink_identity *id, size_t index, vlink_peer *out) {
    if (index >= id->npeers) return -1;
    *out = id->peers[index];
    return 0;
}

int vlink_identity_peer(const vlink_identity *id, const uint8_t pub[32], vlink_peer *out) {
    size_t i;
    for (i = 0; i < id->npeers; i++) {
        if (memcmp(id->peers[i].pub, pub, 32) == 0) {
            if (out) *out = id->peers[i];
            return 0;
        }
    }
    return -1;
}

int vlink_identity_has_peer(const vlink_identity *id, const uint8_t pub[32]) {
    return vlink_identity_peer(id, pub, NULL) == 0;
}

int vlink_identity_add_peer(vlink_identity *id, const uint8_t pub[32], const char *name,
                            const char *via, uint64_t now) {
    vlink_peer *p;
    size_t i;

    for (i = 0; i < id->npeers; i++) {
        if (memcmp(id->peers[i].pub, pub, 32) == 0) {
            p = &id->peers[i];
            vlink_peer previous = *p;
            snprintf(p->name, sizeof p->name, "%s", name ? name : "");
            snprintf(p->via, sizeof p->via, "%s", via ? via : "qr");
            p->added = now;
            if (!save_peers(id)) return 0;
            *p = previous;
            return -1;
        }
    }
    if (id->npeers >= MAX_PEERS) return -1;
    p = &id->peers[id->npeers++];
    memset(p, 0, sizeof *p);
    memcpy(p->pub, pub, 32);
    snprintf(p->name, sizeof p->name, "%s", name ? name : "");
    snprintf(p->via, sizeof p->via, "%s", via ? via : "qr");
    p->added = now;
    if (!save_peers(id)) return 0;
    id->npeers--;
    return -1;
}

int vlink_identity_forget(vlink_identity *id, const uint8_t pub[32]) {
    size_t i;
    for (i = 0; i < id->npeers; i++) {
        if (memcmp(id->peers[i].pub, pub, 32) == 0) {
            vlink_peer previous = id->peers[i];
            size_t bytes = (id->npeers - i - 1) * sizeof previous;
            memmove(&id->peers[i], &id->peers[i + 1], bytes);
            id->npeers--;
            if (!save_peers(id)) return 0;
            memmove(&id->peers[i + 1], &id->peers[i], bytes);
            id->peers[i] = previous;
            id->npeers++;
            return -1;
        }
    }
    return -1;
}
