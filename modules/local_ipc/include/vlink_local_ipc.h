#ifndef VLINK_LOCAL_IPC_H
#define VLINK_LOCAL_IPC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Ultra-Low-Latency Same-Host Local IPC (`vlink_local_ipc`):
 *   - Pure ISO C11 public header (ZERO OS headers leaked — no <sys/un.h>, no <windows.h>).
 *   - Exposes the same 3-lane message framing semantics (Lane C / Lane R / Stream) as cross-host
 *     veryLink sessions while replacing IP/TCP + Noise with OS-kernel-authenticated IPC:
 *       * Tier 1 (5-15 us RTT): Unix Domain Socket (macOS/Linux, 0600, getpeereid/SO_PEERCRED)
 *         or Windows Named Pipe (Owner/SYSTEM SID ACL, or Low-IL + AppContainer/LPAC ACL).
 *       * Tier 2: Lock-free SPSC shared-memory ring buffer (copies in/out) + cross-process
 *         shared-memory region create/attach/close helpers (POSIX shm_open/mmap, Win32 FileMapping).
 *
 * Security boundary: Skipping Noise encryption is strictly permitted ONLY for same-host links
 * verified by OS kernel peer credentials; cross-host traffic ALWAYS mandates Noise XXpsk3.
 */

#define VLINK_IPC_MAX_FRAME (1u << 20) /* 1 MiB max framed message */

typedef enum vlink_ipc_flags {
    VLINK_IPC_SAME_UID_ONLY            = 1u << 0, /* Default: require peer UID/SID == current user */
    VLINK_IPC_ALLOW_APPCONTAINER       = 1u << 1, /* Windows: allow Low-IL + AppContainer (AC) + LPAC (S-1-15-2-2) */
    VLINK_IPC_EXCLUSIVE_FIRST_INSTANCE = 1u << 2  /* Fail if another active server already owns the endpoint */
} vlink_ipc_flags;

typedef struct vlink_ipc_peer_cred {
    uint32_t pid;
    uint32_t uid; /* POSIX UID (0 on Windows) */
    uint32_t gid; /* POSIX GID (0 on Windows) */
    int verified; /* 1 iff OS kernel credentials were retrieved and accepted */
} vlink_ipc_peer_cred;

typedef struct vlink_ipc_server vlink_ipc_server;
typedef struct vlink_ipc_conn vlink_ipc_conn;
typedef struct vlink_shm_region vlink_shm_region;

/* ---- Tier 1: Kernel-Authenticated Local Framed IPC (UDS / Named Pipe) ---- */

int vlink_ipc_listen(const char *endpoint, uint32_t flags, vlink_ipc_server **out_srv);

/* Non-blocking (`timeout_ms == 0`) or bounded-timeout (`timeout_ms > 0`) accept.
 * Returns 1 if accepted, 0 on timeout/would-block, -1 on error or unauthorized peer. */
int vlink_ipc_accept(vlink_ipc_server *srv, int timeout_ms, vlink_ipc_conn **out_conn);

int vlink_ipc_server_fd(const vlink_ipc_server *srv);
/* Wake any thread currently blocked inside `vlink_ipc_accept` immediately (returns 0 cleanly).
 * Shutdown contract: call `vlink_ipc_server_wake(srv)`, join the accept thread, THEN call
 * `vlink_ipc_server_close(srv)`. Never call `close()` concurrently with `accept()`/`wake()`. */
void vlink_ipc_server_wake(vlink_ipc_server *srv);
void vlink_ipc_server_close(vlink_ipc_server *srv);

/* Connect to a local endpoint. `timeout_ms == 0` performs an immediate non-blocking attempt
 * (never sleeps in WaitNamedPipeA — safe for <1 ms IME keystroke paths). Returns 0 or -1. */
int vlink_ipc_connect(const char *endpoint, uint32_t flags, int timeout_ms, vlink_ipc_conn **out_conn);

int vlink_ipc_peer_credentials(const vlink_ipc_conn *conn, vlink_ipc_peer_cred *out_cred);
/* Resolve absolute UTF-8 executable path of the connected peer (Windows pins process handle at
 * accept/connect time to prevent PID-reuse TOCTOU; macOS uses proc_pidpath; Linux reads /proc/<pid>/exe).
 * Returns 0 on success (writes NUL-terminated path into `buf`), -1 on error or insufficient `cap`. */
int vlink_ipc_peer_image_path(const vlink_ipc_conn *conn, char *buf, size_t cap);
/* Non-destructively wait up to `timeout_ms` for peer disconnect or incoming data without consuming bytes:
 * Returns 1 if peer disconnected/EOF, 2 if readable data is pending, 0 on timeout, -1 on error. */
int vlink_ipc_poll_disconnect(const vlink_ipc_conn *conn, int timeout_ms);
int vlink_ipc_conn_fd(const vlink_ipc_conn *conn);
void vlink_ipc_conn_close(vlink_ipc_conn *conn);

/* Optional on a fresh POSIX connection, before binding or framed I/O. The
 * default makes no setsockopt calls. Buffer requests are advisory: inspect
 * the actual values, which may be clamped or doubled by the kernel. Each
 * endpoint is configured independently. Does not change message boundaries. */
typedef enum vlink_ipc_profile {
    VLINK_IPC_PROFILE_SYSTEM, VLINK_IPC_PROFILE_INTERACTIVE,
    VLINK_IPC_PROFILE_MIXED, VLINK_IPC_PROFILE_BULK
} vlink_ipc_profile;
typedef struct vlink_ipc_tuning {
    uint32_t requested_bytes, send_bytes, receive_bytes, chunk_bytes;
} vlink_ipc_tuning;
/* 0: configured; -1: invalid, unsupported, in use, or readback failed.
 * chunk_bytes bounds each app IPC body syscall and is a suggested size for
 * explicit outbox chunks. No implicit fragmentation of legacy messages. */
int vlink_ipc_configure(vlink_ipc_conn *conn, vlink_ipc_profile profile, vlink_ipc_tuning *out);

/* Send one framed message: `[lane(1)][msg_type(1)][len_be(4)][payload(len)]`.
 * Small frames (<= 4 KiB) are coalesced into a single syscall for minimum RTT.
 * Returns 0 on success, -2 on timeout/would-block before any bytes were sent,
 * or -1 on error/disconnect. Close and reconnect after -1; do not retry on that connection. */
int vlink_ipc_send_frame(vlink_ipc_conn *conn, uint8_t lane, uint8_t msg_type,
                         const void *payload, uint32_t len, int timeout_ms);

/* Receive one framed message within `timeout_ms`.
 * Returns 1 on frame received, 0 on timeout/would-block before any bytes were read,
 * or -1 on EOF/error/oversize. Close and reconnect after -1. */
int vlink_ipc_recv_frame(vlink_ipc_conn *conn, uint8_t *out_lane, uint8_t *out_msg_type,
                         void *buf, uint32_t cap, uint32_t *out_len, int timeout_ms);

/* ---- Tier 2: Lock-Free SPSC Shared-Memory Ring & Cross-Process Region ---- */

typedef struct vlink_shm_ring_hdr {
    uint32_t magic;      /* Written last with release semantics: 'V','L','S','M' = 0x564C534Du */
    uint32_t version;    /* 1 */
    uint32_t capacity;   /* Power of 2 >= 4096 */
    uint32_t mask;       /* capacity - 1 */
    uint32_t write_pos;  /* Offset 16; accessed atomically (release/acquire) */
    uint32_t pad0[27];   /* True 128-byte cache-line separation (x86-64 64B & Apple Silicon 128B) */
    uint32_t read_pos;   /* Offset 128; accessed atomically (release/acquire) */
    uint32_t pad1[31];   /* Pad header to exact 256 bytes */
} vlink_shm_ring_hdr;

typedef struct vlink_shm_ring {
    vlink_shm_ring_hdr *hdr;
    uint8_t *data;
    uint32_t capacity;   /* Process-private validated cache (never re-fetched from untrusted SHM!) */
    uint32_t mask;       /* Process-private validated cache */
    size_t total_bytes;
} vlink_shm_ring;

size_t vlink_shm_ring_required_bytes(uint32_t capacity_pow2);
int vlink_shm_ring_init(vlink_shm_ring *ring, void *backing, size_t bytes, uint32_t capacity_pow2);
int vlink_shm_ring_attach(vlink_shm_ring *ring, void *backing, size_t bytes);

uint32_t vlink_shm_ring_readable(const vlink_shm_ring *ring);
uint32_t vlink_shm_ring_writable(const vlink_shm_ring *ring);

int vlink_shm_ring_push(vlink_shm_ring *ring, uint8_t lane, uint8_t msg_type,
                        const void *payload, uint32_t len);
int vlink_shm_ring_pop(vlink_shm_ring *ring, uint8_t *out_lane, uint8_t *out_msg_type,
                       void *buf, uint32_t cap, uint32_t *out_len);

/* Cross-process named shared-memory region wrapper (zero OS headers exposed):
 * - `name`: short ASCII identifier (e.g. "vlink-asr-1234", without leading slash).
 * - POSIX: `shm_open("/<name>", O_CREAT|O_EXCL, 0600)` + `ftruncate` + `mmap`.
 * - Windows: `CreateFileMappingA("Local\\<name>")` with Owner/SYSTEM SDDL + `MapViewOfFile`. */
int vlink_shm_region_create(const char *name, uint32_t capacity_pow2, uint32_t flags,
                            vlink_shm_region **out_reg, vlink_shm_ring *out_ring);
int vlink_shm_region_attach(const char *name, uint32_t capacity_pow2,
                            vlink_shm_region **out_reg, vlink_shm_ring *out_ring);
void vlink_shm_region_close(vlink_shm_region *reg);

#ifdef __cplusplus
}
#endif
#endif
