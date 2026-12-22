#ifndef VLINK_CARRIER_H
#define VLINK_CARRIER_H
#include "vlink.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Create an identity-backed node without IP listeners. Leave bind_addr and
 * listen ports unset. Pairing text contains no network endpoint (PT3). */
vlink_result vlink_carrier_open(const vlink_options *options, vlink_node **out);

/* Connected nonblocking POSIX SOCK_STREAM (including AF_UNIX). One stream
 * per session. The SDK duplicates fd; close the original after success and
 * never read, write, shutdown or change flags via another alias. On failure
 * the caller still owns fd. Both nodes must use identity-backed encryption.
 * Single node thread, outside polling. Success registers the stream; drive
 * vlink_poll and wait for CONNECTED before application I/O. */
vlink_result vlink_carrier_accept_fd(vlink_node *node, int fd);
/* Exactly one of pairing_text (first use) or device_id (known peer).
 * Only pairing identity and secret are used, never the advertised address. */
vlink_result vlink_carrier_dial_fd(vlink_node *node, int fd, const char *pairing_text,
                                   const char *device_id, vlink_session **out);

/* Reliable ordered duplex byte stream; no OS descriptor required. Callbacks
 * run synchronously on the node thread, must not block or reenter the SDK.
 * Return 1..len bytes transferred, VLINK_E_WOULD_BLOCK for backpressure,
 * 0 for EOF or another negative result for permanent failure. No borrowed
 * buffer may be retained. After successful registration the SDK copies the
 * table and calls close(ctx) exactly once; on failure ownership is unchanged.
 * Drive poll(node, 0) on input/write readiness and on node timer expiry. */
typedef struct vlink_carrier_io {
    void *ctx;
    ptrdiff_t (*read)(void *ctx, void *dst, size_t len);
    ptrdiff_t (*write)(void *ctx, const void *src, size_t len);
    void (*close)(void *ctx);
} vlink_carrier_io;

vlink_result vlink_carrier_accept_io(vlink_node *node, const vlink_carrier_io *io);
vlink_result vlink_carrier_dial_io(vlink_node *node, const vlink_carrier_io *io,
                                   const char *pairing_text, const char *device_id,
                                   vlink_session **out);

/* Attach both ends of a fresh ordered stream to the corresponding OPEN
 * identity-backed UDP sessions. Same ownership rules as dial_fd/dial_io.
 * Shares the single VLINK_PATH_TCP_ID slot with native TCP. Registration
 * starts validation (1500 ms), not a new session. Wait for a validated path
 * before selection. No automatic reconnect: supply another stream after loss.
 * vlink_session_drop_tcp also detaches these streams. */
vlink_result vlink_carrier_attach_fd(vlink_session *session, int fd);
vlink_result vlink_carrier_attach_io(vlink_session *session, const vlink_carrier_io *io);

#ifdef __cplusplus
}
#endif
#endif
