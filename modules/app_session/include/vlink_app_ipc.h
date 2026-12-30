#ifndef VLINK_APP_IPC_H
#define VLINK_APP_IPC_H
#include <vlink_app_driver.h>
#include <vlink_local_ipc.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Explicit same-host, unencrypted backend. Requires a fresh kernel-verified
 * same-UID connection from vlink_ipc_accept/connect, not an arbitrary fd.
 * Success transfers the connection to the session; failure leaves it owned
 * by the caller. Never mix raw I/O, legacy framing or an outbox with a lease.
 * No Windows PID-as-principal fallback: unsupported platforms fail closed. */
vlink_result vlink_app_bind_ipc(vlink_ipc_conn *conn, const vlink_app_options *options,
                                vlink_app_session **out);

/* Optional fast path for two mutually trusted local processes. The mapping
 * creator calls prepare ONCE per freshly initialized private ring before
 * sharing. The peer attaches the same two mappings in reverse order. Never
 * look up a region using a name supplied by an untrusted peer. The host owns
 * both mappings and keeps them mapped until the session has closed. No other
 * producer/consumer may access them. Discard after use, including fallback.
 * Set SHM as required or optional. Only the negotiated data path changes;
 * authorization, liveness and END remain on the same UID-verified socket. */
vlink_result vlink_app_ipc_prepare_ring(vlink_shm_ring *ring);
vlink_result vlink_app_bind_ipc_shm(vlink_ipc_conn *conn, const vlink_app_options *options,
                                    const vlink_shm_ring *tx, const vlink_shm_ring *rx,
                                    vlink_app_session **out);

/* Optional: after bind_ipc_shm, before the first step or driver adoption,
 * lend each endpoint one side of the SAME fresh, private, nonblocking
 * socketpair(AF_UNIX, SOCK_DGRAM, 0, ...). Keep it open and exclusively for
 * this binding until closed; the host, not the SDK, then closes it. The fd
 * carries hints only. Both ends must opt in, otherwise SHM retains PUMP. */
vlink_result vlink_app_ipc_set_wake_fd(vlink_app_session *s, int wake_fd);

enum { VLINK_APP_IPC_READ = VLINK_APP_WAIT_READ, VLINK_APP_IPC_WRITE = VLINK_APP_WAIT_WRITE,
       VLINK_APP_IPC_PUMP = VLINK_APP_WAIT_PUMP, VLINK_APP_IPC_WAKE = VLINK_APP_WAIT_WAKE };
/* Borrowed descriptor for level-triggered readiness only. Re-query after
 * step/send/recv/drain. Keep servicing monotonic deadlines even when idle.
 * PUMP: ring progress needs explicit stepping or a host wakeup, not fd I/O.
 * WAKE: also watch the supplied wake_fd for read; notify the same handle on
 * either fd's readiness or errors. Do not read hints yourself. Without a
 * driver, step after local work (including each successful receive) as well. */
vlink_result vlink_app_ipc_interest(const vlink_app_session *s, int *fd, uint32_t *interest);

#ifdef __cplusplus
}
#endif
#endif
