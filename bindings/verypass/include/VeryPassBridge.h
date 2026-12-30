#ifndef VERY_PASS_BRIDGE_H
#define VERY_PASS_BRIDGE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    VP_OK = 0,
    VP_INVALID = 1,
    VP_STORAGE = 2,
    VP_CONNECTION = 3,
    VP_DENIED = 4,
    VP_MISMATCH = 5,
    VP_ENROLLED_UNAVAILABLE = 6,
    VP_ALREADY_AUTHORIZED = 7
};

/* Validate locally only. All strings are NUL-terminated and must be checked
 * for embedded NULs by the caller before conversion from another language.
 * The invitation must be obtained from a trusted source. */
int vp_enrolled_home(const char *home);
int vp_validate(const char *host, uint16_t port, const char *gateway,
                const char *service, const char *ticket, const char *pair);

/* Blocking: call on a serial background queue. home is an existing dedicated
 * 0700 SDK directory; device receives the public key on 0, 6 or 7, otherwise
 * an empty string. Verification checks route authorization, not TCP health.
 * A timeout may follow a committed enrollment; never auto-replay the ticket. */
int vp_enroll(const char *home, const char *host, uint16_t port,
              const char *gateway, const char *service, const char *ticket,
              const char *pair, char device[65]);

/* Blocking admin control exchange with a pre-paired vlinkd gateway over TCP.
 * home must be an existing 0700 paired admin identity directory; command_line is
 * a single printable ASCII vlinkd control verb (LIST/STATUS/GRANTS/INVITE/CANCEL/
 * REVOKE/REVOKE_DEVICE). Returns VP_OK and writes the reply line into reply_buf. */
int vp_admin_command(const char *home, const char *host, uint16_t port,
                     const char *gateway, const char *command_line,
                     char *reply_buf, unsigned long reply_cap);

int vp_admin_command_via_relay(const char *home, const char *relay_host, uint16_t relay_port,
                               const char *relay_id, const char *gateway, const char *entry_route,
                               const char *command_line, char *reply_buf, unsigned long reply_cap);

/* Execute multiple newline-separated admin commands over ONE persistent TCP+Noise session.
 * Each command must pass allowed_admin_verb. If `stop_on_end != 0`, stops early when a reply
 * equals "END". Replies are written newline-separated into `reply_buf`. */
int vp_admin_batch(const char *home, const char *host, uint16_t port,
                   const char *gateway, const char *commands_nl, int stop_on_end,
                   char *reply_buf, unsigned long reply_cap);

/* Initialize a local 0700 admin identity in `home` and pin `gateway` (64-hex) into
 * `peers` (vlink-peers/1 format). Writes this device's 64-hex public key into `device_pub`. */
int vp_init_admin_identity(const char *home, const char *gateway, char device_pub[65]);

/* Persistent multiplexed local loopback TCP forwarder (127.0.0.1:<port> -> vlinkd service).
 * Runs its own dedicated non-blocking poll thread, supports up to 32 concurrent HTTP/HLS
 * connections over one Noise session with automatic reconnect + re-RESOLVE. */
typedef struct vp_forwarder vp_forwarder;

int vp_forwarder_start(const char *home, const char *host, uint16_t port,
                       const char *gateway, const char *service,
                       uint16_t preferred_local_port,
                       vp_forwarder **out, uint16_t *actual_local_port);
/* Start single-layer forwarder via a named vlink-relay (e.g. relay.vlink:17021 / home/mobile/entry),
 * eliminating vlink-access + nas-home double encapsulation while preserving end-to-end Noise XXpsk3. */
int vp_forwarder_start_via_relay(const char *home, const char *relay_host, uint16_t relay_port,
                                 const char *relay_id, const char *gateway,
                                 const char *entry_route, const char *service,
                                 uint16_t preferred_local_port,
                                 vp_forwarder **out, uint16_t *actual_local_port);
/* Set runtime max concurrent streams (0 = SDK ceiling; clamped to [1, SDK ceiling]). */
void vp_forwarder_set_max_streams(vp_forwarder *fwd, int max_streams);
/* Set runtime max concurrent streams reserved for the low-priority bulk port (default 6). */
void vp_forwarder_set_bulk_max_streams(vp_forwarder *fwd, int bulk_max_streams);
/* Notify forwarder of OS network change:
 * - force_reconnect == 0: optimistic NAT rebind -> immediate keepalive probe without dropping streams
 * - force_reconnect == 1: interface switch (Wi-Fi <-> 5G) -> immediate reconnect + re-RESOLVE */
void vp_forwarder_notify_network_change(vp_forwarder *fwd, int force_reconnect);
void vp_forwarder_stop(vp_forwarder *fwd);
int vp_forwarder_is_alive(const vp_forwarder *fwd);
int vp_forwarder_active_streams(const vp_forwarder *fwd);
uint16_t vp_forwarder_port(const vp_forwarder *fwd);
uint16_t vp_forwarder_bulk_port(const vp_forwarder *fwd);

/* Shared cross-platform validation & untrusted endpoint probe wrappers
 * (delegating directly to libvlink_service / vlink_relay_probe C11 helpers). */
int vp_is_valid_key_hex(const char *id);
int vp_is_private_lan_ipv4(const char *host);
int vp_is_safe_host(const char *host);
int vp_is_valid_pin(const char *pin);

int vp_ep_build_stun_req(uint8_t out[20], const uint8_t txid[12]);
int vp_ep_validate_stun_resp(const uint8_t *buf, unsigned long len,
                             const uint8_t expected_txid[12]);
/* Probe a bare host:port with clamped timeout (200..5000 ms).
 * out_kind: 0=unreachable, 1=stunServer, 2=tcpReachable.
 * out_trusted is ALWAYS 0. Returns 0 on success, -1 on invalid output pointers. */
int vp_ep_probe_host(const char *host, uint16_t port, uint32_t timeout_ms,
                     int *out_kind, uint32_t *out_rtt_ms, int *out_trusted,
                     char *out_note, unsigned long note_cap);

#ifdef __cplusplus
}
#endif
#endif
