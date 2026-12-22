#ifndef VLINK_VLINK_H
#define VLINK_VLINK_H

/*
 * veryLink public C API.
 *
 * Milestone coverage (see docs/04-roadmap.md):
 *   M0: node lifecycle, poll loop, one session, one stream, byte send/recv,
 *       counters.  No crypto yet: a node refuses to run unless the caller
 *       opts into `insecure_no_aead` (development only).
 *   M1: identity, pairing, Noise handshake, path keys.
 *   M2: lanes, datagrams, application vocabulary.
 *   M3: path layer, rendezvous, relay.
 *   M4: migration, virtual TCP, vlink_forward_add.
 *
 * Conventions (same as the design docs):
 *   - new APIs return vlink_result; legacy const char * operations return
 *     NULL on success, or a static reason
 *     string from the protocol vocabulary ("bad-request", "timeout", ...);
 *   - strings handed in stay the caller's; strings handed out are owned by
 *     the object unless documented otherwise;
 *   - callbacks fire only inside vlink_poll() (including synchronous helpers
 *     that drive it). Use one owner thread. Never close the node or recursively
 *     poll it from a callback. Callback reason strings are borrowed until return.
 */

#include <stddef.h>
#include <stdint.h>
#include "error.h"
#include "peer.h"
#include "channel.h"
#ifndef VLINK_OMIT_TASKS
#include "transfer.h"
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* SDK release, independent of the wire protocol and options format versions. */
#define VLINK_VERSION_MAJOR 1
#define VLINK_VERSION_MINOR 6
#define VLINK_VERSION_PATCH 0

typedef struct vlink_node vlink_node;
typedef struct vlink_session vlink_session;

/* Monotonic milliseconds. Injected so tests can run on a virtual clock. */
typedef uint64_t (*vlink_now_fn)(void *ctx);
/* Uniform 64-bit random. Injected so tests are deterministic. */
typedef uint64_t (*vlink_rng_fn)(void *ctx);

typedef struct vlink_config {
    /* 0 picks an ephemeral port. */
    uint16_t listen_port;
    /* TCP carrier listener (docs/08). 0 disables it. */
    uint16_t tcp_port;
    /* NULL binds the wildcard address. */
    const char *bind_addr;     /* numeric local address; NULL: IPv4 wildcard; :: dual stack */
    /* 0 uses a 1200 byte packet budget. */
    uint32_t mtu;

    vlink_now_fn now_ms;
    void *now_ctx;
    vlink_rng_fn rng_next;
    void *rng_ctx;

    /*
     * Secure nodes: an identity directory (created if missing) and the psk for
     * the handshake. `psk` is 32 bytes or NULL (all zero, for the paired and
     * compare modes). `mode` is the v2 mode byte, default 0x01.
     */
    const char *identity_home;
    const char *identity_name;
    const uint8_t *psk;
    uint8_t mode;
    /* LAN discovery: 0 = ephemeral port, 24800 to hear broadcasts. */
    uint16_t discovery_port;

    /*
     * Plaintext engine for simulations only. A node with an identity never
     * uses it; a node without one refuses to start unless this is set.
     */
    int insecure_no_aead;
} vlink_config;

/* vlink_config is frozen for existing binaries. New fields are appended to
 * vlink_options, not the nested config. Unknown trailing bytes are ignored.
 * Config strings and PSK need only live through open; callback contexts must
 * remain valid until node close. */
typedef struct vlink_options {
    size_t struct_size;
    uint32_t version;
    vlink_config config;
    /* Nonzero skips creating/binding the UDP socket (for TCP-only public relays; avoids unauthenticated UDP exposure). */
    int disable_udp;
    /* Nonzero enables SO_REUSEPORT on tcp_fd for zero-downtime blue/green hot-swap. */
    int reuse_port;
    /* Nonzero selects the low-memory budget profile (<2 MB RSS: 512 KiB mux cap, 64 KiB stream win,
     * 256 KiB TCP out buffer) for strict-memory sandboxes such as iOS Keyboard Extensions. */
    int low_memory_profile;
} vlink_options;

#ifdef __cplusplus
#define VLINK_CONFIG_INIT {}
#else
#define VLINK_CONFIG_INIT {0}
#endif
#define VLINK_OPTIONS_INIT {sizeof(vlink_options), 1u, VLINK_CONFIG_INIT, 0, 0, 0}

/* ---- node ---- */

/* On failure, *out is always NULL. */
vlink_result vlink_open(const vlink_options *options, vlink_node **out);
vlink_node *vlink_node_open(const vlink_config *cfg, char *err, size_t err_len);
void vlink_node_close(vlink_node *node);

/* Level-triggered host integration: snapshot after each SDK operation, wait
 * for readiness or vlink_next_timeout_ms(), then call vlink_poll(node, 0).
 * Descriptors are borrowed; do not read, write or close them. Returns total
 * needed, writing at most cap entries; NULL/0 queries count. -1 on bad args. */
enum { VLINK_IO_READ = 1, VLINK_IO_WRITE = 2 };
typedef struct vlink_watch { int fd; unsigned events; } vlink_watch;
int vlink_node_watches(vlink_node *node, vlink_watch *out, int cap);
/* Legacy read descriptors only, UDP first; returns count actually written. */
int vlink_fds(vlink_node *node, int *fds, int cap);
/* Milliseconds until the next timer, or -1 when there is nothing pending. */
int vlink_next_timeout_ms(vlink_node *node);
/* Reads ready sockets, runs timers, fires callbacks. Returns <0 on error. */
int vlink_poll(vlink_node *node, int timeout_ms);

const char *vlink_local_port(vlink_node *node);
uint16_t vlink_node_udp_port(vlink_node *node);
/* This device's public key in hex (64 chars + NUL), or NULL in plaintext mode. */
const char *vlink_node_public_key(vlink_node *node);
/* TCP carrier listener port, or 0 when disabled. */
uint16_t vlink_node_tcp_port(vlink_node *node);
/* Emit 3 random-length (16..48 B) CSPRNG UDP pinhole packets (zero static magic signature)
 * from `node`'s active UDP socket toward a peer's numeric IPv4/IPv6 endpoint. Returns 0 on success. */
int vlink_node_send_punch(vlink_node *node, const char *host, uint16_t port);

/* ---- session ---- */

typedef enum vlink_session_state {
    VLINK_CONNECTING = 0,
    VLINK_OPEN = 1,
    VLINK_CLOSED = 2
} vlink_session_state;

typedef void (*vlink_state_fn)(void *ctx, vlink_session *session, vlink_session_state state,
                               const char *reason);

typedef enum vlink_event_type {
    VLINK_EVENT_CONNECTED = 1,
    VLINK_EVENT_DISCONNECTED = 2,
    VLINK_EVENT_PAIRED = 3,
    VLINK_EVENT_MESSAGE = 4,
    VLINK_EVENT_PATH_CHANGED = 5
} vlink_event_type;

typedef struct vlink_event {
    size_t struct_size;
    vlink_event_type type;
    vlink_session *session;
    vlink_result result;
    const char *reason;
    uint32_t path_id; /* active path ID, not the path index */
    int incoming;
} vlink_event;

/* Events and reasons are borrowed for the callback. CONNECTED follows identity
 * checks and (for SAS) confirmation. DISCONNECTED may also report dial failure.
 * Enable messages explicitly; MESSAGE fires once until drained to WOULD_BLOCK.
 * Installing a handler replays current open state on the next poll, not past
 * disconnects. NULL unregisters. Legacy callbacks remain in effect. */
typedef void (*vlink_event_fn)(void *ctx, const vlink_event *event);
void vlink_node_set_event_handler(vlink_node *node, vlink_event_fn handler, void *ctx);

typedef enum vlink_transport {
    VLINK_TRANSPORT_AUTO = 0,
    VLINK_TRANSPORT_UDP = 1,
    VLINK_TRANSPORT_TCP = 2
} vlink_transport;

typedef struct vlink_dial_options {
    size_t struct_size;
    uint32_t version;
    vlink_transport transport;
    const char *host;          /* numeric IPv4/IPv6; link-local IPv6 requires %interface or %index */
    const char *pairing_text;  /* NULL: connect an already paired endpoint */
    uint16_t udp_port;         /* zero: use pairing text port */
    uint16_t tcp_port;         /* zero: no TCP candidate */
    uint32_t timeout_ms;       /* total budget; zero: 12 s */
    uint32_t udp_timeout_ms;   /* AUTO fallback delay; zero: min(2 s, half budget) */
} vlink_dial_options;
#define VLINK_DIAL_OPTIONS_INIT {sizeof(vlink_dial_options), 1u, VLINK_TRANSPORT_AUTO, NULL, NULL, 0, 0, 0, 0}

/* Secure nodes only. OK means started, not connected. Strings are consumed
 * before return. Drive poll for CONNECTED or DISCONNECTED; close to cancel.
 * Until CONNECTED, writes and stream opens return busy (WOULD_BLOCK) without
 * queueing; retry after CONNECTED. Message reception can be enabled early.
 * AUTO keeps one session handle across fallback; on UDP success, a configured
 * TCP candidate is attached in the background without delaying CONNECTED. */
vlink_result vlink_dial(vlink_node *node, const vlink_dial_options *options, vlink_session **out);

/* ---- pairing (M1) ---- */

/* PT2 (IPv4), PT3 (external stream), or PT4 (IPv6), valid for `ttl_s` seconds.
 * For wildcard IPv6 or link-local listeners, supply host at dial time.
 * Caller frees with vlink_free(). NULL in plaintext mode. */
char *vlink_pairing_text(vlink_node *node, int ttl_s);
/* Invalidate the pending QR secret. Does not undo a handshake already started. */
void vlink_pairing_cancel(vlink_node *node);
/* Joins using the text: uses its one-time secret and expects its public key. */
const char *vlink_pair_with_text(vlink_node *node, const char *text, vlink_state_fn callback,
                                 void *ctx, vlink_session **out);
/* Same, but dial `host` instead of the address in the text (LAN/WAN tests). */
const char *vlink_pair_with_text_host(vlink_node *node, const char *text, const char *host,
                                      vlink_state_fn callback, void *ctx, vlink_session **out);
/* Carrier selection: dial over UDP first (lowest latency, no head-of-line
 * blocking); if the session does not open within `timeout_ms` (0 = 2000), or it
 * closes first, fall back to the TCP carrier. `udp_port` 0 uses the port from
 * the pairing text. Once UDP opens, try attaching TCP (up to 1 s) for ongoing
 * migration; attachment failure leaves UDP usable. `used_tcp` reports the
 * initial active carrier, not standby availability or later path changes. */
const char *vlink_pair_with_text_auto(vlink_node *node, const char *text, const char *host,
                                      uint16_t udp_port, uint16_t tcp_port, uint32_t timeout_ms,
                                      uint32_t settle_ms, int *used_tcp, vlink_state_fn callback,
                                      void *ctx, vlink_session **out);
/* Reserved path id for the reliable (TCP) carrier of a session. */
#define VLINK_PATH_TCP_ID 0x54435001u
/* Reserved even in builds without the optional relay module. */
#define VLINK_PATH_RELAY_ID 0x524c5901u
/* Attach a TCP carrier to an existing session: the connection keeps its keys and
 * the carrier becomes a path (validated by the session's own AEAD keys), so
 * traffic follows vlink_conn_tx_path() and can move between UDP and TCP without
 * a new handshake. After a successful attachment, unexpected disconnects
 * trigger nonblocking retries via vlink_poll while the session stays open. */
const char *vlink_session_attach_tcp(vlink_node *node, vlink_session *session, const char *host,
                                     uint16_t port);
/* Make the TCP carrier the active path (or go back to UDP with `on` = 0). */
int vlink_session_prefer_tcp(vlink_session *session, int on);
/* Cancel pending retries and drop TCP now (continue on any other path). */
void vlink_session_drop_tcp(vlink_session *session);
/* Pairing text over UDP with an explicit port (0 = the port in the text). */
const char *vlink_pair_with_text_port(vlink_node *node, const char *text, const char *host,
                                      uint16_t udp_port, vlink_state_fn callback, void *ctx,
                                      vlink_session **out);
/* Pairing text over the TCP carrier (host/port override both mandatory). */
const char *vlink_pair_with_text_tcp(vlink_node *node, const char *text, const char *host,
                                     uint16_t port, vlink_state_fn callback, void *ctx,
                                     vlink_session **out);
void vlink_free(char *s);

/* ---- compare-code pairing (mode 0x03) ---- */

/* Called once per side with the six-digit code the user must compare. */
typedef void (*vlink_sas_fn)(void *ctx, vlink_session *session, const char *code);
void vlink_node_set_sas(vlink_node *node, vlink_sas_fn callback, void *ctx);
const char *vlink_pair_with_sas(vlink_node *node, const char *host, uint16_t port,
                                vlink_state_fn callback, vlink_sas_fn sas_callback, void *ctx,
                                vlink_session **out);
/* The user compared the codes: 1 confirms, 0 rejects (the session closes). */
const char *vlink_sas_confirm(vlink_session *session, int accept);
/* 1 once the peer was recorded in the pairing table. */
int vlink_session_paired(vlink_session *session);


/* During poll. Secure paired reconnects (mode 1) are delivered OPEN after
 * identity admission, before CONNECTED. Pairing and plaintext sessions still
 * allow early setup: do not infer authentication from this callback alone. */
typedef void (*vlink_accept_fn)(void *ctx, vlink_session *session);
void vlink_node_set_accept(vlink_node *node, vlink_accept_fn callback, void *ctx);

/* Starts dialling; events arrive through callback during vlink_poll(). */
const char *vlink_connect(vlink_node *node, const char *host, uint16_t port, vlink_state_fn callback,
                          void *ctx, vlink_session **out);
/* Dial over a TCP carrier (docs/08): the same packets, length-prefixed on a
 * stream. Same handshake and pairing; one TCP connection carries one session. */
const char *vlink_connect_tcp(vlink_node *node, const char *host, uint16_t port,
                              vlink_state_fn callback, void *ctx, vlink_session **out);
void vlink_session_close(vlink_session *session);
vlink_session_state vlink_session_get_state(vlink_session *session);
/* Session pointers are node-owned. After CLOSED notification a new connection
 * may reuse the slot, including during the next poll. Retain before storing a
 * handle across calls that can create sessions. Each successful retain pins a
 * slot until a matching release. Release does not close the connection. Node
 * destruction invalidates ALL handles, even retained ones. Returns 0 on success. */
int vlink_session_retain(vlink_session *session);
int vlink_session_release(vlink_session *session);

/* Reliable, ordered bytes of stream 4 (the dialler's control stream). */
const char *vlink_session_send(vlink_session *session, const void *buf, size_t len);
size_t vlink_session_recv(vlink_session *session, void *buf, size_t cap);
/* Half-close: queued bytes still go out, then FIN; the peer reads EOF. */
const char *vlink_session_finish(vlink_session *session);
/* 1 once the peer's FIN arrived and every byte before it was read. */
int vlink_session_eof(vlink_session *session);

/* ---- lanes and application messages (M2) ---- */

enum { VLINK_LANE_C = 0, VLINK_LANE_R = 1, VLINK_LANE_T = 2, VLINK_LANE_B = 3 };

/* Unreliable lane (R or T). coalesce_key != 0 keeps only the newest value. */
const char *vlink_session_send_datagram(vlink_session *session, uint8_t lane, uint64_t coalesce_key,
                                        uint16_t ttl_ms, const void *data, size_t len);
size_t vlink_session_recv_datagram(vlink_session *session, uint8_t *lane, uint32_t *seq,
                                   void *buf, size_t cap);

/* Application message on the control stream: u32 len, u8 type, payload.
 * Opt in before polling. Do not mix framed and raw control-stream reads. */
#define VLINK_MESSAGE_MAX 65535u
vlink_result vlink_session_enable_messages(vlink_session *session);
vlink_result vlink_session_send_message_ex(vlink_session *session, uint8_t type,
                                           const void *payload, size_t len);
const char *vlink_session_send_message(vlink_session *session, uint8_t type, const void *payload,
                                       size_t len);
/* On short buffer, report required payload length without copying or consuming.
 * OK with *len == 0 is an empty message. type is optional. NULL buf requires cap 0. */
vlink_result vlink_session_recv_message_ex(vlink_session *session, uint8_t *type, void *buf,
                                           size_t cap, size_t *len);
/* Returns bytes copied; zero also covers short buffers and empty messages.
 * Use _ex to distinguish statuses. Both receive calls opt in to framed reads. */
size_t vlink_session_recv_message(vlink_session *session, uint8_t *type, void *buf, size_t cap);

/* Message types (docs/03 §2.3). */
enum {
    VLINK_MSG_OFFER = 0x01,
    VLINK_MSG_REQUEST = 0x02,
    VLINK_MSG_REVOKE = 0x03,
    VLINK_MSG_START = 0x10,
    VLINK_MSG_END = 0x12,
    VLINK_MSG_ERROR = 0x13,
    VLINK_MSG_CANCEL = 0x14,
    VLINK_MSG_AUDIO = 0x20,
    VLINK_MSG_TEXT = 0x21,
    VLINK_MSG_INPUT = 0x22,
    VLINK_MSG_FOCUS = 0x23,
    VLINK_MSG_LAYOUT = 0x24,
    VLINK_MSG_POINTER = 0x25,
    /* Path-quality probe: rides the control stream (so the connection tracks it
     * for RTT, loss and retransmission) and is filtered out by the node, so the
     * application never sees it. */
    VLINK_MSG_PROBE = 0x31,
    /* Protocol capability negotiation frame (v2): filtered out by the node,
     * exchanged automatically on framed VLINK_OPEN so modern peers unlock BDP
     * auto-tuning, CHAN_PRIO, CHAN_ABORT, varint channels, and multi-bridge
     * while legacy peers safely degrade to 64 KiB compatibility mode. */
    VLINK_MSG_CAPS = 0x32,
    VLINK_MSG_CHAN_OPEN = 0x50,
    VLINK_MSG_CHAN_DATA = 0x51,
    VLINK_MSG_CHAN_FIN = 0x52,
    VLINK_MSG_CHAN_RESULT = 0x53, /* lane R: absolute pointer total (veryLink) */
    VLINK_MSG_SERVICE_QUERY = 0x40,
    VLINK_MSG_SERVICE_LIST = 0x41,
    VLINK_MSG_CONTROL = 0x60,
    VLINK_MSG_INTERACTIVE = 0x61
};

/* Lane R helpers: pointer is an absolute running total, audio is timestamped. */
const char *vlink_send_pointer(vlink_session *session, int64_t x_total, int64_t y_total,
                               uint32_t t_ms);
const char *vlink_send_audio(vlink_session *session, uint64_t capture_us, uint32_t seq,
                             const void *data, size_t len);
/* Lane C helpers (reliable, ordered with each other). */
const char *vlink_send_text(vlink_session *session, const char *utf8, size_t len);
const char *vlink_send_input(vlink_session *session, const uint8_t *payload, size_t len);

/* ---- file transfer (M2, stream as request) ---- */

/* Sit on the bulk stream (id 8). Caller sends an OFFER message first so the
 * peer knows what is coming, then writes bytes and ends. */
const char *vlink_session_file_begin(vlink_session *session);
const char *vlink_session_file_write(vlink_session *session, const void *data, size_t len);
const char *vlink_session_file_end(vlink_session *session);
size_t vlink_session_file_read(vlink_session *session, void *buf, size_t cap);
int vlink_session_file_active(vlink_session *session);
int vlink_session_file_eof(vlink_session *session);
/* Contiguous peer-acknowledged send offset across transfers, not bytes queued. */
uint64_t vlink_session_file_acked(vlink_session *session);
/* Bytes that file_write will accept right now (writers chunk to this). */
size_t vlink_session_file_space(vlink_session *session);

/* ---- virtual TCP streams (M4) ---- */

typedef struct vlink_stream vlink_stream;

/* Server side: called when a peer opens `service`; return a stream to serve
 * it (or NULL to reject). The callback may hand the work to a TCP bridge. */
typedef vlink_stream *(*vlink_service_fn)(void *ctx, vlink_session *session,
                                          const char *service, uint8_t channel);
void vlink_node_set_service(vlink_node *node, vlink_service_fn callback, void *ctx);

/* Client side: opens a virtual stream to the peer's service. Wait for
 * vlink_stream_ready before writing; an older peer may reject native streams. */
const char *vlink_stream_open(vlink_session *session, const char *service, vlink_stream **out);
/* Server side: the stream for a channel, if the service accepted it. */
vlink_stream *vlink_stream_from_channel(vlink_session *session, uint8_t channel);

/* Atomic enqueue, at most 64 KiB per call. On "busy" retry the same bytes
 * after polling. Credit returns as the peer reads, not on network ACK. */
const char *vlink_stream_write(vlink_stream *stream, const void *data, size_t len);
size_t vlink_stream_read(vlink_stream *stream, void *buf, size_t cap);
const char *vlink_stream_close(vlink_stream *stream);
int vlink_stream_eof(vlink_stream *stream);
int vlink_stream_ready(vlink_stream *stream);
/* Set per-stream DRR scheduling priority weight (1..8; default 1, higher = faster dispatch)
 * and signal the peer so downlink responses inherit the same priority (bidirectional QoS). */
void vlink_stream_set_priority(vlink_stream *stream, uint8_t weight);
/* Immediately abort a stream (STOP_SENDING + RESET_STREAM semantics): discards buffered bytes,
 * notifies the peer via CHAN_ABORT to stop sending and close its backend socket, and frees slot. */
void vlink_stream_abort(vlink_stream *stream);

/* Live native stream only. Offsets count payload bytes, excluding FIN and
 * retries. peer_read is the last advertised offset, not a commit receipt.
 * queue_byte_ms integrates unsent bytes over node time (including bytes still
 * queued); divide by written after draining for mean local queue delay. */
typedef struct vlink_stream_stats {
    size_t struct_size;
    uint32_t stream_id;
    uint32_t write_space;
    uint64_t written, sent, acked, peer_read;
    uint64_t received, consumed; /* contiguous receive offset, application reads */
    uint64_t queue_byte_ms; /* saturates at UINT64_MAX */
    uint64_t window_blocks; /* write calls refused by the send window */
    uint64_t retransmits; /* fragments, including timeout probes */
} vlink_stream_stats;

/* Set out->struct_size to sizeof(*out) before calling. */
vlink_result vlink_stream_get_stats(const vlink_stream *stream, vlink_stream_stats *out);

#ifndef VLINK_OMIT_FORWARD
/* ---- TCP forwarding (M4) ---- */

/* A new or changed TCP target starts denied. Replacing the target also
 * disconnects existing bridges to the old target. Names: 1..31 bytes.
 * Numeric IPv4/IPv6 unicast, nonzero port. Stream readiness requires
 * a completed TCP connection (10 s connect budget), not just admission. */
const char *vlink_forward_add(vlink_node *node, const char *service, const char *target_host,
                              uint16_t target_port);
/* Replace a grant with one device ID (hex); NULL means any currently paired
 * peer. Existing bridges outside the new grant close immediately. */
const char *vlink_forward_allow(vlink_node *node, const char *service, const char *peer_pub_hex);
/* Restore default deny and close this service's bridges, not the session.
 * Bytes already passed to TCP or the session cannot be recalled. */
vlink_result vlink_forward_revoke(vlink_node *node, const char *service);
/* Revoke first, then release the target slot. Call on the node thread. */
vlink_result vlink_forward_remove(vlink_node *node, const char *service);
/* Live TCP bridges, including connecting and quiet streams. Node thread only. */
unsigned vlink_session_forward_count(const vlink_session *session);
/* Retire reverse listeners only; accepted forwards remain owned by the session. */
void vlink_session_stop_listeners(vlink_session *session);
/* Listen on a local TCP port; each accepted connection becomes a virtual
 * stream to the peer's `service`. port 0 picks an ephemeral port. Numeric
 * IPv4 or IPv6; :: is dual-stack. Requires this node's open session. Poll
 * retires the listener and its bridges when that session closes. */
const char *vlink_forward_listen(vlink_node *node, vlink_session *session, const char *host,
                                 uint16_t port, const char *service, uint16_t *actual_port);

/* Test helper: bridges currently in use (0 = all released). */
int vlink_node_debug_fwd_conns(vlink_node *node);
#endif

/* ---- multiple paths (M3) ---- */

/* Opt in on an open session. No discovery or traffic duplication. Interactive
 * nodes may attach one policy-approved TCP standby after a paired UDP win.
 * Notify RESUME before the first poll after suspension or a network change.
 * This revalidates existing carriers; if none answer, handle DISCONNECTED and
 * redial (vlink_link does this automatically). Never replays application calls. */
typedef enum {
    VLINK_ACTIVITY_DEFAULT = 0, VLINK_ACTIVITY_INTERACTIVE = 1,
    VLINK_ACTIVITY_BACKGROUND = 2, VLINK_ACTIVITY_RESUME = 3
} vlink_activity;
typedef struct vlink_path_quality {
    uint32_t id, rtt_ms, smoothed_ms, jitter_ms;
    uint64_t replies, misses, age_ms; /* age UINT64_MAX until a fresh sample */
    int active, warm; /* warm = recent round trip and eligible for failover */
} vlink_path_quality;
vlink_result vlink_session_set_activity(vlink_session *session, vlink_activity activity);
/* Outside callbacks. Applies to open and future sessions. RESUME is a one-shot
 * revalidation for existing sessions, INTERACTIVE for subsequent connections. */
vlink_result vlink_node_set_activity(vlink_node *node, vlink_activity activity);
/* Network cost hints for interactive nodes, not a firewall. Pass the current
 * flags on each update. CHANGED is an edge (new usable route), not a state.
 * Existing streams are retained. Call outside callbacks, then poll promptly. */
enum {
    VLINK_NET_METERED = 1, VLINK_NET_CONSTRAINED = 2, VLINK_NET_LOW_POWER = 4,
    VLINK_NET_UNAVAILABLE = 8, VLINK_NET_CHANGED = 16
};
vlink_result vlink_node_set_network(vlink_node *node, unsigned flags);
vlink_result vlink_session_path_quality(vlink_session *session, int index, vlink_path_quality *out);

int vlink_session_path_add(vlink_session *session, const char *host, uint16_t port,
                           uint32_t path_id);
int vlink_session_path_probe(vlink_session *session, uint32_t path_id);
int vlink_session_path_use(vlink_session *session, uint32_t path_id);
int vlink_session_path_count(vlink_session *session);
/* T4-3: duplicate Lane C traffic on the backup path (deduped by pn/offset). */
int vlink_session_set_redundant(vlink_session *session, int on, uint32_t backup_path_id);
int vlink_session_path_validated(vlink_session *session, int index);
uint32_t vlink_session_path_srtt(vlink_session *session, int index);

/* ---- LAN discovery (M3) ---- */

typedef struct vlink_peer_info {
    char public_key[65];
    char name[64];
    char addr[32]; /* dotted IPv4 of the advertiser */
    uint16_t port;
} vlink_peer_info;

/* Shadow metrics for the migration seam: a small JSON snapshot (docs/04 §8). */
int vlink_session_shadow_json(vlink_session *session, char *buf, size_t cap);

/* Diagnostics for tests and the status UI. */
typedef struct vlink_stats {
    uint64_t bytes_sent;
    uint64_t bytes_received;
    uint64_t packets_sent;
    uint64_t packets_received;
    uint64_t retransmits;
    uint64_t cwnd;
    uint64_t srtt_ms;
    uint64_t rto_ms;
    uint64_t lost_packets;
} vlink_stats;

void vlink_session_stats(vlink_session *session, vlink_stats *out);
/* Send a PING now (used to probe path quality before committing to a carrier). */
/* Negotiated session protocol capabilities (VLINK_MSG_CAPS bitmask). */
enum {
    VLINK_CAP_ABS_FLOW     = 1u << 0, /* absolute MAX_STREAM_DATA + RTT-gated BDP auto-tuning */
    VLINK_CAP_CHAN_PRIO    = 1u << 1, /* bidirectional DRR CHAN_PRIO (0x55) */
    VLINK_CAP_CHAN_ABORT   = 1u << 2, /* instant STOP_SENDING/RESET_STREAM CHAN_ABORT (0x56) */
    VLINK_CAP_VARINT_CH    = 1u << 3, /* varint channel IDs >= 256 */
    VLINK_CAP_MULTI_BRIDGE = 1u << 4, /* single-route multi-client relay bridging */
    VLINK_CAP_TIERED_AUTH  = 1u << 5  /* tiered guest/member/operator/admin authorization */
};
/* Returns the intersection of local & peer advertised capability flags (0 = legacy compat mode). */
uint32_t vlink_session_negotiated_caps(const vlink_session *session);

/* Zero-downtime hot-swap helpers:
 * - vlink_node_stop_accepting closes the listening TCP socket while preserving active sessions.
 * - vlink_session_send_drain sends a backward-compatible VLDRAIN advisory (over 0x31) telling
 *   clients to Make-Before-Break onto the newly launched instance without dropping in-flight streams. */
void vlink_node_stop_accepting(vlink_node *node);
/* Increments for each advisory, including a retry after a cancelled upgrade. */
uint32_t vlink_session_drain_generation(const vlink_session *session);
vlink_result vlink_session_send_drain(vlink_session *session, uint16_t grace_seconds);
int vlink_session_peer_draining(const vlink_session *session);
uint16_t vlink_session_peer_drain_grace(const vlink_session *session);
/* Returns 1 iff `session` is a relay-inner session carried over `via` with exact 12-byte `route`. */
int vlink_session_uses_relay(const vlink_session *session, const vlink_session *via,
                             const uint8_t route[12]);

void vlink_session_ping(vlink_session *session);
/* Send a tracked probe on the control stream (RTT/loss/retransmit are measured;
 * the peer's node drops it instead of delivering it to the application). */
const char *vlink_session_send_probe(vlink_session *session, uint32_t seq);

#ifdef __cplusplus
}
#endif

#endif /* VLINK_VLINK_H */
