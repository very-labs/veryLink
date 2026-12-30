#ifndef VLINK_CORE_CONN_H
#define VLINK_CORE_CONN_H

#include <stddef.h>
#include <stdint.h>

#include "vlink/vlink.h"

/*
 * The M0 connection engine: one path, one stream (id 4), no crypto.
 *
 * It is deliberately socket-free and clock-free: the caller supplies packets
 * in and takes packets out. That keeps the state machine testable against a
 * deterministic lossy link, and it is what vlink_poll() will drive once the
 * node layer lands.
 *
 * M1 replaces the "first packet opens the connection" bootstrap with the
 * Noise handshake; everything else here (ACKs, RTO, retransmission, flow
 * control, reassembly) stays.
 */

typedef struct vlink_conn vlink_conn;

enum vlink_conn_role { VLINK_ROLE_DIALER = 0, VLINK_ROLE_ACCEPTOR = 1 };
enum vlink_conn_state { VLINK_CONN_CONNECTING = 0, VLINK_CONN_OPEN = 1, VLINK_CONN_CLOSED = 2 };

/* Called with a datagram to put on the wire; may be called several times. */
typedef void (*vlink_write_fn)(void *ctx, const uint8_t *pkt, size_t len);

#define VLINK_CONTROL_STREAM 4u
#define VLINK_XFER_STREAM 8u
#define VL_MUX_FIRST 16u
#ifndef VL_MUX_SLOTS
#define VL_MUX_SLOTS 64u
#endif
/* Every stream starts with a lean 64 KiB window (100% compatible with legacy peers and low-RAM
 * API/poster requests) and auto-tunes up to VL_MUX_MAX_WINDOW (default 2 MiB) based on consumption. */
#define VL_MUX_INITIAL_WINDOW 65536u
#define VL_MUX_WINDOW VL_MUX_INITIAL_WINDOW
#ifndef VL_MUX_MAX_WINDOW
#define VL_MUX_MAX_WINDOW (2u << 20) /* 2 MiB per-stream BDP auto-tuning ceiling */
#endif
#ifndef VLINK_CONN_MUX_MEM_CAP
#define VLINK_CONN_MUX_MEM_CAP (16u << 20) /* 16 MiB total per-connection mux RAM cap (OOM/Jetsam-safe) */
#endif

/* Registered by the ordered service handshake. The low bit identifies the
 * opener; IDs increase independently in each direction and are never reused. */
typedef struct vl_mux vl_mux;
vl_mux *vl_mux_open(vlink_conn *c, uint32_t sid);
void vl_mux_set_weight(vl_mux *stream, uint8_t weight);
void vl_mux_release(vl_mux *stream);
/* Set negotiated dynamic flow-control caps on this connection (compatibility shim:
 * legacy peers without VLINK_CAP_ABS_FLOW stay locked at 64 KiB / 1 MiB). */
void vlink_conn_set_flow_caps(vlink_conn *c, uint32_t max_stream_win, uint32_t max_conn_win);
/* Tighten per-connection mux memory cap (e.g. 512 KiB for iOS Keyboard Extension low_memory_profile). */
void vlink_conn_set_mux_mem_cap(vlink_conn *c, size_t max_bytes);
size_t vl_mux_read(vl_mux *stream, void *dst, size_t cap);
int vl_mux_eof(const vl_mux *stream);
uint64_t vl_mux_consumed(const vl_mux *stream);
const char *vl_mux_write(vl_mux *s, const void *data, size_t n, uint64_t now);
void vl_mux_stats(const vl_mux *s, uint64_t now, vlink_stream_stats *out);
void vl_mux_finish(vl_mux *s);
int vl_mux_finished(const vl_mux *s);
size_t vl_mux_available(const vl_mux *s);
#define VLINK_INITIAL_MAX_DATA (1u << 20) /* 1 MiB initial window (legacy-safe); dynamically grows via MAX_DATA */
#ifndef VLINK_MAX_CONN_WINDOW
#define VLINK_MAX_CONN_WINDOW (8u << 20) /* 8 MiB dynamic connection window (aligned with SND_CAP) */
#endif
#define VLINK_MAX_PACKET 1200u

/* Plaintext engine used by the deterministic simulations (M0). */
vlink_conn *vlink_conn_new(int role, uint64_t local_cid, uint64_t peer_cid, uint32_t mtu);

/*
 * Secure engine (M1): Noise XXpsk3 handshake, then every packet is sealed with
 * the direction key. `psk` is 32 bytes (all-zero for the paired/compare modes),
 * `mode` is the v2 mode byte, `name` goes into the device-info payload.
 */
typedef uint64_t (*vlink_conn_rand_fn)(void *ctx);

vlink_conn *vlink_conn_new_secure(int role, uint64_t local_cid, uint64_t peer_cid, uint32_t mtu,
                                  const uint8_t s_priv[32], const uint8_t *psk, uint8_t mode,
                                  const char *name, vlink_conn_rand_fn rng, void *rng_ctx);
/* Dialler: call once the probe/echo exchange is over. */
void vlink_conn_begin_handshake(vlink_conn *c);
/* Paired races stop after verifying Noise message 2. Only the selected
 * dialer may disclose its static key and finish the handshake. */
void vlink_conn_defer_finish(vlink_conn *c);
const uint8_t *vlink_conn_candidate_key(const vlink_conn *c);
int vlink_conn_commit_finish(vlink_conn *c, vlink_write_fn write, void *ctx, uint64_t now);
int vlink_conn_handshake_done(const vlink_conn *c);
int vlink_conn_is_secure(const vlink_conn *c);
/* The peer's static public key once the handshake has seen it, else NULL. */
const uint8_t *vlink_conn_peer_static(const vlink_conn *c);
uint8_t vlink_conn_mode(const vlink_conn *c);
/* Handshake hash, for the compare-code binding. */
void vlink_conn_handshake_hash(const vlink_conn *c, uint8_t out[64]);
void vlink_conn_free(vlink_conn *c);

int vlink_conn_state(const vlink_conn *c);
/* Ask for a PING on the next flush (path-quality probing). */
void vlink_conn_ping(vlink_conn *c);
/* 1 when the carrier under this conn is a reliable stream (TCP): retransmissions
 * stay, but they no longer count as a congestion signal. */
void vlink_conn_set_reliable(vlink_conn *c, int on);
/* Same, scoped to one path (index < 0 = the whole connection). Used when a
 * session carries both a UDP path and a TCP carrier. */
void vlink_conn_set_reliable_path(vlink_conn *c, int on, int path_index);
/* Add a path that needs no challenge/response: a carrier that is already
 * authenticated by the session's keys (a connected TCP stream). */
int vlink_conn_path_add_trusted(vlink_conn *c, uint32_t id);
/* Outgoing secondary carrier: do not route until a path response arrives. */
int vlink_conn_path_add_pending(vlink_conn *c, uint32_t id);
/* A carrier went away: take the path out of the running and move to another
 * validated one. Returns 0 when another path is available, -1 when this was the
 * last usable path (the caller then closes the connection). */
int vlink_conn_path_drop(vlink_conn *c, uint32_t id);
int vlink_conn_peer_open(const vlink_conn *c);
uint64_t vlink_conn_local_cid(const vlink_conn *c);
uint64_t vlink_conn_peer_cid(const vlink_conn *c);
/* Accceptors learn the dialler's CID from the first Initial packet. */
void vlink_conn_set_peer_cid(vlink_conn *c, uint64_t cid);

/* Queues bytes on the control stream. NULL on success; "busy" when the local
 * queue is full, "closed" once the stream is gone. */
const char *vlink_conn_queue(vlink_conn *c, const void *buf, size_t len);
const char *vlink_conn_queue_msg(vlink_conn *c, uint8_t type, const void *payload, size_t len);
const char *vlink_conn_queue_channel(vlink_conn *c, uint8_t channel, const void *data, size_t len);

/* Unreliable datagrams on lane 1 (realtime) or 2 (telemetry). A non-zero
 * coalesce_key replaces an older unsent datagram with the same key; ttl_ms
 * drops it if it cannot be sent in time. */
const char *vlink_conn_send_dgram(vlink_conn *c, uint8_t lane, uint64_t coalesce_key,
                                  uint16_t ttl_ms, uint64_t now, const void *data, size_t len);

/* Transfer stream (id 8): one bulk transfer at a time, opened on demand. */
const char *vlink_conn_xfer_open(vlink_conn *c);
const char *vlink_conn_xfer_write(vlink_conn *c, const void *buf, size_t len);
const char *vlink_conn_xfer_finish(vlink_conn *c);
size_t vlink_conn_xfer_read(vlink_conn *c, void *buf, size_t cap);
int vlink_conn_xfer_eof(const vlink_conn *c);
uint64_t vlink_conn_xfer_fin_count(const vlink_conn *c);
size_t vlink_conn_xfer_buffered(const vlink_conn *c);
size_t vlink_conn_xfer_space(const vlink_conn *c);
int vlink_conn_xfer_active(const vlink_conn *c);
int vlink_conn_xfer_done(const vlink_conn *c);
uint64_t vlink_conn_xfer_acked(const vlink_conn *c);

/* Path table: id 0 is the initial path, others are added by the path layer. */
int vlink_conn_path_add(vlink_conn *c, uint32_t id);
int vlink_conn_path_count(const vlink_conn *c);
uint32_t vlink_conn_path_id(const vlink_conn *c, int index);
int vlink_conn_path_validated(const vlink_conn *c, int index);
uint64_t vlink_conn_path_reply_ms(const vlink_conn *c, int index);
uint32_t vlink_conn_path_srtt(const vlink_conn *c, int index);
int vlink_conn_path_use(vlink_conn *c, uint32_t id);
int vlink_conn_path_probe(vlink_conn *c, uint32_t id, uint64_t now);
int vlink_conn_path_active(const vlink_conn *c);
vlink_result vl_conn_activity(vlink_conn *c, vlink_activity mode, uint64_t now);
void vl_conn_network(vlink_conn *c, unsigned flags, uint64_t now);
uint64_t vl_conn_wake_deadline(const vlink_conn *c);
int vl_conn_replace_standby(const vlink_conn *c, int i, uint64_t now);
vlink_result vl_conn_quality(const vlink_conn *c, int index, uint64_t now, vlink_path_quality *out);
int vlink_conn_tx_path(const vlink_conn *c);
int vlink_conn_current_path(const vlink_conn *c);
int vlink_conn_last_rx_path(const vlink_conn *c);
int vlink_conn_last_rx_ok(const vlink_conn *c);
/* Why the last path switch happened (docs/06 §7). */
const char *vlink_conn_policy_reason(const vlink_conn *c);
int vlink_conn_set_redundant(vlink_conn *c, int on, uint32_t backup_path_id);
uint64_t vlink_conn_local_cid(const vlink_conn *c);
/* Copies out the next received datagram; returns its payload length, or 0. */
size_t vlink_conn_recv_dgram(vlink_conn *c, uint8_t *lane, uint32_t *seq, void *buf, size_t cap);
/* Returns full length without consuming if cap is short; SIZE_MAX if absent. */
size_t vlink_conn_recv_lane(vlink_conn *c, uint8_t lane, void *buf, size_t cap);

/* Copies out received bytes; 0 means "nothing available right now". */
size_t vlink_conn_read(vlink_conn *c, void *buf, size_t cap);

/* Sends CONNECTION_CLOSE (once, with `code`) and marks it closed. */
void vlink_conn_close(vlink_conn *c, uint16_t code, const char *reason);

/* Half-close: no more data after what is already queued; the peer sees EOF. */
const char *vlink_conn_finish(vlink_conn *c);
/* 1 once the peer's FIN has arrived and every byte before it was consumed. */
int vlink_conn_eof(const vlink_conn *c);
uint16_t vlink_conn_close_code(const vlink_conn *c);

/* Feeds one received packet. Returns 0, or -1 if the packet killed the
 * connection. */
int vlink_conn_input(vlink_conn *c, uint64_t now_ms, const uint8_t *pkt, size_t len);

/* Sends whatever is allowed by cwnd, pacing and flow control. */
int vlink_conn_flush(vlink_conn *c, uint64_t now_ms, vlink_write_fn write, void *ctx);

/* Connections sharing one UDP socket. The caller retains the rotation cursor
 * between polls; per-connection byte debt survives changes of slot order. */
typedef struct vl_egress_peer {
    vlink_conn *conn;
    void *ctx;
} vl_egress_peer;
int vl_egress_flush(const vl_egress_peer *peers, unsigned count, unsigned *cursor,
                    uint64_t now, vlink_write_fn write);

/* Runs timers: RTO retransmission, close retransmission. */
int vlink_conn_tick(vlink_conn *c, uint64_t now_ms, vlink_write_fn write, void *ctx);

/* Milliseconds until the next timer, or -1. */
int vlink_conn_timeout_ms(const vlink_conn *c, uint64_t now_ms);

void vlink_conn_get_stats(const vlink_conn *c, vlink_stats *out);
int vl_conn_control_drained(const vlink_conn *c);

/* Empty string while the connection is alive. */
const char *vlink_conn_close_reason(const vlink_conn *c);

typedef struct vlink_conn_dbg {
    uint64_t sbase, slen, snd_nxt, snd_max;
    uint64_t next_q32;
    uint32_t cwnd;
    int pacer_ready;
    int ninflight;
    /* transfer stream (id 8) state, for long-transfer diagnostics */
    uint64_t xsnd_max, xsnd_nxt, xsbase, xrcv_max, xrcv_next;
    uint64_t xfer_read, ctrl_read;
    size_t xrlen, xslen;
    int xfer_active;
    uint32_t srtt, latest_rtt, rttvar, rto;
    uint64_t fast_retx, rto_retx, spurious_retx;
    uint64_t pacer_blocked;
    int unacked_xfer;
    uint64_t first_unacked_off;
    uint32_t first_unacked_pn;
    uint8_t first_unacked_retx;
    uint8_t first_unacked_lost;
} vlink_conn_dbg;
void vlink_conn_debug(const vlink_conn *c, uint64_t now_ms, vlink_conn_dbg *out);

#endif
