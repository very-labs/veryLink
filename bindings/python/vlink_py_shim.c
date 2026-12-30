/*
 * Thin C11 FFI shim for Python ctypes bindings (bindings/python/verylink).
 *
 * Exposes flat, ABI-stable functions over libvlink_core (+ optional vlink_directory
 * and vlink_service) so Python never has to mirror complex C struct layouts across
 * platforms or architectures.
 */
#define _POSIX_C_SOURCE 200809L
#include <vlink/vlink.h>
#ifdef VLINK_PY_HAS_DIRECTORY
#include <vlink/directory.h>
#include <vlink/service.h>
#endif
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#if defined(_WIN32)
#define VLINK_PY_API __declspec(dllexport)
#else
#define VLINK_PY_API __attribute__((visibility("default")))
#endif

static uint64_t py_monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

VLINK_PY_API const char *vlink_py_version(void) {
    static char ver[32];
    snprintf(ver, sizeof(ver), "%d.%d.%d", VLINK_VERSION_MAJOR, VLINK_VERSION_MINOR, VLINK_VERSION_PATCH);
    return ver;
}

VLINK_PY_API int vlink_py_open_node(
    const char *identity_home,
    const char *bind_addr,
    uint16_t listen_port,
    uint16_t tcp_port,
    vlink_node **out_node
) {
    if (!out_node) return (int)VLINK_E_INVALID_ARGUMENT;
    *out_node = NULL;
    vlink_options opts = VLINK_OPTIONS_INIT;
    opts.config.identity_home = (identity_home && *identity_home) ? identity_home : NULL;
    opts.config.bind_addr = (bind_addr && *bind_addr) ? bind_addr : "127.0.0.1";
    opts.config.listen_port = listen_port;
    opts.config.tcp_port = tcp_port;
    return (int)vlink_open(&opts, out_node);
}

VLINK_PY_API void vlink_py_close_node(vlink_node *node) {
    if (node) vlink_node_close(node);
}

VLINK_PY_API const char *vlink_py_node_public_key(vlink_node *node) {
    return node ? vlink_node_public_key(node) : NULL;
}

VLINK_PY_API uint16_t vlink_py_node_udp_port(vlink_node *node) {
    return node ? vlink_node_udp_port(node) : 0;
}

VLINK_PY_API uint16_t vlink_py_node_tcp_port(vlink_node *node) {
    return node ? vlink_node_tcp_port(node) : 0;
}

VLINK_PY_API int vlink_py_node_poll(vlink_node *node, int timeout_ms) {
    return node ? vlink_poll(node, timeout_ms) : -1;
}

VLINK_PY_API int vlink_py_dial_tcp(
    vlink_node *node,
    const char *peer_id,
    const char *host,
    uint16_t tcp_port,
    uint32_t timeout_ms,
    vlink_session **out_session
) {
    if (!node || !peer_id || !host || !tcp_port || !out_session) return (int)VLINK_E_INVALID_ARGUMENT;
    *out_session = NULL;
    vlink_dial_options dial = VLINK_DIAL_OPTIONS_INIT;
    dial.transport = VLINK_TRANSPORT_TCP;
    dial.host = host;
    dial.tcp_port = tcp_port;
    dial.timeout_ms = timeout_ms ? timeout_ms : 5000u;
    vlink_session *sess = NULL;
    vlink_result rc = vlink_dial_peer(node, peer_id, &dial, &sess);
    if (rc != VLINK_OK) return (int)rc;
    if (vlink_session_retain(sess) != 0) {
        vlink_session_close(sess);
        return (int)VLINK_E_UNKNOWN;
    }
    uint64_t until = py_monotonic_ms() + dial.timeout_ms;
    while (vlink_session_get_state(sess) == VLINK_CONNECTING && py_monotonic_ms() < until) {
        if (vlink_poll(node, 10) < 0) break;
    }
    if (vlink_session_get_state(sess) != VLINK_OPEN) {
        vlink_session_close(sess);
        vlink_session_release(sess);
        return (int)VLINK_E_TIMEOUT;
    }
    *out_session = sess;
    return (int)VLINK_OK;
}

VLINK_PY_API int vlink_py_session_state(vlink_session *session) {
    return session ? (int)vlink_session_get_state(session) : (int)VLINK_CLOSED;
}

VLINK_PY_API void vlink_py_session_close(vlink_session *session) {
    if (!session) return;
    vlink_session_close(session);
    vlink_session_release(session);
}

VLINK_PY_API int vlink_py_service_key_valid(const char *key) {
#ifdef VLINK_PY_HAS_DIRECTORY
    return (key && vlink_service_key_valid(key)) ? 1 : 0;
#else
    (void)key;
    return 0;
#endif
}

VLINK_PY_API int vlink_py_dir_exchange(
    vlink_node *node,
    vlink_session *session,
    const char *gateway_id,
    const char *command,
    uint32_t timeout_ms,
    char *reply_buf,
    size_t reply_cap
) {
#ifdef VLINK_PY_HAS_DIRECTORY
    if (!node || !session || !gateway_id || !command || !reply_buf || reply_cap == 0) {
        return (int)VLINK_E_INVALID_ARGUMENT;
    }
    reply_buf[0] = '\0';
    vlink_directory *dir = NULL;
    vlink_result rc = vlink_directory_open(session, gateway_id, &dir);
    if (rc != VLINK_OK) return (int)rc;

    uint32_t wait_ms = timeout_ms ? timeout_ms : 5000u;
    rc = vlink_directory_request(dir, command, py_monotonic_ms(), wait_ms);
    if (rc == VLINK_OK) {
        char tmp[1024];
        for (;;) {
            rc = vlink_directory_step(dir, py_monotonic_ms(), tmp);
            if (rc == VLINK_OK) {
                snprintf(reply_buf, reply_cap, "%s", tmp);
                break;
            }
            if (rc != VLINK_E_WOULD_BLOCK || vlink_poll(node, 5) < 0) {
                if (rc == VLINK_E_WOULD_BLOCK) rc = VLINK_E_UNKNOWN;
                break;
            }
        }
    }
    vlink_directory_close(dir);
    return (int)rc;
#else
    (void)node; (void)session; (void)gateway_id; (void)command; (void)timeout_ms;
    (void)reply_buf; (void)reply_cap;
    return (int)VLINK_E_UNSUPPORTED;
#endif
}
