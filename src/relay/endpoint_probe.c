#define _POSIX_C_SOURCE 200809L
#include "vlink_relay/endpoint_probe.h"

#ifdef _WIN32
#include <stdio.h>
#include <string.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#endif

static const uint8_t k_stun_magic[4] = {0x21u, 0x12u, 0xA4u, 0x42u};

int vlink_ep_probe_build_stun_req(uint8_t out[20], const uint8_t txid[12]) {
    if (!out || !txid) return -1;
    out[0] = 0x00u; out[1] = 0x01u; /* Binding Request */
    out[2] = 0x00u; out[3] = 0x00u; /* Message length = 0 */
    memcpy(out + 4, k_stun_magic, 4u);
    memcpy(out + 8, txid, 12u);
    return 0;
}

int vlink_ep_probe_validate_stun_resp(const uint8_t *buf, size_t len,
                                      const uint8_t expected_txid[12]) {
    if (!buf || !expected_txid || len < 20u) return 0;
    if (buf[0] != 0x01u || buf[1] != 0x01u) return 0; /* Binding Success Response */
    size_t msg_len = ((size_t)buf[2] << 8) | (size_t)buf[3];
    if ((msg_len & 3u) != 0u || 20u + msg_len != len) return 0;
    if (memcmp(buf + 4, k_stun_magic, 4u) != 0) return 0;
    return memcmp(buf + 8, expected_txid, 12u) == 0 ? 1 : 0;
}

int vlink_ep_is_private_lan_ipv4(const char *host) {
    if (!host || !*host) return 0;
    unsigned oct[4] = {0, 0, 0, 0};
    const char *p = host;
    for (int i = 0; i < 4; ++i) {
        if (*p < '0' || *p > '9') return 0;
        if (p[0] == '0' && p[1] >= '0' && p[1] <= '9') return 0; /* reject leading zeros */
        unsigned v = 0;
        int digits = 0;
        while (*p >= '0' && *p <= '9') {
            v = v * 10u + (unsigned)(*p - '0');
            ++p;
            if (++digits > 3 || v > 255u) return 0;
        }
        oct[i] = v;
        if (i < 3) {
            if (*p != '.') return 0;
            ++p;
        } else {
            if (*p != '\0') return 0;
        }
    }
    if (oct[0] == 10u) return 1;
    if (oct[0] == 172u && oct[1] >= 16u && oct[1] <= 31u) return 1;
    if (oct[0] == 192u && oct[1] == 168u) return 1;
    if (oct[0] == 127u && oct[1] == 0u && oct[2] == 0u && oct[3] == 1u) return 1;
    return 0;
}

int vlink_ep_is_safe_host(const char *host) {
    if (!host || !*host) return 0;
    size_t len = 0;
    for (const char *p = host; *p; ++p) {
        unsigned char c = (unsigned char)*p;
        int ok = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
                 (c >= 'a' && c <= 'z') || c == '.' || c == '-';
        if (!ok || ++len > 64u) return 0;
    }
    return 1;
}

int vlink_ep_is_valid_pin(const char *pin) {
    if (!pin) return 0;
    for (int i = 0; i < 6; ++i) {
        if (pin[i] < '0' || pin[i] > '9') return 0;
    }
    return pin[6] == '\0' ? 1 : 0;
}

#ifdef _WIN32
int vlink_ep_probe_host(const char *host, uint16_t port, uint32_t timeout_ms,
                        vlink_ep_probe_result *out) {
    (void)timeout_ms;
    if (!out) return -1;
    memset(out, 0, sizeof *out);
    out->kind = VLINK_EP_PROBE_UNREACHABLE;
    out->trusted = 0;
    if (!host || !*host || port == 0u) {
        snprintf(out->note, sizeof out->note, "Invalid host or port.");
        return 0;
    }
    snprintf(out->note, sizeof out->note, "Endpoint socket probe not yet implemented on Win32.");
    return 0;
}
#else

static uint64_t monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int random_txid(uint8_t out[12]) {
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        size_t got = 0;
        while (got < 12u) {
            ssize_t n = read(fd, out + got, 12u - got);
            if (n <= 0) {
                if (errno == EINTR) continue;
                break;
            }
            got += (size_t)n;
        }
        close(fd);
        if (got == 12u) return 1;
    }
    return 0;
}

static int poll_remaining(struct pollfd *pfd, uint64_t deadline_ms) {
    for (;;) {
        uint64_t now = monotonic_ms();
        if (now >= deadline_ms) return 0;
        uint64_t rem = deadline_ms - now;
        int wait_ms = (rem > 0x7fffffffULL) ? 0x7fffffff : (int)rem;
        int pr = poll(pfd, 1, wait_ms);
        if (pr < 0 && errno == EINTR) continue;
        return pr;
    }
}

static int probe_stun(const struct addrinfo *res, uint64_t deadline_ms, uint32_t *out_rtt_ms) {
    uint8_t txid[12], req[20], resp[1500];
    if (!random_txid(txid) || vlink_ep_probe_build_stun_req(req, txid) != 0) return 0;

    int found = 0;
    for (const struct addrinfo *it = res; it && !found; it = it->ai_next) {
        if (monotonic_ms() >= deadline_ms) break;
        int fd = socket(it->ai_family, SOCK_DGRAM, 0);
        if (fd < 0) continue;
        int fl = fcntl(fd, F_GETFL, 0);
        if (fl >= 0) (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
        uint64_t t0 = monotonic_ms();
        if (sendto(fd, req, sizeof req, 0, it->ai_addr, it->ai_addrlen) == (ssize_t)sizeof req) {
            struct pollfd pfd = {.fd = fd, .events = POLLIN, .revents = 0};
            int pr = poll_remaining(&pfd, deadline_ms);
            if (pr > 0 && (pfd.revents & POLLIN)) {
                ssize_t n = recv(fd, resp, sizeof resp, 0);
                if (n >= 20 && vlink_ep_probe_validate_stun_resp(resp, (size_t)n, txid)) {
                    uint64_t dt = monotonic_ms() - t0;
                    if (out_rtt_ms) *out_rtt_ms = (dt > 0xffffffffULL) ? 0xffffffffu : (uint32_t)dt;
                    found = 1;
                }
            }
        }
        close(fd);
    }
    return found;
}

static int probe_tcp(const struct addrinfo *res, uint64_t deadline_ms, uint32_t *out_rtt_ms) {
    int found = 0;
    for (const struct addrinfo *it = res; it && !found; it = it->ai_next) {
        if (monotonic_ms() >= deadline_ms) break;
        int fd = socket(it->ai_family, SOCK_STREAM, 0);
        if (fd < 0) continue;
        int fl = fcntl(fd, F_GETFL, 0);
        if (fl >= 0) (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
        uint64_t t0 = monotonic_ms();
        int rc = connect(fd, it->ai_addr, it->ai_addrlen);
        if (rc == 0) {
            uint64_t dt = monotonic_ms() - t0;
            if (out_rtt_ms) *out_rtt_ms = (dt > 0xffffffffULL) ? 0xffffffffu : (uint32_t)dt;
            found = 1;
        } else if (errno == EINPROGRESS) {
            struct pollfd pfd = {.fd = fd, .events = POLLOUT, .revents = 0};
            int pr = poll_remaining(&pfd, deadline_ms);
            if (pr > 0 && (pfd.revents & (POLLOUT | POLLERR | POLLHUP))) {
                int soerr = 0;
                socklen_t sl = sizeof soerr;
                if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sl) == 0 && soerr == 0) {
                    uint64_t dt = monotonic_ms() - t0;
                    if (out_rtt_ms) *out_rtt_ms = (dt > 0xffffffffULL) ? 0xffffffffu : (uint32_t)dt;
                    found = 1;
                }
            }
        }
        close(fd);
    }
    return found;
}

int vlink_ep_probe_host(const char *host, uint16_t port, uint32_t timeout_ms,
                        vlink_ep_probe_result *out) {
    if (!out) return -1;
    memset(out, 0, sizeof *out);
    out->kind = VLINK_EP_PROBE_UNREACHABLE;
    out->trusted = 0;

    if (!host || !*host || port == 0u) {
        snprintf(out->note, sizeof out->note, "Invalid host or port.");
        return 0;
    }

    if (timeout_ms < 200u) timeout_ms = 200u;
    if (timeout_ms > 5000u) timeout_ms = 5000u;
    uint64_t start_ms = monotonic_ms();
    uint64_t total_deadline = start_ms + (uint64_t)timeout_ms;
    uint64_t stun_deadline = start_ms + (uint64_t)(timeout_ms / 2u);

    char pbuf[16];
    snprintf(pbuf, sizeof pbuf, "%u", (unsigned)port);
    struct addrinfo hints;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    struct addrinfo *udp_res = NULL;
    if (getaddrinfo(host, pbuf, &hints, &udp_res) == 0 && udp_res) {
        uint32_t rtt = 0;
        if (probe_stun(udp_res, stun_deadline, &rtt)) {
            freeaddrinfo(udp_res);
            out->kind = VLINK_EP_PROBE_STUN_SERVER;
            out->rtt_ms = rtt;
            out->trusted = 0;
            snprintf(out->note, sizeof out->note,
                     "STUN responder detected (untrusted). Do not assume relay capability or identity.");
            return 0;
        }
        freeaddrinfo(udp_res);
    }

    if (monotonic_ms() < total_deadline) {
        memset(&hints, 0, sizeof hints);
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        struct addrinfo *tcp_res = NULL;
        if (getaddrinfo(host, pbuf, &hints, &tcp_res) == 0 && tcp_res) {
            uint32_t rtt = 0;
            if (probe_tcp(tcp_res, total_deadline, &rtt)) {
                freeaddrinfo(tcp_res);
                out->kind = VLINK_EP_PROBE_TCP_REACHABLE;
                out->rtt_ms = rtt;
                out->trusted = 0;
                snprintf(out->note, sizeof out->note,
                         "TCP reachable (untrusted). Pin gatewayID/relayID before connecting.");
                return 0;
            }
            freeaddrinfo(tcp_res);
        }
    }

    snprintf(out->note, sizeof out->note, "No STUN or TCP response within timeout.");
    return 0;
}
#endif
