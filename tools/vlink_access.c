/* A single authenticated gateway service. Never accept a client-supplied target. */
#define _POSIX_C_SOURCE 200809L
#include <vlink/directory.h>
#include <vlink/named.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t stopped;
static void stop(int signo) { (void)signo; stopped = 1; }

static uint64_t now(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) exit(1);
    return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
}

static int serve(vlink_node *node, vlink_named *link, const char *gateway, const char *name,
                 uint16_t listen_port) {
    vlink_directory *dir = NULL;
    char route[32] = {0};
    uint64_t due = 0;
    int pending = 0;
    while (!stopped) {
        if (vlink_poll(node, 4) < 0) break;
        uint64_t t = now();
        if (vlink_named_step(link, t)) break;
        vlink_session *s = vlink_named_session(link);
        if (!s) continue;
        if (!dir && vlink_directory_open(s, gateway, &dir)) break;
        if (!pending && t >= due) {
            vlink_directory_command cmd = {.op = VLINK_DIR_RESOLVE, .service = name};
            if (vlink_directory_submit(dir, &cmd, t, 5000)) break;
            pending = 1;
        }
        if (!pending) continue;
        vlink_directory_reply reply;
        vlink_result rc = vlink_directory_step_typed(dir, t, &reply);
        if (rc == VLINK_E_WOULD_BLOCK) continue;
        if (rc || reply.status != VLINK_DIR_OK || !reply.alias[0]) break;
        if (!route[0]) {
            uint16_t port;
            strcpy(route, reply.alias);
            if (vlink_forward_listen(node, s, "127.0.0.1", listen_port, route, &port)) break;
            printf("READY %u\n", (unsigned)port);
            fflush(stdout);
        } else if (strcmp(route, reply.alias)) break;
        pending = 0;
        /* Lost grants close the remote session. Revalidate as a fallback. */
        due = t + 30000;
    }
    vlink_directory_close(dir);
    return stopped ? 0 : 1;
}

static int pump_forward_stdio(vlink_node *node, vlink_named *link, vlink_session *direct_sess,
                              uint16_t port) {
    int cfd = socket(AF_INET, SOCK_STREAM, 0);
    if (cfd < 0) return 1;
    int one = 1;
    (void)setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    int cfl = fcntl(cfd, F_GETFL, 0);
    if (cfl >= 0) (void)fcntl(cfd, F_SETFL, cfl | O_NONBLOCK);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    (void)inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
    int cfd_connected = 0;
    int crc = connect(cfd, (struct sockaddr *)&sa, sizeof sa);
    if (crc == 0) {
        cfd_connected = 1;
    } else if (errno != EINPROGRESS) {
        close(cfd);
        return 1;
    }

    int fl = fcntl(STDIN_FILENO, F_GETFL, 0);
    if (fl >= 0) (void)fcntl(STDIN_FILENO, F_SETFL, fl | O_NONBLOCK);

    uint8_t inbuf[16384], outbuf[16384];
    size_t in_off = 0, in_len = 0;
    int stdin_eof = 0, shut_wr = 0, rc_exit = 1;

    while (!stopped) {
        if (vlink_poll(node, 4) < 0) break;
        if (link && vlink_named_step(link, now())) break;
        if (direct_sess && vlink_session_get_state(direct_sess) != VLINK_OPEN) break;

        if (!cfd_connected) {
            struct pollfd cpfd = {.fd = cfd, .events = POLLOUT, .revents = 0};
            if (poll(&cpfd, 1, 0) > 0) {
                int so_err = 0;
                socklen_t slen = sizeof so_err;
                if (getsockopt(cfd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) break;
                cfd_connected = 1;
            }
            continue;
        }

        struct pollfd pfds[2];
        pfds[0].fd = cfd;
        pfds[0].events = POLLIN | (in_off < in_len ? POLLOUT : 0);
        pfds[0].revents = 0;
        pfds[1].fd = (!stdin_eof && in_off == in_len) ? STDIN_FILENO : -1;
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;
        if (poll(pfds, 2, 0) > 0) {
            if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
                ssize_t got = recv(cfd, outbuf, sizeof outbuf, 0);
                if (got > 0) {
                    size_t off = 0;
                    while (off < (size_t)got) {
                        ssize_t w = write(STDOUT_FILENO, outbuf + off, (size_t)got - off);
                        if (w < 0) {
                            if (errno == EINTR) continue;
                            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                                struct pollfd wpfd = {.fd = STDOUT_FILENO, .events = POLLOUT, .revents = 0};
                                if (stopped) goto done;
                                int wr = poll(&wpfd, 1, 10);
                                if (wr < 0 && errno != EINTR) goto done;
                                if (wr > 0 && (wpfd.revents & (POLLERR | POLLHUP))) goto done;
                                continue;
                            }
                            goto done;
                        }
                        off += (size_t)w;
                    }
                } else if (got == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                    rc_exit = (got == 0) ? 0 : 1;
                    break;
                }
            }
            if (pfds[1].fd >= 0 && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR))) {
                ssize_t r = read(STDIN_FILENO, inbuf, sizeof inbuf);
                if (r > 0) {
                    in_off = 0;
                    in_len = (size_t)r;
                } else if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                    stdin_eof = 1;
                }
            }
            if (in_off < in_len) {
                ssize_t sent = send(cfd, inbuf + in_off, in_len - in_off, 0);
                if (sent > 0) {
                    in_off += (size_t)sent;
                    if (in_off == in_len) in_off = in_len = 0;
                } else if (sent < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                    break;
                }
            } else if (stdin_eof && !shut_wr) {
                (void)shutdown(cfd, SHUT_WR);
                shut_wr = 1;
            }
        }
    }
done:
    close(cfd);
    return stopped ? 0 : rc_exit;
}

static int serve_stdio(vlink_node *node, vlink_named *link, const char *gateway, const char *name) {
    vlink_directory *dir = NULL;
    int pending = 0, rc_exit = 1;
    uint16_t port = 0;

    while (!stopped) {
        if (vlink_poll(node, 4) < 0) break;
        uint64_t t = now();
        if (vlink_named_step(link, t)) break;
        vlink_session *s = vlink_named_session(link);
        if (!s) continue;
        if (!dir && vlink_directory_open(s, gateway, &dir)) break;
        if (!pending) {
            vlink_directory_command cmd = {.op = VLINK_DIR_RESOLVE, .service = name};
            if (vlink_directory_submit(dir, &cmd, t, 5000)) break;
            pending = 1;
        }
        vlink_directory_reply reply;
        vlink_result rc = vlink_directory_step_typed(dir, t, &reply);
        if (rc == VLINK_E_WOULD_BLOCK) continue;
        if (rc || reply.status != VLINK_DIR_OK || !reply.alias[0]) break;
        if (vlink_forward_listen(node, s, "127.0.0.1", 0, reply.alias, &port)) break;
        rc_exit = pump_forward_stdio(node, link, NULL, port);
        break;
    }
    vlink_directory_close(dir);
    return stopped ? 0 : rc_exit;
}

static int run_direct_stdio(const char *home, const char *peer_ip, uint16_t port,
                            const char *peer_id, const char *service) {
    struct stat st;
    if (chdir(home) || stat(".", &st) || st.st_uid != geteuid() || (st.st_mode & 077) ||
        lstat("identity", &st) || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
        (st.st_mode & 077)) return 2;
    vlink_options opts = VLINK_OPTIONS_INIT;
    opts.config.bind_addr = strchr(peer_ip, ':') ? "::" :
        (strcmp(peer_ip, "127.0.0.1") == 0 ? "127.0.0.1" : "0.0.0.0");
    opts.config.identity_home = ".";
    vlink_node *node = NULL;
    if (vlink_open(&opts, &node)) return 1;
    vlink_dial_options dopts = VLINK_DIAL_OPTIONS_INIT;
    dopts.host = peer_ip;
    dopts.udp_port = port;
    dopts.tcp_port = port;
    dopts.timeout_ms = 12000;
    dopts.udp_timeout_ms = 400;
    vlink_session *sess = NULL;
    int rc = 1;
    vlink_result drc = vlink_dial_peer(node, peer_id, &dopts, &sess);
    if (drc != VLINK_OK || !sess) {
        fprintf(stderr, "vlink-access: dial failed (%d)\n", (int)drc);
    } else {
        uint64_t deadline = now() + 12000;
        while (!stopped && now() < deadline) {
            if (vlink_poll(node, 4) < 0) break;
            vlink_session_state st_now = vlink_session_get_state(sess);
            if (st_now == VLINK_OPEN) {
                uint16_t lport = 0;
                const char *ferr = vlink_forward_listen(node, sess, "127.0.0.1", 0, service, &lport);
                if (ferr) fprintf(stderr, "vlink-access: forward_listen failed (%s)\n", ferr);
                else rc = pump_forward_stdio(node, NULL, sess, lport);
                break;
            }
            if (st_now == VLINK_CLOSED) {
                fprintf(stderr, "vlink-access: session closed before open\n");
                break;
            }
        }
        vlink_session_close(sess);
    }
    vlink_node_close(node);
    return stopped ? 0 : rc;
}

static void on_direct_accept(void *ctx, vlink_session *s) {
    (void)ctx;
    (void)s;
}

static int run_direct_serve(const char *home, const char *bind_ip, uint16_t bind_port,
                            const char *service, const char *target_ip, uint16_t target_port,
                            const char *allow_peer) {
    struct stat st;
    if (chdir(home) || stat(".", &st) || st.st_uid != geteuid() || (st.st_mode & 077) ||
        lstat("identity", &st) || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
        (st.st_mode & 077)) return 2;
    vlink_options opts = VLINK_OPTIONS_INIT;
    opts.config.bind_addr = bind_ip;
    opts.config.listen_port = bind_port;
    opts.config.tcp_port = bind_port;
    opts.config.identity_home = ".";
    vlink_node *node = NULL;
    if (vlink_open(&opts, &node)) return 1;
    vlink_node_set_accept(node, on_direct_accept, NULL);
    if (vlink_forward_add(node, service, target_ip, target_port)) {
        vlink_node_close(node);
        return 1;
    }
    if (allow_peer && *allow_peer) {
        if (vlink_forward_allow(node, service, allow_peer)) {
            vlink_node_close(node);
            return 1;
        }
    }
    printf("READY %u\n", (unsigned)bind_port);
    fflush(stdout);
    while (!stopped) {
        if (vlink_poll(node, 25) < 0) break;
    }
    vlink_node_close(node);
    return 0;
}

static int parse_port(const char *s, uint16_t *out) {
    if (!s || !*s || strlen(s) > 5 || s[strspn(s, "0123456789")]) return 0;
    unsigned long v = strtoul(s, NULL, 10);
    if (!v || v > 65535) return 0;
    *out = (uint16_t)v;
    return 1;
}

int main(int argc, char **argv) {
    signal(SIGINT, stop);
    signal(SIGTERM, stop);
    signal(SIGPIPE, SIG_IGN);
    umask(0077);

    if (argc >= 2 && strcmp(argv[1], "--direct-stdio") == 0) {
        uint16_t p = 0;
        if (argc != 7 || !parse_port(argv[4], &p) || strlen(argv[5]) != 64 || !*argv[6] || strlen(argv[6]) > 31) {
            fprintf(stderr, "usage: vlink-access --direct-stdio HOME PEER_IP PORT PEER_ID SERVICE\n");
            return 2;
        }
        return run_direct_stdio(argv[2], argv[3], p, argv[5], argv[6]);
    }
    if (argc >= 2 && strcmp(argv[1], "--direct-serve") == 0) {
        uint16_t bp = 0, tp = 0;
        if ((argc != 8 && argc != 9) || !parse_port(argv[4], &bp) ||
            !*argv[5] || strlen(argv[5]) > 31 || !parse_port(argv[7], &tp)) {
            fprintf(stderr, "usage: vlink-access --direct-serve HOME BIND_IP PORT SERVICE TARGET_IP TARGET_PORT [ALLOW_PEER_HEX]\n");
            return 2;
        }
        return run_direct_serve(argv[2], argv[3], bp, argv[5], argv[6], tp, argc == 9 ? argv[8] : NULL);
    }

    int stdio_mode = 0;
    if (argc >= 2 && strcmp(argv[1], "--stdio") == 0) {
        stdio_mode = 1;
        argc--;
        argv++;
    }
    uint16_t port = 0, listen_port = 0;
    if ((stdio_mode ? argc != 8 : (argc != 8 && argc != 9)) || !parse_port(argv[3], &port) ||
        !vlink_service_name_valid(argv[6]) || !vlink_service_name_valid(argv[7]) ||
        (!stdio_mode && argc == 9 && !parse_port(argv[8], &listen_port))) {
        fprintf(stderr,
                "usage:\n"
                "  vlink-access [--stdio] HOME RELAY_IP PORT RELAY_ID NAS_ID ROUTE SERVICE [LOOPBACK_PORT]\n"
                "  vlink-access --direct-stdio HOME PEER_IP PORT PEER_ID SERVICE\n"
                "  vlink-access --direct-serve HOME BIND_IP PORT SERVICE TARGET_IP TARGET_PORT [ALLOW_PEER_HEX]\n");
        return 2;
    }
    struct stat st;
    if (chdir(argv[1]) || stat(".", &st) || st.st_uid != geteuid() ||
        (st.st_mode & 077) || lstat("identity", &st) || !S_ISREG(st.st_mode) ||
        st.st_uid != geteuid() || (st.st_mode & 077)) return 2;
    vlink_options opts = VLINK_OPTIONS_INIT;
    opts.config.bind_addr = strcmp(argv[2], "127.0.0.1") == 0 ? "127.0.0.1" : "0.0.0.0";
    opts.config.identity_home = ".";
    vlink_node *node;
    if (vlink_open(&opts, &node)) return 1;
    vlink_named *link = NULL;
    int rc = 1;
    if (!vlink_named_start_session(node, VLINK_NAMED_DIAL, argv[2], port, argv[4],
                                   argv[5], argv[6], now(), &link)) {
        rc = stdio_mode
            ? serve_stdio(node, link, argv[5], argv[7])
            : serve(node, link, argv[5], argv[7], listen_port);
    }
    vlink_named_close(link);
    vlink_node_close(node);
    return rc;
}
