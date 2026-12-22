/* Stdio adapter for the local management console. Only paired reconnects.
 * No command-line secrets, auto-retry or shell expansion. */
#define _POSIX_C_SOURCE 200809L
#include <vlink/directory.h>
#include <vlink/service.h>
#include <vlink/vlink.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static uint64_t milliseconds(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) exit(1);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

static int exchange(vlink_node *node, vlink_directory *dir, const char *line) {
    if (vlink_directory_request(dir, line, milliseconds(), 5000)) return 1;
    char reply[1024];
    for (;;) {
        vlink_result rc = vlink_directory_step(dir, milliseconds(), reply);
        if (rc == VLINK_OK) return puts(reply) < 0 || fflush(stdout) != 0;
        if (rc != VLINK_E_WOULD_BLOCK || vlink_poll(node, 5) < 0) return 1;
    }
}

static int serve(vlink_node *node, vlink_session *s, vlink_directory *dir) {
    if (puts("READY") < 0 || fflush(stdout)) return 1;
    struct pollfd fd = {.fd = STDIN_FILENO, .events = POLLIN};
    char line[513], input[1024];
    size_t used = 0;
    int drain_logged = 0;
    for (;;) {
        if (vlink_poll(node, 0) < 0 || vlink_session_get_state(s) != VLINK_OPEN) return 1;
        if (!drain_logged && vlink_session_peer_draining(s)) {
            drain_logged = 1;
            fprintf(stderr, "DRAINING %u\n", (unsigned)vlink_session_peer_drain_grace(s));
            fflush(stderr);
        }
        int ready = poll(&fd, 1, 25);
        if (ready < 0 && errno == EINTR) continue;
        if (ready < 0 || (fd.revents & (POLLERR | POLLNVAL))) return 1;
        if (!ready) continue;
        ssize_t n = read(STDIN_FILENO, input, sizeof input);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return n < 0 || used != 0;
        for (ssize_t i = 0; i < n; ++i) {
            if (input[i] == '\n') {
                line[used] = 0;
                if (!used || exchange(node, dir, line)) return 1;
                used = 0;
            } else {
                if (input[i] < 32 || input[i] > 126 || used == sizeof line - 1) return 1;
                line[used++] = input[i];
            }
        }
    }
}

int main(int argc, char **argv) {
    if (argc != 5 || !*argv[2] || !*argv[3] || strlen(argv[3]) > 5 ||
        argv[3][strspn(argv[3], "0123456789")] || !vlink_service_key_valid(argv[4])) {
        fprintf(stderr, "usage: vlink-ctl HOME GATEWAY_IP TCP_PORT GATEWAY_ID\n");
        return 2;
    }
    unsigned long port = strtoul(argv[3], NULL, 10);
    struct stat st;
    if (!port || port > 65535 || chdir(argv[1]) || stat(".", &st) || st.st_uid != geteuid() ||
        (st.st_mode & 077) || lstat("identity", &st) || !S_ISREG(st.st_mode) ||
        st.st_uid != geteuid() || (st.st_mode & 077)) return 2;
    umask(0077);
    signal(SIGPIPE, SIG_IGN);
    vlink_options opts = VLINK_OPTIONS_INIT;
    opts.config.identity_home = ".";
    opts.config.bind_addr = "127.0.0.1";
    vlink_node *node;
    if (vlink_open(&opts, &node)) return 1;
    int status = 1;
    vlink_dial_options dial = VLINK_DIAL_OPTIONS_INIT;
    dial.transport = VLINK_TRANSPORT_TCP;
    dial.host = argv[2];
    dial.tcp_port = (uint16_t)port;
    dial.timeout_ms = 5000;
    vlink_session *session;
    if (!vlink_dial_peer(node, argv[4], &dial, &session) && !vlink_session_retain(session)) {
        uint64_t until = milliseconds() + dial.timeout_ms;
        while (vlink_session_get_state(session) == VLINK_CONNECTING && milliseconds() < until)
            if (vlink_poll(node, 10) < 0) break;
        vlink_directory *dir = NULL;
        if (vlink_session_get_state(session) == VLINK_OPEN && !vlink_directory_open(session, argv[4], &dir)) {
            status = serve(node, session, dir);
            vlink_directory_close(dir);
        }
        vlink_session_close(session);
        vlink_session_release(session);
    }
    vlink_node_close(node);
    return status;
}
