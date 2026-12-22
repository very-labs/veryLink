/* Local integration harness: unauthenticated RV01/02 must stay on loopback. */
#include <vlink/path/rendezvous.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile sig_atomic_t stopping;
static void stop(int sig) { (void)sig; stopping = 1; }

int main(int argc, char **argv) {
    if (argc != 3 || (strcmp(argv[1], "127.0.0.1") && strcmp(argv[1], "::1")) ||
        !argv[2][0] || strspn(argv[2], "0123456789") != strlen(argv[2])) {
        fprintf(stderr, "usage: %s 127.0.0.1|::1 PORT (0 selects a free port)\n", argv[0]);
        return 2;
    }
    unsigned long port = strtoul(argv[2], NULL, 10);
    if (port > UINT16_MAX) return 2;
    if (signal(SIGTERM, stop) == SIG_ERR || signal(SIGINT, stop) == SIG_ERR) return 1;
    vlink_rv_server *s = vlink_rv_server_bind_role(argv[1], (uint16_t)port, SERVICE_ROLE);
    if (!s) return 1;
    struct pollfd p = {vlink_rv_server_fd(s), POLLIN, 0};
    printf("%s %s %u\n", SERVICE_ROLE == VLINK_RV_RELAY ? "relay" : "coordinator",
           argv[1], (unsigned)vlink_rv_server_port(s));
    fflush(stdout);
    int status = 0;
    while (!stopping) {
        int rc = poll(&p, 1, 250);
        if (rc < 0 && errno == EINTR) continue;
        if (rc < 0 || (p.revents & (POLLERR | POLLHUP | POLLNVAL))) {
            status = 1;
            break;
        }
        if (rc > 0 && (p.revents & POLLIN)) (void)vlink_rv_server_poll(s);
    }
    vlink_rv_server_close(s);
    return status;
}
