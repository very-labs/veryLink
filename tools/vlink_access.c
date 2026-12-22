/* A single authenticated gateway service. Never accept a client-supplied target. */
#define _POSIX_C_SOURCE 200809L
#include <vlink/directory.h>
#include <vlink/named.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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

int main(int argc, char **argv) {
    if ((argc != 8 && argc != 9) || !*argv[3] || strlen(argv[3]) > 5 || argv[3][strspn(argv[3], "0123456789")] ||
        !vlink_service_name_valid(argv[6]) || !vlink_service_name_valid(argv[7])) {
        fprintf(stderr, "usage: vlink-access HOME RELAY_IP PORT RELAY_ID NAS_ID ROUTE SERVICE [LOOPBACK_PORT]\n");
        return 2;
    }
    unsigned long listen_port = 0;
    if (argc == 9) {
        if (!*argv[8] || strlen(argv[8]) > 5 || argv[8][strspn(argv[8], "0123456789")]) return 2;
        listen_port = strtoul(argv[8], NULL, 10);
        if (!listen_port || listen_port > 65535) return 2;
    }
    unsigned long port = strtoul(argv[3], NULL, 10);
    struct stat st;
    if (!port || port > 65535 || chdir(argv[1]) || stat(".", &st) || st.st_uid != geteuid() ||
        (st.st_mode & 077) || lstat("identity", &st) || !S_ISREG(st.st_mode) ||
        st.st_uid != geteuid() || (st.st_mode & 077)) return 2;
    signal(SIGINT, stop);
    signal(SIGTERM, stop);
    signal(SIGPIPE, SIG_IGN);
    umask(0077);
    vlink_options opts = VLINK_OPTIONS_INIT;
    opts.config.bind_addr = "127.0.0.1";
    opts.config.identity_home = ".";
    vlink_node *node;
    if (vlink_open(&opts, &node)) return 1;
    vlink_named *link = NULL;
    int rc = 1;
    if (!vlink_named_start_session(node, VLINK_NAMED_DIAL, argv[2], (uint16_t)port, argv[4],
                                   argv[5], argv[6], now(), &link))
        rc = serve(node, link, argv[5], argv[7], (uint16_t)listen_port);
    vlink_named_close(link);
    vlink_node_close(node);
    return rc;
}
