#define _POSIX_C_SOURCE 200809L
#include <vlink/named.h>
#include <vlink/directory.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CHECK(expr) do { if (!(expr)) { fprintf(stderr, "relay check failed at %d\n", __LINE__); return 1; } } while (0)

static uint64_t now(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) exit(1);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

int main(int argc, char **argv) {
    CHECK(argc == 8);
    int empty = !strcmp(argv[7], "--empty");
    vlink_options options = VLINK_OPTIONS_INIT;
    options.config.identity_home = argv[1];
    options.config.bind_addr = "127.0.0.1";
    vlink_node *node;
    CHECK(!vlink_open(&options, &node));
    vlink_named *link;
    CHECK(!vlink_named_start_session(node, VLINK_NAMED_DIAL, "127.0.0.1", (uint16_t)atoi(argv[2]),
                                     argv[3], argv[4], argv[5], now(), &link));
    while (!vlink_named_session(link)) CHECK(!vlink_poll(node, 4) && !vlink_named_step(link, now()));
    vlink_directory *dir;
    CHECK(!vlink_directory_open(vlink_named_session(link), argv[4], &dir));
    vlink_directory_op ops[] = {VLINK_DIR_LIST, VLINK_DIR_STATUS, VLINK_DIR_DELEGATE,
                                VLINK_DIR_REVOKE, VLINK_DIR_GRANTS, VLINK_DIR_INVITE, VLINK_DIR_PUBLISH};
    /* Live smoke check: never issue any mutating command, even a denied one. */
    size_t count = empty ? 3 : sizeof ops / sizeof *ops;
    if (empty) ops[2] = VLINK_DIR_RESOLVE;
    for (size_t i = 0; i < count; ++i) {
        vlink_directory_command cmd = {.op = ops[i], .index = 1, .service = argv[6], .key = empty ? NULL : argv[7]};
        CHECK(!vlink_directory_submit(dir, &cmd, now(), 3000));
        vlink_directory_reply reply;
        vlink_result rc;
        do {
            CHECK(!vlink_poll(node, 4) && !vlink_named_step(link, now()));
            rc = vlink_directory_step_typed(dir, now(), &reply);
        } while (rc == VLINK_E_WOULD_BLOCK);
        CHECK(!rc && reply.status == (empty ? (i ? VLINK_DIR_DENIED : VLINK_DIR_END) :
                                              (i < 2 ? VLINK_DIR_OK : VLINK_DIR_DENIED)));
    }
    vlink_directory_close(dir);
    CHECK(!vlink_named_finish(link, 0, now()));
    CHECK(!vlink_poll(node, 0));
    vlink_named_close(link);
    vlink_node_close(node);
    return 0;
}
