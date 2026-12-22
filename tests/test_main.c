#include "test.h"

int vlink_test_failures = 0;
int vlink_test_checks = 0;

void vlink_test_fail(const char *file, int line, const char *expr) {
    fprintf(stderr, "FAIL %s:%d: %s\n", file, line, expr);
    vlink_test_failures++;
}

int main(void) {
    test_varint();
    test_frame();
    test_packet();
    test_cc();
    test_pacer();
    test_conn();
    test_node();
    test_noise();
    test_identity();
    test_secure();
    test_node_secure();
    test_lanes();
    test_fec();
    test_policy();
    test_stun();
    test_rendezvous();
    test_vstream();
    test_forward();
    test_migrate();
    test_flow();
    test_holepunch();

    if (vlink_test_failures != 0) {
        fprintf(stderr, "%d/%d checks failed\n", vlink_test_failures, vlink_test_checks);
        return 1;
    }
    printf("ok: %d checks\n", vlink_test_checks);
    return 0;
}
