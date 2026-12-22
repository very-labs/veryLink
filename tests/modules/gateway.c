#include "../test.h"

int vlink_test_failures, vlink_test_checks;
void vlink_test_fail(const char *file, int line, const char *expr) {
    fprintf(stderr, "%s:%d: %s\n", file, line, expr);
    vlink_test_failures++;
}

int main(void) {
    test_forward();
    return vlink_test_failures || !vlink_test_checks;
}
