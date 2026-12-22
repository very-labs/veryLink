#ifndef VLINK_TEST_H
#define VLINK_TEST_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int vlink_test_failures;
extern int vlink_test_checks;

void vlink_test_fail(const char *file, int line, const char *expr);

#define CHECK(expr)                                                       \
    do {                                                                  \
        vlink_test_checks++;                                              \
        if (!(expr)) vlink_test_fail(__FILE__, __LINE__, #expr);          \
    } while (0)

#define CHECK_EQ_U64(a, b)                                                \
    do {                                                                  \
        uint64_t va = (uint64_t)(a);                                       \
        uint64_t vb = (uint64_t)(b);                                       \
        vlink_test_checks++;                                              \
        if (va != vb) {                                                    \
            fprintf(stderr, "  %s:%d: %s == %s (0x%llx vs 0x%llx)\n", __FILE__, __LINE__, #a, #b, \
                    (unsigned long long)va, (unsigned long long)vb);       \
            vlink_test_failures++;                                         \
        }                                                                  \
    } while (0)

void test_varint(void);
void test_frame(void);
void test_packet(void);
void test_cc(void);
void test_pacer(void);
void test_conn(void);
void test_node(void);
void test_t0(void);
void test_noise(void);
void test_identity(void);
void test_secure(void);
void test_node_secure(void);
void test_lanes(void);
void test_fec(void);
void test_policy(void);
void test_stun(void);
void test_rendezvous(void);
void test_vstream(void);
void test_forward(void);
void test_migrate(void);
void test_flow(void);
void test_holepunch(void);

#endif
