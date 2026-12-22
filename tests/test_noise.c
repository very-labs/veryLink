#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "crypto/noise.h"
#include "test.h"

void test_noise(void);

#define MAX_MSG 8
#define MAX_LINE 8192

typedef struct vector {
    uint8_t init_static[32], init_eph[32], init_psk[32];
    uint8_t resp_static[32], resp_eph[32], resp_psk[32];
    uint8_t prologue[256];
    size_t prologue_len;
    uint8_t hash[64];
    size_t nmsg;
    uint8_t pt[MAX_MSG][2048];
    size_t pt_len[MAX_MSG];
    uint8_t ct[MAX_MSG][4096];
    size_t ct_len[MAX_MSG];
} vector;

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static size_t unhex(const char *s, uint8_t *out, size_t cap) {
    size_t n = 0;
    if (strcmp(s, "-") == 0) return 0;
    while (s[0] && s[1]) {
        int a = hexval(s[0]);
        int b = hexval(s[1]);
        if (a < 0 || b < 0 || n >= cap) break;
        out[n++] = (uint8_t)((a << 4) | b);
        s += 2;
    }
    return n;
}

/* Runs one vector: three handshake messages, then the transport messages. */
static void run_vector(const vector *v) {
    vnoise_hs init, resp;
    uint8_t out[4096];
    uint8_t hash[64];
    vnoise_cipher is, ir, rs, rr;
    size_t n = 0;
    size_t i;

    vnoise_init(&init, 1, v->init_static, v->init_psk, v->prologue, v->prologue_len, NULL);
    vnoise_init(&resp, 0, v->resp_static, v->resp_psk, v->prologue, v->prologue_len, NULL);

    /* msg 1: initiator -> responder */
    CHECK(vnoise_write(&init, v->init_eph, v->pt[0], v->pt_len[0], out, sizeof out, &n) == 0);
    CHECK_EQ_U64(n, v->ct_len[0]);
    CHECK(memcmp(out, v->ct[0], n) == 0);
    CHECK(vnoise_read(&resp, v->ct[0], v->ct_len[0], out, sizeof out, &n) == 0);
    CHECK_EQ_U64(n, v->pt_len[0]);
    CHECK(memcmp(out, v->pt[0], n) == 0);

    /* msg 2: responder -> initiator */
    CHECK(vnoise_write(&resp, v->resp_eph, v->pt[1], v->pt_len[1], out, sizeof out, &n) == 0);
    CHECK_EQ_U64(n, v->ct_len[1]);
    CHECK(memcmp(out, v->ct[1], n) == 0);
    CHECK(vnoise_read(&init, v->ct[1], v->ct_len[1], out, sizeof out, &n) == 0);
    CHECK_EQ_U64(n, v->pt_len[1]);
    CHECK(memcmp(out, v->pt[1], n) == 0);

    /* msg 3: initiator -> responder (psk is mixed here) */
    CHECK(vnoise_write(&init, NULL, v->pt[2], v->pt_len[2], out, sizeof out, &n) == 0);
    CHECK_EQ_U64(n, v->ct_len[2]);
    CHECK(memcmp(out, v->ct[2], n) == 0);
    CHECK(vnoise_read(&resp, v->ct[2], v->ct_len[2], out, sizeof out, &n) == 0);
    CHECK_EQ_U64(n, v->pt_len[2]);
    CHECK(memcmp(out, v->pt[2], n) == 0);

    vnoise_handshake_hash(&init, hash);
    CHECK(memcmp(hash, v->hash, 64) == 0);
    vnoise_handshake_hash(&resp, hash);
    CHECK(memcmp(hash, v->hash, 64) == 0);

    CHECK(vnoise_split(&init, &is, &ir) == 0);
    CHECK(vnoise_split(&resp, &rs, &rr) == 0);
    CHECK(memcmp(is.k, rr.k, 32) == 0);
    CHECK(memcmp(ir.k, rs.k, 32) == 0);

    /* Remaining messages are transport messages: empty AD, alternating keys. */
    for (i = 3; i < v->nmsg; i++) {
        uint8_t back[4096];
        size_t cn = 0;
        size_t bn = 0;
        vnoise_cipher *send = (i % 2 == 1) ? &is : &rs;
        vnoise_cipher *recv = (i % 2 == 1) ? &rr : &ir;

        CHECK(vnoise_encrypt(send, NULL, 0, v->pt[i], v->pt_len[i], out, sizeof out, &cn) == 0);
        CHECK_EQ_U64(cn, v->ct_len[i]);
        CHECK(memcmp(out, v->ct[i], cn) == 0);
        CHECK(vnoise_decrypt(recv, NULL, 0, v->ct[i], v->ct_len[i], back, sizeof back, &bn) == 0);
        CHECK_EQ_U64(bn, v->pt_len[i]);
        CHECK(memcmp(back, v->pt[i], bn) == 0);
    }
}

void test_noise(void) {
    FILE *f = fopen(VLINK_TEST_VECTORS "/peerlink_v2_golden.txt", "r");
    char line[MAX_LINE];
    vector *v = (vector *)calloc(1, sizeof *v);
    int in = 0;
    int vectors = 0;

    CHECK(f != NULL);
    CHECK(v != NULL);
    if (!f || !v) return;

    while (fgets(line, sizeof line, f)) {
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (strncmp(p, "protocol ", 9) == 0) {
            memset(v, 0, sizeof *v);
            in = strstr(p, "Noise_XXpsk3_25519_ChaChaPoly_BLAKE2b") != NULL;
            continue;
        }
        if (!in) continue;
        if (strncmp(p, "end", 3) == 0) {
            run_vector(v);
            vectors++;
            in = 0;
            continue;
        }
        if (strncmp(p, "init_static ", 12) == 0) unhex(p + 12, v->init_static, 32);
        else if (strncmp(p, "init_ephemeral ", 15) == 0) unhex(p + 15, v->init_eph, 32);
        else if (strncmp(p, "init_psk ", 9) == 0) unhex(p + 9, v->init_psk, 32);
        else if (strncmp(p, "resp_static ", 12) == 0) unhex(p + 12, v->resp_static, 32);
        else if (strncmp(p, "resp_ephemeral ", 15) == 0) unhex(p + 15, v->resp_eph, 32);
        else if (strncmp(p, "resp_psk ", 9) == 0) unhex(p + 9, v->resp_psk, 32);
        else if (strncmp(p, "init_prologue ", 14) == 0)
            v->prologue_len = unhex(p + 14, v->prologue, sizeof v->prologue);
        else if (strncmp(p, "handshake_hash ", 15) == 0) unhex(p + 15, v->hash, 64);
        else if (strncmp(p, "msg ", 4) == 0) {
            char *pt = p + 4;
            char *sp = strchr(pt, ' ');
            if (!sp || v->nmsg >= MAX_MSG) continue;
            *sp = 0;
            v->pt_len[v->nmsg] = unhex(pt, v->pt[v->nmsg], sizeof v->pt[0]);
            sp++;
            if (sp[0] && sp[strlen(sp) - 1] == '\n') sp[strlen(sp) - 1] = 0;
            v->ct_len[v->nmsg] = unhex(sp, v->ct[v->nmsg], sizeof v->ct[0]);
            v->nmsg++;
        }
    }
    fclose(f);
    CHECK(vectors >= 2); /* empty-payload and handshake-payload variants */

    /* A tampered first message must not decrypt. */
    {
        vnoise_hs t;
        uint8_t bad[4096];
        memset(v, 0, sizeof *v);
        v->prologue_len = unhex("00", v->prologue, 1);
        memset(v->init_psk, 0, 32);
        vnoise_init(&t, 0, v->resp_static, v->init_psk, v->prologue, v->prologue_len, NULL);
        memset(bad, 0, 64);
        CHECK(vnoise_read(&t, bad, 64, bad, 32, NULL) != 0);
    }

    free(v);
}
