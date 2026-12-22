#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "identity/base32.h"
#include "identity/identity.h"
#include "identity/pairing.h"
#include "identity/sas.h"
#include "test.h"

void test_identity(void);

static uint64_t rng_counter(void *ctx) {
    uint64_t *n = (uint64_t *)ctx;
    *n = *n * 6364136223846793005ull + 1442695040888963407ull;
    return *n;
}

static void test_base32(void) {
    uint8_t in[40];
    char text[128];
    uint8_t out[40];
    size_t n;
    size_t i;

    for (i = 0; i < sizeof in; i++) in[i] = (uint8_t)(i * 37 + 11);

    /* Every length round-trips, including the partial trailing group. */
    for (n = 1; n <= sizeof in; n++) {
        size_t len = 0;
        size_t chars = vlink_base32_encode(in, n, text, sizeof text);
        CHECK(chars > 0);
        CHECK_EQ_U64(strlen(text), chars);
        CHECK(vlink_base32_decode(text, chars, out, sizeof out, &len, 0) == 0);
        CHECK_EQ_U64(len, n);
        CHECK(memcmp(in, out, n) == 0);
    }

    /* Confusables and case fold the way the spec says. */
    {
        char t[] = "o0O1iIlL";
        uint8_t v[8];
        size_t len = 0;
        CHECK(vlink_base32_decode(t, strlen(t), v, sizeof v, &len, 1) == 0);
        CHECK_EQ_U64(v[0], 0x00);
    }

    /* Separators are only allowed when asked for. */
    {
        uint8_t v[4];
        size_t len = 0;
        CHECK(vlink_base32_decode("0-0", 3, v, sizeof v, &len, 0) == -1);
        CHECK(vlink_base32_decode("0-0", 3, v, sizeof v, &len, 1) == 0);
        CHECK_EQ_U64(len, 1);
        CHECK_EQ_U64(v[0], 0);
    }

    /* Non-zero trailing bits are rejected. */
    {
        uint8_t one = 0xff;
        uint8_t v[4];
        size_t len = 0;
        size_t chars = vlink_base32_encode(&one, 1, text, sizeof text);
        CHECK_EQ_U64(chars, 2);
        CHECK(vlink_base32_decode(text, chars, v, sizeof v, &len, 0) == 0);
        text[1] = '1'; /* was 'Z': changes the pad bits */
        CHECK(vlink_base32_decode(text, chars, v, sizeof v, &len, 0) == -1);
    }

    /* Alphabet excludes U and rejects punctuation. */
    {
        uint8_t v[4];
        size_t len = 0;
        CHECK(vlink_base32_decode("U", 1, v, sizeof v, &len, 0) == -1);
        CHECK(vlink_base32_decode("A!", 2, v, sizeof v, &len, 0) == -1);
    }
}

static void test_identity_store(void) {
    char dir[] = "/tmp/vlink-id-XXXXXX";
    char *home = mkdtemp(dir);
    uint64_t seed = 12345;
    vlink_identity *a;
    vlink_identity *b;
    char err[64] = {0};
    char hex1[65], hex2[65];
    struct stat st;
    vlink_peer p;
    uint8_t other[32];
    char path[600];

    CHECK(home != NULL);
    if (!home) return;

    a = vlink_identity_open(home, "Mac mini", rng_counter, &seed, err, sizeof err);
    CHECK(a != NULL);
    if (!a) return;
    vlink_identity_pub_hex(a, hex1);
    CHECK_EQ_U64(strlen(hex1), 64);
    CHECK(strcmp(vlink_identity_name(a), "Mac mini") == 0);

    /* The secret file must be private. */
    snprintf(path, sizeof path, "%s/identity", home);
    CHECK(stat(path, &st) == 0);
    CHECK_EQ_U64(st.st_mode & 0777, 0600);

    memset(other, 0x5a, sizeof other);
    CHECK(vlink_identity_add_peer(a, other, "iPhone", "qr", 1000) == 0);
    CHECK(vlink_identity_has_peer(a, other) == 1);
    CHECK(vlink_identity_peer(a, other, &p) == 0);
    CHECK(strcmp(p.name, "iPhone") == 0);
    CHECK(strcmp(p.via, "qr") == 0);
    CHECK_EQ_U64(p.added, 1000);
    /* Force the temporary write to fail without modifying the existing table. */
    snprintf(path, sizeof path, "%s/peers.tmp", home);
    CHECK(mkdir(path, 0700) == 0);
    CHECK(vlink_identity_add_peer(a, other, "changed", "qr", 2000) != 0);
    CHECK(!vlink_identity_peer(a, other, &p) && !strcmp(p.name, "iPhone") && p.added == 1000);
    uint8_t fresh[32] = {1};
    CHECK(vlink_identity_add_peer(a, fresh, "new", "qr", 2000) != 0);
    CHECK(!vlink_identity_has_peer(a, fresh));
    CHECK(vlink_identity_forget(a, other) != 0 && vlink_identity_has_peer(a, other));
    CHECK(!rmdir(path));
    CHECK_EQ_U64(vlink_identity_peer_count(a), 1);
    vlink_identity_close(a);

    /* Same key and table after a reopen. */
    b = vlink_identity_open(home, "ignored", rng_counter, &seed, err, sizeof err);
    CHECK(b != NULL);
    if (!b) return;
    vlink_identity_pub_hex(b, hex2);
    CHECK(strcmp(hex1, hex2) == 0);
    CHECK(vlink_identity_has_peer(b, other) == 1);
    CHECK(vlink_identity_forget(b, other) == 0);
    CHECK(vlink_identity_has_peer(b, other) == 0);
    vlink_identity_close(b);

    /* Forgotten peers stay forgotten. */
    b = vlink_identity_open(home, "again", rng_counter, &seed, err, sizeof err);
    CHECK(b != NULL);
    if (b) {
        CHECK_EQ_U64(vlink_identity_peer_count(b), 0);
        vlink_identity_close(b);
    }

    unlink(path);
    snprintf(path, sizeof path, "%s/peers", home);
    unlink(path);
    rmdir(home);
}

static void test_pairing(void) {
    vlink_pairing p;
    vlink_pairing q;
    char text[800];

    memset(&p, 0, sizeof p);
    memset(p.secret, 0x11, sizeof p.secret);
    memset(p.pub, 0x22, sizeof p.pub);
    p.port = 24807;
    p.naddrs = 2;
    p.addrs[0] = 0xc0a80109u; /* 192.168.1.9 */
    p.addrs[1] = 0xcb007107u; /* 203.0.113.7 */
    memcpy(p.name, "Mac mini \xe2\x9c\x93", 13);
    p.name_len = 13;

    CHECK(vlink_pairing_encode(&p, text, sizeof text) == 0);
    CHECK(strncmp(text, "PT2-", 4) == 0);
    CHECK(vlink_pairing_decode(text, &q) == 0);
    CHECK(memcmp(q.secret, p.secret, 32) == 0);
    CHECK(memcmp(q.pub, p.pub, 32) == 0);
    CHECK_EQ_U64(q.port, 24807);
    CHECK_EQ_U64(q.naddrs, 2);
    CHECK_EQ_U64(q.addrs[0], 0xc0a80109u);
    CHECK_EQ_U64(q.addrs[1], 0xcb007107u);
    CHECK_EQ_U64(q.name_len, 13);
    CHECK(memcmp(q.name, p.name, 13) == 0);

    /* Case-insensitive prefix, but no separators in the body. */
    {
        char lower[800];
        memcpy(lower, text, strlen(text) + 1);
        lower[0] = 'p';
        lower[1] = 't';
        lower[2] = '2';
        CHECK(vlink_pairing_decode(lower, &q) == 0);
        {
            char broken[800];
            size_t len = strlen(text);
            memcpy(broken, text, len + 1);
            broken[len] = '-';
            broken[len + 1] = 0;
            CHECK(vlink_pairing_decode(broken, &q) == -1);
        }
    }

    /* Truncation, wrong prefix, wrong version, zero port. */
    {
        char t2[800];
        size_t len = strlen(text);
        memcpy(t2, text, len + 1);
        t2[len - 2] = 0;
        CHECK(vlink_pairing_decode(t2, &q) == -1);
        CHECK(vlink_pairing_decode("XX2-AAAA", &q) == -1);

        p.port = 0;
        CHECK(vlink_pairing_encode(&p, t2, sizeof t2) == -1);
        p.port = 24807;

        p.naddrs = 0;
        CHECK(vlink_pairing_encode(&p, t2, sizeof t2) == -1);
        p.naddrs = 2;

        p.name_len = 256;
        CHECK(vlink_pairing_encode(&p, t2, sizeof t2) == -1);
    }
    p.name_len = 255;
    p.is_v6 = 1;
    p.naddrs = 1;
    p.ipv6[0] = 0x20;
    p.ipv6[1] = 1;
    p.ipv6[15] = 9;
    CHECK(!vlink_pairing_encode(&p, text, sizeof text) && !strncmp(text, "PT4-", 4));
    CHECK(!vlink_pairing_decode(text, &q) && q.is_v6 && q.port == p.port && q.naddrs == 1);
    CHECK(!memcmp(q.ipv6, p.ipv6, 16) && q.name_len == 255);
    CHECK(!pairing_stream_decode(text, &q));
    text[2] = '2';
    CHECK(vlink_pairing_decode(text, &q) == -1);
    p.ipv6[0] = 0xfe;
    p.ipv6[1] = 0x80;
    CHECK(vlink_pairing_encode(&p, text, sizeof text) == -1);
    p.naddrs = 0;
    CHECK(!vlink_pairing_encode(&p, text, sizeof text));
    CHECK(!vlink_pairing_decode(text, &q) && !q.naddrs && q.is_v6);
    text[strlen(text) - 3] = 0;
    CHECK(vlink_pairing_decode(text, &q) == -1);
}

static void test_sas(void) {
    uint8_t h[64];
    uint8_t nr[32];
    uint8_t ni[32];
    uint8_t commit[64];
    char code[7];
    char code2[7];
    size_t i;
    int all_digits = 1;

    for (i = 0; i < sizeof h; i++) h[i] = (uint8_t)i;
    memset(nr, 0xa5, sizeof nr);
    memset(ni, 0x5a, sizeof ni);

    vlink_sas_commit(h, nr, commit);
    CHECK(vlink_sas_verify(h, nr, commit) == 1);
    commit[0] ^= 1;
    CHECK(vlink_sas_verify(h, nr, commit) == 0);

    vlink_sas_code(h, ni, nr, code);
    CHECK_EQ_U64(strlen(code), 6);
    for (i = 0; i < 6; i++) {
        if (code[i] < '0' || code[i] > '9') all_digits = 0;
    }
    CHECK(all_digits == 1);

    /* Deterministic, and swapping the nonces changes it. */
    vlink_sas_code(h, ni, nr, code2);
    CHECK(strcmp(code, code2) == 0);
    vlink_sas_code(h, nr, ni, code2);
    CHECK(strcmp(code, code2) != 0);
}

void test_identity(void) {
    test_base32();
    test_identity_store();
    test_pairing();
    test_sas();
}
