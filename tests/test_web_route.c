#include "vlink_web_route.h"

#include <stdio.h>
#include <string.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #expr); return 1; \
} } while (0)

static int endpoints(void) {
    const char *good[] = {"ws://10.0.0.1:1", "ws://172.16.0.1:80/", "ws://172.31.1.1:65535",
                          "ws://192.168.255.254:65535/"};
    const char *bad[] = {
        "", "ws://", "ws:///", "ws://127.0.0.1:1", "ws://169.254.1.1:1", "ws://192.0.2.1:1", "ws://[::1]:1",
        "ws://10.0.0.1", "ws://10.0.0.1:0", "ws://10.0.0.1:65536", "ws://10.0.0.1:01",
        "ws://10.0.0.1:1/extra", "ws://10.0.0.1:1//", "ws://10.0.0.1:1?", "ws://10.0.0.1:1#",
        "ws://a@10.0.0.1:1", "ws://10.0.0.1:1\n", "ws://010.0.0.1:1", "ws://10.1:1",
        "ws://10.0.256.1:1", "ws://10..0.1:1", "ws://10.0.%31.1:1", "ws://host.local:1",
        "wss://10.0.0.1:1", "http://10.0.0.1:1", "ws://10.0.0.1:9999999999999"
    };
    for (size_t i = 0; i < sizeof good / sizeof *good; ++i)
        CHECK(vlink_web_route_private_url(good[i], strlen(good[i])));
    for (size_t i = 0; i < sizeof bad / sizeof *bad; ++i)
        CHECK(!vlink_web_route_private_url(bad[i], strlen(bad[i])));
    /* Check both sides of every RFC 1918 second-octet boundary offline. */
    for (int octet = 0; octet < 256; ++octet) {
        char url[32];
        snprintf(url, sizeof url, "ws://172.%d.0.1:1", octet);
        CHECK(vlink_web_route_private_url(url, strlen(url)) == (octet >= 16 && octet <= 31));
        snprintf(url, sizeof url, "ws://192.%d.1.1:1", octet);
        CHECK(vlink_web_route_private_url(url, strlen(url)) == (octet == 168));
    }
    const char hidden[] = "ws://10.0.0.1:1\0@host";
    CHECK(!vlink_web_route_private_url(hidden, sizeof hidden - 1));
    CHECK(!vlink_web_route_private_url(NULL, 10));
    return 0;
}

static int pairing(void) {
    vlink_web_route initial = {0};
    CHECK(vlink_web_route_begin(&initial, 1, 0, 1) == 0);
    CHECK(!vlink_web_route_fail(&initial, 1, VLINK_WEB_ROUTE_TIMEOUT));
    CHECK(!vlink_web_route_ready(&initial, 1));
    CHECK(vlink_web_route_begin(&initial, 2, 0, 1) == -1);
    CHECK(vlink_web_route_begin(&initial, 2, 1, 1) == -1);

    vlink_web_route approved = {0};
    CHECK(vlink_web_route_begin(&approved, 1, 0, 1) == 0);
    CHECK(vlink_web_route_ready(&approved, 1));
    CHECK(vlink_web_route_fail(&approved, 1, VLINK_WEB_ROUTE_TRANSPORT) == 500);
    CHECK(vlink_web_route_begin(&approved, 2, 0, 1) == -1);
    CHECK(vlink_web_route_begin(&approved, 2, 1, 1) == 1);
    return 0;
}

static int recovery(void) {
    vlink_web_route r = {0};
    CHECK(vlink_web_route_begin(&r, 0, 1, 1) == -1);
    CHECK(vlink_web_route_begin(&r, 1, 1, 1) == 0);
    CHECK(vlink_web_route_begin(&r, 2, 1, 1) == -1);
    CHECK(vlink_web_route_fail(&r, 1, VLINK_WEB_ROUTE_TIMEOUT) == 500);
    CHECK(!vlink_web_route_fail(&r, 1, VLINK_WEB_ROUTE_TIMEOUT));
    CHECK(vlink_web_route_begin(&r, 1, 1, 1) == -1);
    CHECK(vlink_web_route_begin(&r, 3, 1, 1) == 1);
    vlink_web_route_cancel(&r, 1);
    CHECK(!vlink_web_route_ready(&r, 1));
    CHECK(!vlink_web_route_fail(&r, 1, VLINK_WEB_ROUTE_AUTH));
    CHECK(vlink_web_route_fail(&r, 3, VLINK_WEB_ROUTE_TRANSPORT) == 1000);
    for (unsigned i = 0; i < 40; ++i) {
        CHECK(vlink_web_route_begin(&r, i + 4, 1, 1) == (int)(i % 2));
        CHECK(vlink_web_route_fail(&r, i + 4, VLINK_WEB_ROUTE_TIMEOUT) ==
              (i < 3 ? 2000u << i : 16000u));
    }
    CHECK(vlink_web_route_begin(&r, 44, 1, 1) == 0);
    CHECK(vlink_web_route_ready(&r, 44));
    CHECK(vlink_web_route_fail(&r, 44, VLINK_WEB_ROUTE_TRANSPORT) == 500);
    CHECK(vlink_web_route_begin(&r, 45, 1, 1) == 1);
    vlink_web_route_cancel(&r, 45);
    CHECK(!vlink_web_route_fail(&r, 45, VLINK_WEB_ROUTE_TIMEOUT));
    CHECK(vlink_web_route_begin(&r, 46, 1, 1) == 1);
    CHECK(vlink_web_route_ready(&r, 46));
    vlink_web_route_cancel(&r, 46);
    CHECK(vlink_web_route_begin(&r, 47, 1, 0) == 0);
    CHECK(vlink_web_route_fail(&r, 47, VLINK_WEB_ROUTE_TRANSPORT) == 500);
    CHECK(vlink_web_route_begin(&r, 48, 1, 0) == 0);
    return 0;
}

static int missing_status(void) {
    for (int paired = 0; paired <= 1; ++paired) {
        vlink_web_route r = {0};
        CHECK(vlink_web_route_begin(&r, 1, paired, 1) == 0);
        CHECK(!vlink_web_route_fail(&r, 1, VLINK_WEB_ROUTE_NO_STATUS));
        CHECK(vlink_web_route_begin(&r, 2, 1, 1) == -1);
    }

    for (int slot = 0; slot <= 1; ++slot) {
        vlink_web_route r = {0};
        if (slot) {
            CHECK(vlink_web_route_begin(&r, 1, 1, 1) == 0);
            CHECK(vlink_web_route_fail(&r, 1, VLINK_WEB_ROUTE_TIMEOUT) == 500);
        }
        CHECK(vlink_web_route_begin(&r, 2, 1, 1) == slot);
        CHECK(vlink_web_route_ready(&r, 2));
        CHECK(!vlink_web_route_fail(&r, 1, VLINK_WEB_ROUTE_NO_STATUS));
        CHECK(vlink_web_route_fail(&r, 2, VLINK_WEB_ROUTE_NO_STATUS) == 500);
        CHECK(!vlink_web_route_fail(&r, 2, VLINK_WEB_ROUTE_NO_STATUS));
        CHECK(vlink_web_route_begin(&r, 3, 1, 1) == slot);
        CHECK(!vlink_web_route_ready(&r, 2));
        CHECK(!vlink_web_route_fail(&r, 3, VLINK_WEB_ROUTE_NO_STATUS));
        CHECK(vlink_web_route_begin(&r, 4, 1, 1) == -1);
    }
    return 0;
}

static int terminal(void) {
    const vlink_web_route_reason reasons[] = {VLINK_WEB_ROUTE_IDENTITY, VLINK_WEB_ROUTE_AUTH,
        VLINK_WEB_ROUTE_REVOKED, VLINK_WEB_ROUTE_PROTOCOL, (vlink_web_route_reason)99};
    for (size_t i = 0; i < sizeof reasons / sizeof *reasons; ++i) {
        vlink_web_route r = {0};
        CHECK(vlink_web_route_begin(&r, 1, 1, 1) == 0);
        CHECK(!vlink_web_route_fail(&r, 1, reasons[i]));
        CHECK(!vlink_web_route_fail(&r, 1, VLINK_WEB_ROUTE_TRANSPORT));
        CHECK(!vlink_web_route_ready(&r, 1));
        CHECK(vlink_web_route_begin(&r, 2, 1, 1) == -1);

        vlink_web_route ready = {0};
        CHECK(vlink_web_route_begin(&ready, 1, 1, 1) == 0);
        CHECK(vlink_web_route_ready(&ready, 1));
        CHECK(!vlink_web_route_fail(&ready, 1, reasons[i]));
        CHECK(vlink_web_route_begin(&ready, 2, 1, 1) == -1);
    }
    return 0;
}

int main(void) {
    return endpoints() || pairing() || recovery() || missing_status() || terminal();
}
