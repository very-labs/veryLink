#include "vlink_web_session.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int read_exact(uint8_t *dst, size_t n) {
    size_t got = 0;
    while (got < n) {
        size_t r = fread(dst + got, 1, n - got, stdin);
        if (r == 0) return -1;
        got += r;
    }
    return 0;
}

static int write_exact(const uint8_t *src, size_t n) {
    if (n > 0 && fwrite(src, 1, n, stdout) != n) return -1;
    return fflush(stdout) == 0 ? 0 : -1;
}

static int read_frame(uint8_t *buf, size_t cap, size_t *out_len) {
    uint8_t hdr[4];
    uint32_t len;
    if (read_exact(hdr, 4) != 0) return -1;
    len = ((uint32_t)hdr[0] << 24) | ((uint32_t)hdr[1] << 16) | ((uint32_t)hdr[2] << 8) |
          (uint32_t)hdr[3];
    if (len > cap) return -2;
    if (len > 0 && read_exact(buf, len) != 0) return -1;
    *out_len = len;
    return 0;
}

static int write_frame(const uint8_t *buf, size_t len) {
    uint8_t hdr[4];
    hdr[0] = (uint8_t)(len >> 24);
    hdr[1] = (uint8_t)(len >> 16);
    hdr[2] = (uint8_t)(len >> 8);
    hdr[3] = (uint8_t)(len);
    if (write_exact(hdr, 4) != 0) return -1;
    return write_exact(buf, len);
}

int main(void) {
    uint8_t priv_b[32], psk[32], pub_a[32];
    vlink_web_session_options opts;
    vlink_web_session *s = NULL;
    uint8_t *in_buf = NULL, *out_buf = NULL, *pt_buf = NULL;
    size_t in_len = 0, out_len = 0, pt_len = 0;
    int rc;

    /* Deterministic test identities matching tests/test_web_session_interop.mjs */
    memset(priv_b, 0x33, 32);
    memset(psk, 0x99, 32);
    /* Derive initiator public key via a temp initiator session. */
    {
        uint8_t priv_a[32];
        vlink_web_session_options tmp_opts;
        vlink_web_session *tmp = NULL;
        memset(priv_a, 0x11, 32);
        memset(&tmp_opts, 0, sizeof(tmp_opts));
        tmp_opts.initiator = 1;
        tmp_opts.static_priv = priv_a;
        tmp_opts.psk = psk;
        if (vlink_web_session_create(&tmp_opts, &tmp) != VLINK_WEB_OK) return 10;
        vlink_web_session_local_pub(tmp, pub_a);
        vlink_web_session_destroy(tmp);
    }

    memset(&opts, 0, sizeof(opts));
    opts.initiator = 0;
    opts.static_priv = priv_b;
    opts.psk = psk;
    opts.expected_peer_pub = pub_a;
    if (vlink_web_session_create(&opts, &s) != VLINK_WEB_OK) return 11;

    in_buf = (uint8_t *)malloc(VLINK_WEB_MAX_FRAME + 64u);
    out_buf = (uint8_t *)malloc(VLINK_WEB_MAX_FRAME + 64u);
    pt_buf = (uint8_t *)malloc(VLINK_WEB_MAX_PAYLOAD + 64u);
    if (!in_buf || !out_buf || !pt_buf) {
        vlink_web_session_destroy(s);
        free(in_buf);
        free(out_buf);
        free(pt_buf);
        return 12;
    }

    while ((rc = read_frame(in_buf, VLINK_WEB_MAX_FRAME + 64u, &in_len)) == 0) {
        if (!vlink_web_session_is_ready(s)) {
            vlink_web_result wr = vlink_web_session_feed_handshake(
                s, in_buf, in_len, out_buf, VLINK_WEB_MAX_FRAME, &out_len);
            if (wr == VLINK_WEB_ERR_AUTH_PIN) {
                rc = 2;
                break;
            }
            if (wr != VLINK_WEB_OK) {
                rc = 3;
                break;
            }
            if (out_len > 0 && write_frame(out_buf, out_len) != 0) {
                rc = 4;
                break;
            }
        } else {
            uint8_t lane = 0, msg_type = 0;
            vlink_web_result wr = vlink_web_session_open(s, in_buf, in_len, &lane, &msg_type,
                                                         pt_buf, VLINK_WEB_MAX_PAYLOAD, &pt_len);
            if (wr == VLINK_WEB_ERR_REPLAY || wr == VLINK_WEB_ERR_CRYPTO) {
                /* Silently drop replayed or invalid frames, matching VeryLinkWebSession. */
                continue;
            }
            if (wr != VLINK_WEB_OK) {
                rc = 5;
                break;
            }
            wr = vlink_web_session_seal(s, lane, msg_type, pt_buf, pt_len, out_buf,
                                        VLINK_WEB_MAX_FRAME, &out_len);
            if (wr != VLINK_WEB_OK || write_frame(out_buf, out_len) != 0) {
                rc = 6;
                break;
            }
        }
    }

    vlink_web_session_destroy(s);
    free(in_buf);
    free(out_buf);
    free(pt_buf);
    return rc == -1 ? 0 : rc;
}
