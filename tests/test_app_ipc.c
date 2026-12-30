#if defined(__APPLE__)
#define _DARWIN_C_SOURCE 1
#else
#define _POSIX_C_SOURCE 200809L
#endif
#include <vlink_app_ipc.h>
#include <vlink_ipc_outbox.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "line %d: %s\n", __LINE__, #x); exit(1); } } while (0)

static void connections(vlink_ipc_conn *p[2]) {
    char home[] = "/tmp/vl-local-XXXXXX", name[64];
    CHECK(mkdtemp(home));
    snprintf(name, sizeof name, "%s/socket", home);
    vlink_ipc_server *server = NULL;
    CHECK(!vlink_ipc_listen(name, VLINK_IPC_SAME_UID_ONLY, &server));
    CHECK(!vlink_ipc_connect(name, VLINK_IPC_SAME_UID_ONLY, 1000, &p[0]));
    CHECK(vlink_ipc_accept(server, 1000, &p[1]) == 1);
    vlink_ipc_server_close(server);
    CHECK(!rmdir(home));
}

static uint32_t allow(void *ctx, const vlink_app_peer_view *peer, const char *service, uint32_t requested) {
    char uid[16];
    snprintf(uid, sizeof uid, "%u", (unsigned)geteuid());
    CHECK(peer->evidence == VLINK_APP_LOCAL_UID && !peer->device_id);
    CHECK(peer->local_principal && !strcmp(peer->local_principal, uid));
    CHECK(!strcmp(service, "edit") && !(requested & VLINK_APP_LATEST));
    return ctx ? requested & *(uint32_t *)ctx : requested;
}

static vlink_app_options options(void) {
    vlink_app_options opt = VLINK_APP_OPTIONS_INIT;
    opt.service = "edit";
    opt.allow = allow;
    opt.optional_features = VLINK_APP_LATEST;
    return opt;
}

static vlink_app_status status(vlink_app_session *s) {
    vlink_app_status st = VLINK_APP_STATUS_INIT;
    CHECK(!vlink_app_get_status(s, &st));
    return st;
}

static void ready(vlink_app_session *p[2]) {
    for (int i = 0; i < 1000; ++i) {
        CHECK(!vlink_app_step(p[0], 1, 4) && !vlink_app_step(p[1], 1, 4));
        if (status(p[0]).state == VLINK_APP_READY && status(p[1]).state == VLINK_APP_READY) return;
    }
    CHECK(0);
}

static void drain(vlink_app_session *p[2]) {
    CHECK(!vlink_app_drain(p[0], 200));
    for (int i = 0; i < 1000; ++i) {
        for (int k = 0; k < 2; ++k)
            if (status(p[k]).state != VLINK_APP_CLOSED) CHECK(!vlink_app_step(p[k], 100, 4));
        if (status(p[0]).state == VLINK_APP_CLOSED && status(p[1]).state == VLINK_APP_CLOSED) {
            CHECK(!status(p[0]).last_result && !status(p[1]).last_result);
            return;
        }
    }
    CHECK(0);
}

static void check_ownership(void) {
    vlink_ipc_conn *p[2]; connections(p);
    vlink_app_session *s = NULL, *other = NULL;
    vlink_app_options opt = options();
    opt.allow = NULL;
    CHECK(vlink_app_bind_ipc(p[0], &opt, &s) == VLINK_E_INVALID_ARGUMENT && !s);
    opt = options(); opt.required_features |= VLINK_APP_LATEST;
    CHECK(vlink_app_bind_ipc(p[0], &opt, &s) == VLINK_E_UNSUPPORTED && !s);
    opt = options();
    CHECK(!vlink_app_bind_ipc(p[0], &opt, &s));
    CHECK(vlink_app_bind_ipc(p[0], &opt, &other) == VLINK_E_WOULD_BLOCK && !other);
    CHECK(!vlink_ipc_outbox_create(p[0], 512, 512));
    CHECK(vlink_ipc_send_frame(p[0], 1, 2, NULL, 0, 0) == -1);
    uint32_t len;
    CHECK(vlink_ipc_recv_frame(p[0], NULL, NULL, NULL, 0, &len, 0) == -1);
    vlink_ipc_outbox *q = vlink_ipc_outbox_create(p[1], 512, 512);
    CHECK(q && vlink_app_bind_ipc(p[1], &opt, &other) == VLINK_E_WOULD_BLOCK && !other);
    vlink_ipc_outbox_destroy(q);
    vlink_ipc_conn_close(p[1]);
    CHECK(vlink_app_step(s, 1, 1) == VLINK_E_CLOSED);
    CHECK(status(s).state == VLINK_APP_CLOSED);
    vlink_app_destroy(s);
}

/* Echo just the advertised application HELLO, one byte per clock tick. */
static vlink_app_session *fragmented(vlink_ipc_conn **peer, uint32_t *grant) {
    vlink_ipc_conn *p[2]; connections(p);
    vlink_app_session *s = NULL;
    vlink_app_options opt = options();
    opt.rx_bytes = 32;
    opt.policy_ctx = grant;
    CHECK(!vlink_app_bind_ipc(p[0], &opt, &s));
    int fd;
    uint32_t interest;
    CHECK(!vlink_app_ipc_interest(s, &fd, &interest) && (interest & VLINK_APP_IPC_WRITE));
    CHECK(!vlink_app_step(s, 1, 1));
    CHECK(!vlink_app_ipc_interest(s, &fd, &interest) && interest == VLINK_APP_IPC_READ);
    uint8_t frame[256] = {0};
    uint32_t n;
    CHECK(vlink_ipc_recv_frame(p[1], frame, frame + 1, frame + 6, 250, &n, 1000) == 1);
    CHECK(frame[0] == 1 && frame[1] == 0x62 && n == 21 && !memcmp(frame + 6, "VLAS\1", 5));
    frame[5] = (uint8_t)n;
    for (uint32_t i = 0; i < n + 6; ++i) {
        CHECK(status(s).state == VLINK_APP_AUTHORIZING);
        CHECK(write(vlink_ipc_conn_fd(p[1]), frame + i, 1) == 1);
        CHECK(!vlink_app_step(s, 2 + i, 3));
    }
    CHECK(status(s).state == VLINK_APP_READY && status(s).max_message == 32);
    CHECK(status(s).features == VLINK_APP_MESSAGE && status(s).evidence == VLINK_APP_LOCAL_UID);
    *peer = p[1];
    return s;
}

static void split_and_close(void) {
    vlink_ipc_conn *peer;
    vlink_app_session *s = fragmented(&peer, NULL);
    const uint8_t data[] = {1, 0x60, 0, 0, 0, 4, 12, 34, 56, 78, 1, 0x60, 0, 0, 0, 0};
    size_t len = 0;
    int fd = vlink_ipc_conn_fd(peer);
    CHECK(write(fd, data, 8) == 8 && !vlink_app_step(s, 30, 1));
    CHECK(vlink_app_recv(s, 1, NULL, 0, &len) == VLINK_E_WOULD_BLOCK);
    CHECK(write(fd, data + 8, 8) == 8 && !vlink_app_step(s, 31, 2));
    uint8_t buf[4];
    CHECK(vlink_app_recv(s, 1, buf, 3, &len) == VLINK_E_BUFFER_TOO_SMALL && len == 4);
    CHECK(!vlink_app_recv(s, 1, buf, sizeof buf, &len) && len == 4 && !memcmp(data + 6, buf, 4));
    CHECK(!vlink_app_step(s, 32, 2) && !vlink_app_recv(s, 1, NULL, 0, &len) && !len);
    /* Without a driver there is no local-work flag. The second message
     * must still cause fd readiness after the first has been consumed. */
    CHECK(write(fd, data, sizeof data) == sizeof data && !vlink_app_step(s, 32, 1));
    CHECK(!vlink_app_recv(s, 1, buf, sizeof buf, &len) && len == 4);
    int control;
    uint32_t flags;
    CHECK(!vlink_app_ipc_interest(s, &control, &flags) && flags == VLINK_APP_IPC_READ);
    struct pollfd p = {control, POLLIN, 0};
    CHECK(poll(&p, 1, 0) == 1 && p.revents == POLLIN);
    CHECK(!vlink_app_step(s, 32, 1) && !vlink_app_recv(s, 1, NULL, 0, &len) && !len);
    uint8_t oversize[] = {1, 0x60, 0, 0, 0, 33};
    CHECK(write(fd, oversize, 6) == 6 && vlink_app_step(s, 33, 1) == VLINK_E_REJECTED);
    CHECK(status(s).state == VLINK_APP_CLOSED);
    vlink_app_destroy(s); vlink_ipc_conn_close(peer);
    s = fragmented(&peer, NULL);
    CHECK(write(vlink_ipc_conn_fd(peer), data, 3) == 3 && !vlink_app_step(s, 30, 1));
    vlink_ipc_conn_close(peer);
    CHECK(vlink_app_step(s, 31, 1) == VLINK_E_CLOSED);
    vlink_app_destroy(s);
    s = fragmented(&peer, NULL);
    CHECK(!vlink_app_drain(s, 31) && !vlink_app_step(s, 30, 2));
    CHECK(vlink_app_step(s, 31, 1) == VLINK_E_TIMEOUT);
    vlink_app_destroy(s); vlink_ipc_conn_close(peer);
}

static void full_duplex(void) {
    vlink_ipc_conn *c[2]; connections(c);
    vlink_app_session *p[2];
    vlink_app_options opt = options();
    vlink_app_budget budget = {5u << 20, 0};
    opt.budget = &budget;
    opt.tx_bytes = VLINK_IPC_MAX_FRAME + 64;
    opt.rx_bytes = VLINK_IPC_MAX_FRAME;
    uint8_t *src = malloc(opt.rx_bytes), *dst = malloc(opt.rx_bytes);
    CHECK(src && dst);
    for (uint32_t i = 0; i < opt.rx_bytes; ++i) src[i] = (uint8_t)(i * 19 + i / 4096);
    for (int k = 0; k < 2; ++k) {
        int small = 4096;
        CHECK(!setsockopt(vlink_ipc_conn_fd(c[k]), SOL_SOCKET, SO_SNDBUF, &small, sizeof small));
        CHECK(!vlink_app_bind_ipc(c[k], &opt, &p[k]));
    }
    ready(p);
    for (int k = 0; k < 2; ++k) {
        CHECK(status(p[k]).max_message == opt.rx_bytes);
        CHECK(!vlink_app_send(p[k], 1, src, opt.rx_bytes));
        CHECK(vlink_app_send(p[k], 1, src, 128) == VLINK_E_WOULD_BLOCK);
    }
    for (int i = 0; i < 100; ++i) CHECK(!vlink_app_step(p[0], 2, 1));
    CHECK(status(p[0]).queued_frames == 1);
    int got[2] = {0};
    for (int round = 0; round < 20000 && (!got[0] || !got[1]); ++round) {
        for (int k = 0; k < 2; ++k) {
            CHECK(!vlink_app_step(p[k], 3, 2));
            if (got[k]) continue;
            size_t len = 0;
            vlink_result r = vlink_app_recv(p[k], 1, NULL, 0, &len);
            if (r == VLINK_E_WOULD_BLOCK) continue;
            CHECK(r == VLINK_E_BUFFER_TOO_SMALL && len == opt.rx_bytes);
            CHECK(!vlink_app_recv(p[k], 1, dst, len, &len) && !memcmp(src, dst, len));
            got[k] = 1;
        }
    }
    CHECK(got[0] && got[1]);
    CHECK(!status(p[0]).queued_bytes && !status(p[1]).queued_bytes);
    CHECK(!vlink_app_send(p[0], 1, NULL, 0));
    CHECK(!vlink_app_step(p[0], 4, 1) && !vlink_app_step(p[1], 4, 1));
    size_t n;
    CHECK(!vlink_app_recv(p[1], 1, NULL, 0, &n) && n == 0);
    drain(p);
    for (int k = 0; k < 2; ++k) vlink_app_destroy(p[k]);
    CHECK(!budget.used);
    free(src); free(dst);
}

static void profiles_and_chunks(void) {
    const uint32_t chunks[] = {65536, 4096, 16384, 65536};
    for (unsigned i = 0; i < 4; ++i) {
        vlink_ipc_conn *c[2]; connections(c);
        vlink_ipc_tuning t;
        int original;
        socklen_t len = sizeof original;
        CHECK(!getsockopt(vlink_ipc_conn_fd(c[0]), SOL_SOCKET, SO_SNDBUF, &original, &len));
        CHECK(!vlink_ipc_configure(c[0], (vlink_ipc_profile)i, &t));
        CHECK(t.send_bytes && t.receive_bytes && t.chunk_bytes == chunks[i]);
        CHECK(t.requested_bytes == (i >= 2 ? 131072u : 0u));
        if (i < 2) CHECK(t.send_bytes == (uint32_t)original);
        CHECK(vlink_ipc_configure(c[0], VLINK_IPC_PROFILE_SYSTEM, &t) == -1);
        if (i == VLINK_IPC_PROFILE_INTERACTIVE) {
            vlink_ipc_outbox *q = vlink_ipc_outbox_create(c[0], 256, 11000);
            uint8_t data[9000], buf[4096];
            for (size_t j = 0; j < sizeof data; ++j) data[j] = (uint8_t)(j / 31);
            CHECK(q && !vlink_ipc_outbox_enqueue_chunks(q, 9, 7, data, sizeof data, 4096));
            size_t used = vlink_ipc_outbox_bytes(q, VLINK_IPC_BULK);
            CHECK(used > sizeof data && vlink_ipc_outbox_enqueue_chunks(q, 9, 8, data, 5000, 4096) == -2);
            CHECK(used == vlink_ipc_outbox_bytes(q, VLINK_IPC_BULK));
            size_t off = 0;
            for (int j = 0; j < 4; ++j) {
                if (j == 1) CHECK(!vlink_ipc_outbox_enqueue(q, VLINK_IPC_CONTROL, 8, 0, "c", 1));
                CHECK(vlink_ipc_outbox_step(q, 100) == 1);
                uint32_t n;
                uint8_t lane, tag;
                CHECK(vlink_ipc_recv_frame(c[1], &lane, &tag, buf, sizeof buf, &n, 100) == 1);
                if (j == 1) CHECK(lane == VLINK_IPC_CONTROL && tag == 8 && n == 1 && buf[0] == 'c');
                else {
                    CHECK(lane == VLINK_IPC_BULK && tag == 9 && n == (j == 3 ? 808u : 4096u));
                    CHECK(!memcmp(data + off, buf, n)); off += n;
                }
            }
            CHECK(off == sizeof data && !vlink_ipc_outbox_bytes(q, VLINK_IPC_BULK));
            CHECK(!vlink_ipc_outbox_enqueue_chunks(q, 9, 9, data, sizeof data, 4096));
            CHECK(vlink_ipc_outbox_cancel(q, 9) == 3);
            vlink_ipc_outbox_pause_bulk(q, 1);
            CHECK(vlink_ipc_outbox_enqueue_chunks(q, 9, 7, data, sizeof data, 4096) == -2);
            CHECK(!vlink_ipc_outbox_bytes(q, VLINK_IPC_BULK));
            vlink_ipc_outbox_destroy(q);
        }
        vlink_ipc_conn_close(c[0]); vlink_ipc_conn_close(c[1]);
    }
}

static void wake_pair(int fd[2]) {
    CHECK(!socketpair(AF_UNIX, SOCK_DGRAM, 0, fd));
    for (int i = 0; i < 2; ++i) CHECK(!fcntl(fd[i], F_SETFL, O_NONBLOCK));
}

static void test_rings(void) {
    vlink_shm_ring ring[4];
    size_t bytes = vlink_shm_ring_required_bytes(4096);
    for (int i = 0; i < 4; ++i) {
        CHECK(!vlink_shm_ring_init(&ring[i], malloc(bytes), bytes, 4096));
        CHECK(!vlink_app_ipc_prepare_ring(&ring[i]));
        CHECK(vlink_app_ipc_prepare_ring(&ring[i]) == VLINK_E_INVALID_ARGUMENT);
    }
    vlink_ipc_conn *c[2]; connections(c);
    vlink_app_session *p[2];
    vlink_app_options opt = options();
    opt.required_features |= VLINK_APP_SHM;
    CHECK(vlink_app_bind_ipc(c[0], &opt, &p[0]) == VLINK_E_UNSUPPORTED);
    CHECK(vlink_app_bind_ipc_shm(c[0], &opt, ring, ring, &p[0]) == VLINK_E_INVALID_ARGUMENT);
    vlink_shm_ring wrong = ring[0]; wrong.capacity /= 2;
    CHECK(vlink_app_bind_ipc_shm(c[0], &opt, &wrong, &ring[1], &p[0]) == VLINK_E_INVALID_ARGUMENT);
    CHECK(!vlink_app_bind_ipc_shm(c[0], &opt, ring, &ring[1], &p[0]));
    CHECK(vlink_app_bind_ipc_shm(c[1], &opt, ring, &ring[1], &p[1]) == VLINK_E_WOULD_BLOCK);
    CHECK(!vlink_app_bind_ipc_shm(c[1], &opt, &ring[1], ring, &p[1]));
    CHECK(vlink_app_send(p[0], 0, "x", 1) == VLINK_E_WOULD_BLOCK);
    CHECK(!vlink_shm_ring_readable(ring));
    ready(p);
    CHECK(status(p[0]).features == (VLINK_APP_MESSAGE | VLINK_APP_SHM));
    CHECK(status(p[1]).max_message == 4090);
    int fd;
    uint32_t interest;
    CHECK(!vlink_app_ipc_interest(p[0], &fd, &interest) && (interest & VLINK_APP_IPC_PUMP));
    uint8_t data[4090] = {1, 2, 3}, buf[4090];
    CHECK(!vlink_app_send(p[0], 1, data, sizeof data));
    CHECK(!vlink_app_send(p[0], 1, "after", 5));
    CHECK(!vlink_app_drain(p[0], 200) && !vlink_app_step(p[0], 2, 4));
    CHECK(vlink_shm_ring_readable(ring) == 4096 && status(p[0]).queued_frames == 1);
    CHECK(!vlink_app_step(p[1], 2, 4));
    CHECK(!vlink_app_step(p[0], 3, 4) && vlink_shm_ring_readable(ring) == 11);
    size_t n;
    CHECK(vlink_app_recv(p[1], 1, buf, 4, &n) == VLINK_E_BUFFER_TOO_SMALL && n == sizeof data);
    CHECK(!vlink_app_recv(p[1], 1, buf, sizeof buf, &n) && !memcmp(buf, data, n));
    CHECK(!vlink_app_step(p[1], 3, 4));
    CHECK(!vlink_app_recv(p[1], 1, buf, sizeof buf, &n) && n == 5 && !memcmp(buf, "after", n));
    drain(p);
    for (int k = 0; k < 2; ++k) vlink_app_destroy(p[k]);

    /* A used ring, even empty, cannot be attached to a new generation. */
    connections(c);
    CHECK(vlink_app_bind_ipc_shm(c[0], &opt, ring, &ring[1], &p[0]) == VLINK_E_INVALID_ARGUMENT);
    CHECK(!vlink_app_bind_ipc_shm(c[0], &opt, &ring[2], &ring[3], &p[0]));
    vlink_app_destroy(p[0]);
    CHECK(vlink_app_bind_ipc_shm(c[1], &opt, &ring[2], &ring[3], &p[1]) == VLINK_E_INVALID_ARGUMENT);
    CHECK(vlink_app_bind_ipc_shm(c[1], &opt, &ring[3], &ring[2], &p[1]) == VLINK_E_INVALID_ARGUMENT);
    vlink_ipc_conn_close(c[1]);

    /* The same UID and service are insufficient to match unrelated rings. */
    for (int k = 0; k < 4; ++k) {
        CHECK(!vlink_shm_ring_init(&ring[k], ring[k].hdr, bytes, 4096));
        CHECK(!vlink_app_ipc_prepare_ring(&ring[k]));
    }
    connections(c);
    CHECK(!vlink_app_bind_ipc_shm(c[0], &opt, ring, &ring[1], &p[0]));
    CHECK(!vlink_app_bind_ipc_shm(c[1], &opt, &ring[2], &ring[3], &p[1]));
    CHECK(!vlink_app_step(p[0], 1, 2));
    CHECK(vlink_app_step(p[1], 1, 2) == VLINK_E_INTEGRITY && !status(p[1]).generation);
    for (int k = 0; k < 2; ++k) vlink_app_destroy(p[k]);

    /* Optional SHM may negotiate plain IPC, never switch after READY. */
    connections(c);
    for (int k = 0; k < 2; ++k) {
        CHECK(!vlink_shm_ring_init(&ring[k], ring[k].hdr, bytes, 4096));
        CHECK(!vlink_app_ipc_prepare_ring(&ring[k]));
    }
    opt.required_features = VLINK_APP_MESSAGE;
    opt.optional_features = VLINK_APP_SHM;
    CHECK(!vlink_app_bind_ipc_shm(c[0], &opt, &ring[1], ring, &p[0]));
    CHECK(!vlink_app_bind_ipc(c[1], &opt, &p[1]));
    int wake[2]; wake_pair(wake);
    CHECK(!vlink_app_ipc_set_wake_fd(p[0], wake[0]));
    CHECK(vlink_app_ipc_set_wake_fd(p[1], wake[1]) == VLINK_E_UNSUPPORTED);
    ready(p);
    CHECK(status(p[0]).features == VLINK_APP_MESSAGE);
    CHECK(!vlink_app_ipc_interest(p[0], &fd, &interest) && interest == VLINK_APP_IPC_READ);
    CHECK(!vlink_app_send(p[0], 1, data, 3) && !vlink_app_step(p[0], 2, 1));
    CHECK(!vlink_shm_ring_readable(&ring[1]) && !vlink_app_step(p[1], 2, 1));
    CHECK(!vlink_app_recv(p[1], 1, buf, sizeof buf, &n) && n == 3 && !memcmp(buf, data, n));
    drain(p);
    for (int k = 0; k < 2; ++k) vlink_app_destroy(p[k]);
    CHECK(!close(wake[0]) && !close(wake[1]));
    for (int k = 0; k < 4; ++k) free(ring[k].hdr);
}

static int pending(int fd) {
    struct pollfd f = {fd, POLLIN, 0};
    CHECK(poll(&f, 1, 0) >= 0 && !(f.revents & ~POLLIN));
    return !!(f.revents & POLLIN);
}

/* No timeout pump or synthetic notification may rescue a lost stream wake. */
static void stream_turn(vlink_app_driver *d, vlink_app_handle h, int local) {
    vlink_app_wait w;
    CHECK(!vlink_app_driver_get_wait(d, h, &w));
    CHECK(!!(w.flags & VLINK_APP_WAIT_RUN) == local);
    if (local) CHECK(!vlink_app_driver_timeout_ms(d, 100));
    else {
        CHECK((w.flags & VLINK_APP_WAIT_READ) && pending(w.fd));
        CHECK(!vlink_app_driver_notify(d, h));
    }
    uint32_t ran;
    CHECK(!vlink_app_driver_step(d, 100, 1, &ran) && ran == 1);
    vlink_app_event ev;
    while (!vlink_app_driver_next_event(d, &ev)) CHECK(ev.handle.slot == h.slot);
}

/* One write contains an empty message, a short-buffer retry and a prefix
 * of the third message. Split at each header/body boundary, including END
 * already in the same read as the last data. */
static void stream_split(size_t cut) {
    const uint8_t wire[] = {1, 0x60, 0, 0, 0, 0, 1, 0x60, 0, 0, 0, 4, 1, 2, 3, 4,
                           1, 0x60, 0, 0, 0, 3, 5, 6, 7, 1, 0x63, 0, 0, 0, 0};
    vlink_ipc_conn *peer;
    vlink_app_session *s = fragmented(&peer, NULL);
    vlink_app_driver *d;
    vlink_app_handle h;
    CHECK(!vlink_app_driver_create(1, 0, &d) && !vlink_app_driver_adopt(d, &s, &h));
    int fd = vlink_ipc_conn_fd(peer);
    size_t split = cut == 9 ? sizeof wire : 16 + cut, n;
    CHECK(write(fd, wire, split) == (ssize_t)split);
    stream_turn(d, h, 1); /* adoption */
    CHECK(!vlink_app_driver_recv(d, h, 1, NULL, 0, &n) && !n);
    vlink_app_wait w;
    CHECK(!vlink_app_driver_get_wait(d, h, &w) && !pending(w.fd));
    CHECK(vlink_app_driver_recv(d, h, 1, NULL, 0, &n) == VLINK_E_WOULD_BLOCK);
    stream_turn(d, h, 1);
    uint8_t buf[4];
    CHECK(vlink_app_driver_recv(d, h, 1, buf, 3, &n) == VLINK_E_BUFFER_TOO_SMALL && n == 4);
    CHECK(vlink_app_driver_recv(d, h, 0, buf, 4, &n) == VLINK_E_REJECTED && !n);
    CHECK(!vlink_app_driver_get_wait(d, h, &w) && !(w.flags & (VLINK_APP_WAIT_RUN | VLINK_APP_WAIT_READ)));
    uint32_t ran;
    CHECK(vlink_app_driver_timeout_ms(d, 100) == -1 && !vlink_app_driver_step(d, 100, 1, &ran) && !ran);
    CHECK(!vlink_app_driver_recv(d, h, 1, buf, 4, &n) && n == 4 && !memcmp(buf, wire + 12, n));
    if (cut) stream_turn(d, h, 1);
    if (split < sizeof wire) {
        CHECK(vlink_app_driver_recv(d, h, 1, buf, 4, &n) == VLINK_E_WOULD_BLOCK);
        CHECK(vlink_app_driver_timeout_ms(d, 100) == -1);
        CHECK(write(fd, wire + split, sizeof wire - split) == (ssize_t)(sizeof wire - split));
        stream_turn(d, h, 0);
    }
    CHECK(!vlink_app_driver_recv(d, h, 1, buf, 4, &n) && n == 3 && !memcmp(buf, wire + 22, n));
    stream_turn(d, h, cut < 6 || cut == 9); /* body-only retries read exactly the missing bytes */
    vlink_app_status st = VLINK_APP_STATUS_INIT;
    CHECK(!vlink_app_driver_get_status(d, h, &st) && st.state == VLINK_APP_DRAINING);
    stream_turn(d, h, 1);
    CHECK(!vlink_app_driver_get_status(d, h, &st) && st.state == VLINK_APP_CLOSED && !st.last_result);
    CHECK(!vlink_app_driver_destroy(d));
    vlink_ipc_conn_close(peer);
}

/* A full body quantum is still one receive turn if all bytes are ready.
 * The header must not force an extra turn or increase the body budget. */
static void stream_quantum(void) {
    vlink_ipc_conn *c[2]; connections(c);
    vlink_ipc_tuning t;
    CHECK(!vlink_ipc_configure(c[1], VLINK_IPC_PROFILE_INTERACTIVE, &t) && t.chunk_bytes == 4096);
    vlink_app_session *p[2];
    vlink_app_options opt = options();
    opt.rx_bytes = VLINK_IPC_MAX_FRAME;
    opt.tx_bytes = opt.rx_bytes + 64;
    for (int i = 0; i < 2; ++i) CHECK(!vlink_app_bind_ipc(c[i], &opt, &p[i]));
    ready(p);
    vlink_app_driver *d;
    vlink_app_handle h;
    CHECK(!vlink_app_driver_create(1, 0, &d) && !vlink_app_driver_adopt(d, &p[1], &h));
    stream_turn(d, h, 1);
    uint8_t data[4097], buf[4097];
    for (size_t i = 0; i < sizeof data; ++i) data[i] = (uint8_t)(i * 37);
    for (size_t size = 4090; size <= sizeof data; ++size) {
        CHECK(!vlink_app_send(p[0], 1, data, size) && !vlink_app_step(p[0], 2, 1));
        CHECK(!status(p[0]).queued_frames);
        stream_turn(d, h, 0);
        size_t n;
        if (size > t.chunk_bytes) {
            CHECK(vlink_app_driver_recv(d, h, 1, buf, sizeof buf, &n) == VLINK_E_WOULD_BLOCK);
            stream_turn(d, h, 0);
        }
        CHECK(!vlink_app_driver_recv(d, h, 1, buf, sizeof buf, &n) && n == size && !memcmp(buf, data, n));
    }
    /* The slot cursor is narrow, but partial frame progress must not wrap. */
    uint8_t *src = malloc(opt.rx_bytes), *dst = malloc(opt.rx_bytes);
    CHECK(src && dst);
    for (uint32_t i = 0; i < opt.rx_bytes; ++i) src[i] = (uint8_t)(i + i / 65536);
    CHECK(!vlink_app_send(p[0], 1, src, opt.rx_bytes));
    size_t n;
    vlink_result r;
    do {
        CHECK(!vlink_app_step(p[0], 3, 1));
        stream_turn(d, h, 0);
        r = vlink_app_driver_recv(d, h, 1, NULL, 0, &n);
    } while (r == VLINK_E_WOULD_BLOCK);
    CHECK(r == VLINK_E_BUFFER_TOO_SMALL && n == opt.rx_bytes);
    CHECK(!vlink_app_driver_recv(d, h, 1, dst, opt.rx_bytes, &n) && n == opt.rx_bytes && !memcmp(src, dst, n));
    free(src); free(dst);
    CHECK(!vlink_app_driver_destroy(d));
    vlink_app_destroy(p[0]);
}

enum stream_fault { TOO_LONG, EXPIRED, TRUNCATED };
static void stream_reject(enum stream_fault fault) {
    uint32_t grant = VLINK_APP_MESSAGE;
    vlink_ipc_conn *peer;
    vlink_app_session *s = fragmented(&peer, &grant);
    vlink_app_driver *d;
    vlink_app_handle h;
    CHECK(!vlink_app_driver_create(1, 0, &d) && !vlink_app_driver_adopt(d, &s, &h));
    uint8_t wire[] = {1, 0x60, 0, 0, 0, 1, 7, 1, 0x60, 0, 0, 0, 1, 8};
    if (fault == TOO_LONG) wire[12] = 33; /* above negotiated limit, below slot capacity */
    if (fault == TRUNCATED) wire[12] = 2;
    int fd = vlink_ipc_conn_fd(peer);
    CHECK(write(fd, wire, sizeof wire) == sizeof wire);
    stream_turn(d, h, 1);
    uint8_t byte;
    size_t n;
    CHECK(!vlink_app_driver_recv(d, h, 1, &byte, 1, &n) && n == 1 && byte == 7);
    if (fault == EXPIRED) grant = 0;
    if (fault == TRUNCATED) CHECK(!shutdown(fd, SHUT_WR));
    stream_turn(d, h, 1);
    vlink_app_status st = VLINK_APP_STATUS_INIT;
    CHECK(!vlink_app_driver_get_status(d, h, &st) && st.state == VLINK_APP_CLOSED);
    CHECK(st.last_result == (fault == TRUNCATED ? VLINK_E_CLOSED : VLINK_E_REJECTED));
    CHECK(vlink_app_driver_recv(d, h, 1, &byte, 1, &n) == VLINK_E_CLOSED && !n && byte == 7);
    CHECK(!vlink_app_driver_destroy(d));
    vlink_ipc_conn_close(peer);
}

enum wake_case { ONE_SIDED, BURST, REVOKED, BROKEN };
static void test_wake(enum wake_case mode) {
    vlink_ipc_conn *c[2]; connections(c);
    vlink_shm_ring ring[2];
    vlink_app_session *s[2];
    vlink_app_options opt = options();
    opt.required_features |= VLINK_APP_SHM;
    uint32_t grant = opt.required_features;
    size_t bytes = vlink_shm_ring_required_bytes(4096);
    int fd[2], control;
    uint32_t flags;
    wake_pair(fd);
    for (int i = 0; i < 2; ++i) {
        CHECK(!vlink_shm_ring_init(&ring[i], malloc(bytes), bytes, 4096));
        CHECK(!vlink_app_ipc_prepare_ring(&ring[i]));
    }
    for (int i = 0; i < 2; ++i) {
        if (i) opt.policy_ctx = &grant;
        CHECK(!vlink_app_bind_ipc_shm(c[i], &opt, &ring[i], &ring[1-i], &s[i]));
        CHECK(!vlink_app_ipc_interest(s[i], &control, &flags));
        CHECK(vlink_app_ipc_set_wake_fd(s[i], control) == VLINK_E_INVALID_ARGUMENT);
        CHECK(!fcntl(fd[i], F_SETFL, 0));
        CHECK(vlink_app_ipc_set_wake_fd(s[i], fd[i]) == VLINK_E_INVALID_ARGUMENT);
        CHECK(!fcntl(fd[i], F_SETFL, O_NONBLOCK));
        if (!i || mode != ONE_SIDED) CHECK(!vlink_app_ipc_set_wake_fd(s[i], fd[i]));
    }
    CHECK(vlink_app_ipc_set_wake_fd(s[0], fd[0]) == VLINK_E_WOULD_BLOCK);
    /* Publish before the other end has even consumed our HELLO. */
    CHECK(!vlink_app_step(s[0], 1, 1) && !vlink_app_step(s[1], 1, 1));
    CHECK(!vlink_app_send(s[1], 1, NULL, 0) && !vlink_app_send(s[1], 1, "two", 3));
    CHECK(!vlink_app_step(s[1], 2, 4) && !vlink_app_step(s[0], 2, 1));
    CHECK(vlink_app_ipc_set_wake_fd(s[1], fd[1]) == VLINK_E_WOULD_BLOCK);
    for (int i = 0; i < 2; ++i) {
        CHECK(!vlink_app_ipc_interest(s[i], &control, &flags));
        CHECK(flags == (VLINK_APP_IPC_READ | (mode == ONE_SIDED ? VLINK_APP_IPC_PUMP : VLINK_APP_IPC_WAKE)));
    }
    CHECK(pending(fd[0]) == (mode != ONE_SIDED));
    size_t n;
    uint8_t data[4090] = {7}, buf[4090];
    CHECK(!vlink_app_step(s[0], 3, 1) && !pending(fd[0])); /* just one hint for two frames */
    CHECK(!vlink_app_recv(s[0], 1, NULL, 0, &n) && !n);
    CHECK(!vlink_app_step(s[0], 4, 1) && !vlink_app_recv(s[0], 1, buf, sizeof buf, &n));
    CHECK(n == 3 && !memcmp(buf, "two", 3) && !pending(fd[1]));
    CHECK(!vlink_app_send(s[0], 1, data, sizeof data));
    CHECK(!vlink_app_send(s[0], 1, "next", 4));
    if (mode == BROKEN) {
        /* Fault injection: don't retry a committed push after send failure. */
        close(fd[1]); fd[1] = -1;
        CHECK(vlink_app_step(s[0], 5, 4) == VLINK_E_IO);
        CHECK(vlink_app_step(s[0], 6, 4) == VLINK_E_CLOSED && !status(s[0]).queued_frames);
    } else {
        CHECK(!vlink_app_drain(s[0], 200) && !vlink_app_step(s[0], 5, 4));
        CHECK(vlink_shm_ring_readable(ring) == 4096 && status(s[0]).queued_frames == 1);
        CHECK(pending(fd[1]) == (mode != ONE_SIDED));
        if (mode == REVOKED) {
            grant = 0;
            CHECK(vlink_app_step(s[1], 5, 1) == VLINK_E_REJECTED);
            CHECK(vlink_shm_ring_readable(ring) == 4096 && vlink_app_step(s[0], 6, 1) == VLINK_E_CLOSED);
        } else {
            CHECK(!vlink_app_step(s[1], 5, 1) && pending(fd[0]) == (mode == BURST));
            CHECK(!vlink_app_step(s[0], 6, 4) && !pending(fd[0]) && !status(s[0]).queued_frames);
            CHECK(vlink_shm_ring_readable(ring) == 10 && pending(fd[1]) == (mode == BURST));
            CHECK(!vlink_app_step(s[1], 6, 1) && !pending(fd[1])); /* still holding first slot */
            CHECK(vlink_app_recv(s[1], 1, buf, 2, &n) == VLINK_E_BUFFER_TOO_SMALL && n == sizeof data);
            CHECK(!vlink_app_recv(s[1], 1, buf, sizeof buf, &n) && !memcmp(buf, data, n));
            CHECK(!vlink_app_step(s[1], 7, 1) && pending(fd[0]) == (mode == BURST)); /* END can proceed */
            CHECK(!vlink_app_recv(s[1], 1, buf, sizeof buf, &n) && n == 4 && !memcmp(buf, "next", n));
            drain(s);
        }
    }
    for (int i = 0; i < 2; ++i) {
        vlink_app_destroy(s[i]);
        if (fd[i] >= 0) CHECK(!close(fd[i])); /* still owned by host */
    }
    for (int i = 0; i < 2; ++i) free(ring[i].hdr);
}

static uint64_t now_ms(void) {
    struct timespec ts;
    CHECK(!clock_gettime(CLOCK_MONOTONIC, &ts));
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

/* No periodic fallback: a lost notification must fail the watchdog, not be
 * repaired by the test. First saturate both directions, then trade batches. */
static void driven_side(vlink_app_session *s, int wake_fd, int child) {
    vlink_app_driver *d;
    vlink_app_handle h;
    CHECK(!vlink_app_ipc_set_wake_fd(s, wake_fd));
    CHECK(!vlink_app_driver_create(1, 0, &d) && !vlink_app_driver_adopt(d, &s, &h));
    uint64_t deadline = now_ms() + 8000;
    enum { MESSAGES = 3000, BATCH = 8 };
    unsigned sent = 0, got = 0, wakes = 0;
    for (;;) {
        uint64_t now = now_ms();
        CHECK(now < deadline);
        vlink_app_wait w;
        CHECK(!vlink_app_driver_get_wait(d, h, &w) && !(w.flags & VLINK_APP_WAIT_PUMP));
        if (vlink_app_driver_timeout_ms(d, now) != 0) {
            struct pollfd fds[] = {
                {w.fd, (short)(((w.flags & VLINK_APP_WAIT_READ) ? POLLIN : 0) |
                               ((w.flags & VLINK_APP_WAIT_WRITE) ? POLLOUT : 0)), 0},
                {(w.flags & VLINK_APP_WAIT_WAKE) ? wake_fd : -1, POLLIN, 0}
            };
            CHECK(poll(fds, 2, (int)(deadline - now)) > 0);
            if (fds[1].revents & POLLIN) ++wakes;
            CHECK(!vlink_app_driver_notify(d, h));
        }
        uint32_t ran;
        CHECK(!vlink_app_driver_step(d, now_ms(), 1, &ran) && ran == 1);
        vlink_app_event ev;
        while (!vlink_app_driver_next_event(d, &ev)) CHECK(ev.handle.slot == h.slot);
        vlink_app_status st = VLINK_APP_STATUS_INIT;
        CHECK(!vlink_app_driver_get_status(d, h, &st) && !st.last_result);
        if (st.state == VLINK_APP_CLOSED) break;
        if (st.state != VLINK_APP_READY) continue;
        CHECK((st.features & VLINK_APP_SHM) && st.generation == 1);
        CHECK(!vlink_app_driver_get_wait(d, h, &w) && (w.flags & VLINK_APP_WAIT_WAKE) && !w.deadline_ms);
        uint8_t buf[4090];
        size_t n;
        vlink_result r = vlink_app_driver_recv(d, h, 1, buf, sizeof buf, &n);
        CHECK(!r || r == VLINK_E_WOULD_BLOCK);
        if (!r) {
            CHECK(n == 1 + (got * 37) % sizeof buf);
            for (size_t j = 0; j < n; ++j) CHECK(buf[j] == (uint8_t)(got + 123u * (1-child)));
            ++got;
        }
        unsigned limit = got < 1024 ? 1024 : (got / BATCH + (child ? 0 : 1)) * BATCH;
        while (sent < MESSAGES && sent < limit && st.queued_frames < 3) {
            n = 1 + (sent * 37) % sizeof buf;
            memset(buf, (int)(sent + 123u * child), n);
            CHECK(!vlink_app_driver_send(d, h, 1, buf, n));
            ++sent; ++st.queued_frames;
        }
        if (sent == MESSAGES && got == MESSAGES) CHECK(!vlink_app_driver_drain(d, h, 1, deadline));
    }
    CHECK(sent == MESSAGES && got == MESSAGES && wakes);
    CHECK(!vlink_app_driver_destroy(d));
}

static void process_side(vlink_ipc_conn *c, vlink_shm_ring *tx, vlink_shm_ring *rx, int child, int wake_fd) {
    vlink_app_options opt = options();
    opt.required_features |= VLINK_APP_SHM;
    opt.max_pending_frames = 3;
    vlink_app_session *s = NULL;
    CHECK(!vlink_app_bind_ipc_shm(c, &opt, tx, rx, &s));
    if (wake_fd >= 0) {
        driven_side(s, wake_fd, child);
        CHECK(!close(wake_fd));
        return;
    }
    uint64_t deadline = now_ms() + 8000;
    enum { MESSAGES = 3000 };
    unsigned sent = 0, got = 0;
    while (status(s).state != VLINK_APP_CLOSED) {
        CHECK(now_ms() < deadline && !vlink_app_step(s, now_ms(), 4));
        if (status(s).state == VLINK_APP_AUTHORIZING || status(s).state == VLINK_APP_CLOSED) continue;
        CHECK(status(s).features & VLINK_APP_SHM);
        uint8_t buf[3001];
        if (sent < MESSAGES) {
            size_t n = 1 + (sent * 37) % sizeof buf;
            memset(buf, (int)(sent + 123u * child), n);
            vlink_result r = vlink_app_send(s, 1, buf, n);
            CHECK(!r || r == VLINK_E_WOULD_BLOCK);
            if (!r) ++sent;
        }
        size_t len;
        vlink_result r = vlink_app_recv(s, 1, buf, sizeof buf, &len);
        CHECK(!r || r == VLINK_E_WOULD_BLOCK);
        if (!r) {
            CHECK(len == 1 + (got * 37) % sizeof buf);
            for (size_t j = 0; j < len; ++j) CHECK(buf[j] == (uint8_t)(got + 123u * (1-child)));
            ++got;
        }
        if (sent == MESSAGES && got == MESSAGES && status(s).state == VLINK_APP_READY)
            CHECK(!vlink_app_drain(s, deadline));
    }
    CHECK(sent == MESSAGES && got == MESSAGES && !status(s).last_result);
    vlink_app_destroy(s);
}

static void two_processes(int wake) {
    char home[] = "/tmp/vl-shm-XXXXXX", endpoint[64], name[2][28];
    CHECK(mkdtemp(home));
    snprintf(endpoint, sizeof endpoint, "%s/socket", home);
    vlink_ipc_server *server;
    CHECK(!vlink_ipc_listen(endpoint, VLINK_IPC_SAME_UID_ONLY, &server));
    vlink_shm_region *region[2];
    vlink_shm_ring ring[2];
    for (int k = 0; k < 2; ++k) {
        snprintf(name[k], sizeof name[k], "vl-%s-%d", home + strlen(home) - 6, k);
        CHECK(!vlink_shm_region_create(name[k], 4096, 0, &region[k], &ring[k]));
        CHECK(!vlink_app_ipc_prepare_ring(&ring[k]));
    }
    int fd[2] = {-1, -1};
    if (wake) wake_pair(fd);
    pid_t child = fork();
    CHECK(child >= 0);
    vlink_ipc_conn *conn;
    if (!child) {
        if (wake) close(fd[0]);
        vlink_shm_region *attached[2];
        vlink_shm_ring view[2];
        for (int k = 0; k < 2; ++k) CHECK(!vlink_shm_region_attach(name[k], 4096, &attached[k], &view[k]));
        CHECK(!vlink_ipc_connect(endpoint, VLINK_IPC_SAME_UID_ONLY, 2000, &conn));
        process_side(conn, &view[1], &view[0], 1, fd[1]);
        for (int k = 0; k < 2; ++k) vlink_shm_region_close(attached[k]);
        _exit(0);
    }
    if (wake) close(fd[1]);
    CHECK(vlink_ipc_accept(server, 2000, &conn) == 1);
    vlink_ipc_server_close(server);
    CHECK(!rmdir(home));
    process_side(conn, &ring[0], &ring[1], 0, fd[0]);
    int code;
    CHECK(waitpid(child, &code, 0) == child && WIFEXITED(code) && !WEXITSTATUS(code));
    for (int k = 0; k < 2; ++k) vlink_shm_region_close(region[k]);
}

static void check_revoke(void) {
    vlink_ipc_conn *c[2]; connections(c);
    vlink_app_session *p[2];
    uint32_t grant = VLINK_APP_MESSAGE;
    vlink_app_options opt = options();
    opt.policy_ctx = &grant;
    for (int k = 0; k < 2; ++k) CHECK(!vlink_app_bind_ipc(c[k], &opt, &p[k]));
    ready(p);
    CHECK(!vlink_app_send(p[0], 1, "cached", 6));
    CHECK(!vlink_app_step(p[0], 2, 1) && !vlink_app_step(p[1], 2, 1));
    size_t n;
    CHECK(vlink_app_recv(p[1], 1, NULL, 0, &n) == VLINK_E_BUFFER_TOO_SMALL && n == 6);
    CHECK(!vlink_app_send(p[0], 1, "drop", 4));
    grant = 0;
    CHECK(vlink_app_step(p[0], 2, 1) == VLINK_E_REJECTED && !status(p[0]).queued_frames);
    char buf[6];
    CHECK(vlink_app_recv(p[1], 1, buf, sizeof buf, &n) == VLINK_E_REJECTED && !n);
    vlink_app_revoke(p[1]);
    CHECK(status(p[1]).last_result == VLINK_E_REJECTED);
    for (int k = 0; k < 2; ++k) vlink_app_destroy(p[k]);
}

int main(void) {
    check_ownership();
    split_and_close();
    for (size_t cut = 0; cut <= 9; ++cut) stream_split(cut);
    stream_quantum();
    stream_reject(TOO_LONG); stream_reject(EXPIRED); stream_reject(TRUNCATED);
    full_duplex();
    profiles_and_chunks();
    check_revoke();
    test_rings();
    test_wake(ONE_SIDED); test_wake(BURST); test_wake(REVOKED); test_wake(BROKEN);
    two_processes(0); two_processes(1);
    puts("app_ipc: UID, fragmentation, backpressure, drain, profiles and two-process SHM wakeups passed");
    return 0;
}
