#include "app_pair.h"
#include <vlink_app_driver.h>
#include <poll.h>

typedef struct fixture {
    test_pair pair;
    vlink_app_driver *d;
    vlink_app_handle h[2];
    uint64_t until;
} fixture;

static vlink_app_status status(fixture *f, int i) {
    vlink_app_status st = VLINK_APP_STATUS_INIT;
    CHECK(!vlink_app_driver_get_status(f->d, f->h[i], &st));
    return st;
}

static vlink_app_wait interest(fixture *f, int i) {
    vlink_app_wait w;
    CHECK(!vlink_app_driver_get_wait(f->d, f->h[i], &w));
    return w;
}

static void events(vlink_app_driver *d) {
    vlink_app_event ev;
    vlink_result r;
    while (!(r = vlink_app_driver_next_event(d, &ev))) {
        vlink_app_status st = VLINK_APP_STATUS_INIT;
        CHECK(!vlink_app_driver_get_status(d, ev.handle, &st) && ev.generation == st.generation);
    }
    CHECK(r == VLINK_E_WOULD_BLOCK);
}

static uint32_t step(vlink_app_driver *d, uint64_t now, uint32_t quota) {
    uint32_t ran;
    CHECK(!vlink_app_driver_step(d, now, quota, &ran) && ran <= quota);
    return ran;
}

/* Feed actual socket readiness, never invent a ring notification. Each
 * encrypted endpoint is notified after polling its node, not from a callback. */
static void tick(fixture *f) {
    CHECK(test_now() < f->until);
    pair_poll(&f->pair);
    for (int i = 0; i < 2; ++i) {
        vlink_app_wait w = interest(f, i);
        if (w.flags & VLINK_APP_WAIT_NODE) {
            CHECK(w.fd == -1 && f->pair.end[i].node);
            CHECK(!vlink_app_driver_notify(f->d, f->h[i]));
        } else if (w.fd >= 0) {
            struct pollfd fd = {w.fd, 0, 0};
            if (w.flags & VLINK_APP_WAIT_READ) fd.events |= POLLIN;
            if (w.flags & VLINK_APP_WAIT_WRITE) fd.events |= POLLOUT;
            CHECK(poll(&fd, 1, 0) >= 0);
            if (fd.revents) CHECK(!vlink_app_driver_notify(f->d, f->h[i]));
        }
    }
    step(f->d, test_now(), 1);
}

static void ready(fixture *f) {
    while (status(f, 0).state != VLINK_APP_READY || status(f, 1).state != VLINK_APP_READY) tick(f);
    events(f->d);
}

static void init(fixture *f, enum backend mode) {
    pair_open(&f->pair, mode);
    CHECK(!vlink_app_driver_create(2, 2, &f->d));
    f->until = test_now() + 5000;
    for (int i = 0; i < 2; ++i) {
        if (mode == ENCRYPTED) f->pair.end[i].allow |= VLINK_APP_LATEST;
        CHECK(!vlink_app_driver_adopt(f->d, &f->pair.end[i].app, &f->h[i]) && !f->pair.end[i].app);
        CHECK(interest(f, i).flags & VLINK_APP_WAIT_RUN);
    }
    CHECK(vlink_app_driver_timeout_ms(f->d, test_now()) == 0);
    ready(f);
}

static void finish(fixture *f) {
    CHECK(!vlink_app_driver_destroy(f->d));
    pair_drop(&f->pair);
}

static void exercise(enum backend mode) {
    fixture f;
    init(&f, mode);
    vlink_app_driver *d = f.d;
    vlink_app_handle a = f.h[0], b = f.h[1];
    vlink_app_wait w = interest(&f, 1);
    CHECK(!!(w.flags & VLINK_APP_WAIT_PUMP) == (mode == SHARED));
    CHECK(!!w.deadline_ms == (mode == SHARED));
    CHECK(vlink_app_driver_send(d, a, 0, NULL, 0) == VLINK_E_REJECTED);
    CHECK(vlink_app_driver_drain(d, a, 0, f.until) == VLINK_E_REJECTED);
    char buf[8]; size_t n;
    if (mode == ENCRYPTED) {
        CHECK(!vlink_app_driver_send_latest(d, a, 1, 7, 0, "old", 3));
        CHECK(!vlink_app_driver_send_latest(d, a, 1, 7, 0, "new", 3));
        while (vlink_app_driver_recv_latest(d, b, 1, NULL, 0, &n) == VLINK_E_WOULD_BLOCK) tick(&f);
        CHECK(n == 3 && !vlink_app_driver_recv_latest(d, b, 1, buf, sizeof buf, &n));
        CHECK(!memcmp(buf, "new", n));
    } else {
        CHECK(vlink_app_driver_send_latest(d, a, 1, 7, 0, "x", 1) == VLINK_E_UNSUPPORTED);
        CHECK(vlink_app_driver_rebind_core(d, a, 1, NULL, 0) == VLINK_E_UNSUPPORTED);
    }
    for (int i = 0; i < 4; ++i) CHECK(!vlink_app_driver_send(d, a, 1, "echo", (size_t)i));
    CHECK(vlink_app_driver_send(d, a, 1, NULL, 0) == VLINK_E_WOULD_BLOCK);
    CHECK(!vlink_app_driver_drain(d, a, 1, f.until));
    for (int i = 0; i < 4; ++i) {
        vlink_result r;
        while ((r = vlink_app_driver_recv(d, b, 1, NULL, 0, &n)) == VLINK_E_WOULD_BLOCK) tick(&f);
        CHECK(n == (size_t)i && r == (i ? VLINK_E_BUFFER_TOO_SMALL : VLINK_OK));
        if (!i) continue;
        CHECK(!(interest(&f, 1).flags & VLINK_APP_WAIT_READ));
        for (int k = 0; k < 5; ++k) tick(&f);
        CHECK(!vlink_app_driver_recv(d, b, 1, buf, sizeof buf, &n) && n == (size_t)i);
        CHECK(!memcmp(buf, "echo", n));
    }
    while (status(&f, 0).state != VLINK_APP_CLOSED || status(&f, 1).state != VLINK_APP_CLOSED) tick(&f);
    CHECK(!status(&f, 0).last_result && !status(&f, 1).last_result);
    events(d);
    CHECK(vlink_app_driver_timeout_ms(d, test_now()) == -1);
    CHECK(!interest(&f, 1).flags && interest(&f, 1).fd == -1);
    finish(&f);
}

static void deadlines_and_slots(void) {
    test_pair p;
    pair_open(&p, DIRECT);
    vlink_app_driver *d, *other;
    vlink_app_handle a, b, unused;
    CHECK(vlink_app_driver_create(0, 0, &d) == VLINK_E_INVALID_ARGUMENT && !d);
    CHECK(!vlink_app_driver_create(1, 0, &d) && !vlink_app_driver_create(1, 0, &other));
    vlink_app_session *alias = p.end[0].app;
    CHECK(!vlink_app_driver_adopt(d, &p.end[0].app, &a) && !p.end[0].app);
    CHECK(vlink_app_driver_adopt(other, &alias, &unused) == VLINK_E_WOULD_BLOCK && alias);
    CHECK(vlink_app_driver_adopt(d, &p.end[1].app, &unused) == VLINK_E_WOULD_BLOCK && p.end[1].app);
    CHECK(vlink_app_step(alias, 1, 1) == VLINK_E_INVALID_ARGUMENT);
    vlink_app_destroy(alias); /* an alias cannot free a driver-owned binding */
    CHECK(!vlink_app_driver_notify(d, a) && !vlink_app_driver_notify(d, a));
    CHECK(step(d, 10, 1) == 1 && !step(d, 10, 1));
    events(d);
    uint32_t ran;
    CHECK(vlink_app_driver_step(d, 9, 1, &ran) == VLINK_E_INVALID_ARGUMENT && !ran);
    CHECK(vlink_app_driver_step(d, 11, 0, &ran) == VLINK_E_INVALID_ARGUMENT && !ran);
    CHECK(vlink_app_driver_timeout_ms(d, 10) == 10000 && !step(d, 10009, 1));
    CHECK(vlink_app_driver_timeout_ms(d, 10010) == 0 && step(d, 10010, 1) == 1);
    vlink_app_status st = VLINK_APP_STATUS_INIT;
    CHECK(!vlink_app_driver_get_status(d, a, &st) && st.last_result == VLINK_E_TIMEOUT);
    CHECK(!vlink_app_driver_remove(d, a));
    CHECK(!vlink_app_driver_adopt(d, &p.end[1].app, &b));
    CHECK(a.slot == b.slot && a.version != b.version && a.instance == b.instance);
    CHECK(vlink_app_driver_get_status(d, a, &st) == VLINK_E_NOT_FOUND);
    CHECK(vlink_app_driver_remove(d, a) == VLINK_E_NOT_FOUND);
    CHECK(vlink_app_driver_notify(other, b) == VLINK_E_NOT_FOUND);
    CHECK(!vlink_app_driver_revoke(d, b) && !vlink_app_driver_close(d, b));
    CHECK(!vlink_app_driver_get_status(d, b, &st) && st.last_result == VLINK_E_REJECTED);
    CHECK(!vlink_app_driver_destroy(d) && !vlink_app_driver_destroy(other));
    pair_drop(&p);
    pair_open(&p, DIRECT);
    CHECK(!vlink_app_driver_create(1, 0, &d));
    CHECK(!vlink_app_driver_adopt(d, &p.end[0].app, &b));
    CHECK(a.slot == b.slot && a.version == b.version && a.instance != b.instance);
    CHECK(vlink_app_driver_revoke(d, a) == VLINK_E_NOT_FOUND);
    CHECK(!vlink_app_driver_destroy(d));
    pair_drop(&p);
}

/* A local write by itself should not issue a speculative socket read. But
 * coalescing a send with a real read wake must never lose that wake. */
static void socket_wakes(void) {
    fixture f;
    init(&f, DIRECT);
    vlink_app_handle a = f.h[0], b = f.h[1];
    CHECK(!vlink_app_driver_send(f.d, a, 1, "a", 1));
    CHECK(step(f.d, test_now(), 2) == 1);
    CHECK(!vlink_app_driver_send(f.d, b, 1, "b", 1));
    CHECK(step(f.d, test_now(), 2) == 1);
    CHECK((interest(&f, 1).flags & (VLINK_APP_WAIT_READ | VLINK_APP_WAIT_RUN)) == VLINK_APP_WAIT_READ);
    char buf[2]; size_t n;
    CHECK(vlink_app_driver_recv(f.d, b, 1, buf, sizeof buf, &n) == VLINK_E_WOULD_BLOCK);
    CHECK(!vlink_app_driver_notify(f.d, a));
    CHECK(!vlink_app_driver_send(f.d, a, 1, "c", 1));
    CHECK(!vlink_app_driver_send(f.d, b, 1, "d", 1));
    CHECK(!vlink_app_driver_notify(f.d, b));
    CHECK(step(f.d, test_now(), 2) == 2);
    CHECK(!vlink_app_driver_recv(f.d, a, 1, buf, sizeof buf, &n) && n == 1 && buf[0] == 'b');
    CHECK(!vlink_app_driver_recv(f.d, b, 1, buf, sizeof buf, &n) && n == 1 && buf[0] == 'a');
    events(f.d);
    /* Depending on the order of the two writes, the second message can be
     * in the receive slot or still on the socket. Never synthesize a wake. */
    int local = 0;
    for (int i = 0; i < 2; ++i) {
        vlink_app_wait w = interest(&f, i);
        if (w.flags & VLINK_APP_WAIT_RUN) ++local;
    }
    CHECK(local <= 1 && vlink_app_driver_timeout_ms(f.d, test_now()) == (local ? 0 : -1));
    for (int i = 0; i < 2; ++i) {
        vlink_app_wait w = interest(&f, i);
        if (w.flags & VLINK_APP_WAIT_RUN) continue;
        struct pollfd fd = {w.fd, POLLIN, 0};
        CHECK((w.flags & VLINK_APP_WAIT_READ) && poll(&fd, 1, 1000) == 1);
        CHECK(!vlink_app_driver_notify(f.d, f.h[i]));
    }
    CHECK(step(f.d, test_now(), 2) == 2);
    CHECK(!vlink_app_driver_recv(f.d, a, 1, buf, sizeof buf, &n) && buf[0] == 'd');
    CHECK(!vlink_app_driver_recv(f.d, b, 1, buf, sizeof buf, &n) && buf[0] == 'c');
    events(f.d);
    CHECK(vlink_app_driver_timeout_ms(f.d, test_now()) == -1);
    finish(&f);
}

static void reenter(void *ctx) {
    fixture *f = ctx;
    uint32_t ran;
    CHECK(vlink_app_driver_destroy(f->d) == VLINK_E_WOULD_BLOCK);
    CHECK(vlink_app_driver_remove(f->d, f->h[1]) == VLINK_E_WOULD_BLOCK);
    CHECK(vlink_app_driver_notify(f->d, f->h[0]) == VLINK_E_WOULD_BLOCK);
    CHECK(vlink_app_driver_step(f->d, test_now(), 1, &ran) == VLINK_E_WOULD_BLOCK);
    f->pair.end[0].probe = NULL;
}

static void expired_policy(void) {
    fixture f;
    init(&f, DIRECT);
    f.pair.end[0].probe = reenter;
    f.pair.end[0].probe_ctx = &f;
    CHECK(!vlink_app_driver_send(f.d, f.h[0], 1, "item", 4) && !f.pair.end[0].probe);
    size_t n;
    while (vlink_app_driver_recv(f.d, f.h[1], 1, NULL, 0, &n) == VLINK_E_WOULD_BLOCK) tick(&f);
    CHECK(n == 4);
    f.pair.end[1].allow = 0;
    char buf[4] = {0};
    CHECK(vlink_app_driver_recv(f.d, f.h[1], 1, buf, sizeof buf, &n) == VLINK_E_REJECTED);
    CHECK(!n && !buf[0] && status(&f, 1).last_result == VLINK_E_REJECTED);
    finish(&f);
}

static void rebind(void) {
    fixture f;
    init(&f, ENCRYPTED);
    test_end *p = f.pair.end;
    vlink_app_handle a = f.h[0];
    CHECK(!vlink_app_driver_send(f.d, a, 1, "old", 3));
    vlink_session_close(p[0].core);
    CHECK(step(f.d, test_now(), 2) > 0);
    CHECK(status(&f, 0).state == VLINK_APP_OFFLINE && !status(&f, 0).queued_frames);
    CHECK(!vlink_app_driver_remove(f.d, f.h[1]));
    int fd[2];
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, fd));
    for (int i = 0; i < 2; ++i) CHECK(!fcntl(fd[i], F_SETFL, O_NONBLOCK));
    CHECK(!vlink_carrier_accept_fd(p[1].node, fd[1]));
    CHECK(!vlink_carrier_dial_fd(p[0].node, fd[0], NULL, p[0].pin, &p[0].core));
    close(fd[0]); close(fd[1]);
    CHECK(!vlink_session_enable_messages(p[0].core));
    while (!p[1].app || vlink_session_get_state(p[0].core) != VLINK_OPEN) {
        CHECK(test_now() < f.until); pair_poll(&f.pair);
    }
    CHECK(!vlink_app_driver_adopt(f.d, &p[1].app, &f.h[1]));
    CHECK(vlink_app_driver_rebind_core(f.d, a, 0, p[0].core, f.until) == VLINK_E_REJECTED);
    CHECK(!vlink_app_driver_rebind_core(f.d, a, 1, p[0].core, f.until));
    CHECK(status(&f, 0).state == VLINK_APP_AUTHORIZING && status(&f, 0).generation == 1);
    ready(&f);
    CHECK(status(&f, 0).generation == 2 && status(&f, 1).generation == 1);
    CHECK(vlink_app_driver_send(f.d, a, 1, NULL, 0) == VLINK_E_REJECTED);
    CHECK(!vlink_app_driver_send(f.d, a, 2, "data", 4));
    size_t n;
    while (vlink_app_driver_recv(f.d, f.h[1], 1, NULL, 0, &n) == VLINK_E_WOULD_BLOCK) tick(&f);
    CHECK(n == 4); /* old queue not replayed */
    events(f.d);
    vlink_node_close(p[1].node); p[1].node = NULL;
    CHECK(vlink_app_driver_timeout_ms(f.d, test_now()) == 0);
    CHECK(status(&f, 1).state == VLINK_APP_CLOSED && status(&f, 1).last_result == VLINK_E_CLOSED);
    CHECK(vlink_app_driver_recv(f.d, f.h[1], 1, NULL, 0, &n) == VLINK_E_CLOSED && !n);
    finish(&f);
}

/* Both cursors can point into a suffix that is removed between turns. Keep
 * the lower slots live, then reuse an interior hole and the old tail. */
static void sparse_slots(void) {
    test_pair pairs[5];
    vlink_app_driver *d;
    vlink_app_handle h[6], added[4];
    vlink_app_event ev;
    CHECK(!vlink_app_driver_create(4096, 0, &d));
    for (int i = 0; i < 5; ++i) pair_open(&pairs[i], DIRECT);
    for (int i = 0; i < 6; ++i) {
        CHECK(!vlink_app_driver_adopt(d, &pairs[i/2].end[i%2].app, &h[i]));
        CHECK(h[i].slot == (uint32_t)i);
    }
    CHECK(step(d, 10, 4) == 4);
    for (int i = 0; i < 4; ++i)
        CHECK(!vlink_app_driver_next_event(d, &ev) && ev.handle.slot == (uint32_t)i);
    for (int i = 2; i < 6; ++i) CHECK(!vlink_app_driver_remove(d, h[i]));
    CHECK(!vlink_app_driver_notify(d, h[0]));
    CHECK(step(d, 11, 1) == 1 && pairs[0].end[0].calls == 2);
    CHECK(!vlink_app_driver_next_event(d, &ev) && ev.handle.slot == 0);
    events(d);
    CHECK(vlink_app_driver_timeout_ms(d, 11) == -1);
    for (int i = 0; i < 2; ++i) {
        CHECK(!vlink_app_driver_adopt(d, &pairs[3].end[i].app, &added[i]));
        CHECK(added[i].slot == h[i+2].slot && added[i].version != h[i+2].version);
        CHECK(vlink_app_driver_notify(d, h[i+2]) == VLINK_E_NOT_FOUND);
    }
    CHECK(!vlink_app_driver_remove(d, h[1]));
    CHECK(!vlink_app_driver_adopt(d, &pairs[4].end[0].app, &added[2]));
    CHECK(added[2].slot == 1 && added[2].version != h[1].version);
    CHECK(!vlink_app_driver_adopt(d, &pairs[4].end[1].app, &added[3]));
    CHECK(added[3].slot == 4 && added[3].version != h[4].version);
    CHECK(step(d, 12, 1) == 1 && pairs[4].end[0].calls == 1);
    CHECK(!vlink_app_driver_next_event(d, &ev) && ev.handle.slot == 1);
    CHECK(step(d, 12, 4096) == 3);
    events(d);
    CHECK(vlink_app_driver_timeout_ms(d, 12) == 10000);
    CHECK(!vlink_app_driver_remove(d, h[0]));
    for (int i = 0; i < 4; ++i) CHECK(!vlink_app_driver_remove(d, added[i]));
    CHECK(!step(d, 13, 4096) && vlink_app_driver_timeout_ms(d, 13) == -1);
    CHECK(vlink_app_driver_next_event(d, &ev) == VLINK_E_WOULD_BLOCK);
    CHECK(!vlink_app_driver_destroy(d));
    for (int i = 0; i < 5; ++i) pair_drop(&pairs[i]);
}

/* Advance both cursors into a future hole, merge from both directions, then
 * fill a prefix of that hole. Each remaining slot must be visited once. */
static void fragmented_slots(void) {
    test_pair pairs[10];
    vlink_app_driver *d;
    vlink_app_handle h[16];
    vlink_app_event ev;
    CHECK(!vlink_app_driver_create(16, 0, &d));
    for (int i = 0; i < 10; ++i) pair_open(&pairs[i], DIRECT);
    for (int i = 0; i < 16; ++i)
        CHECK(!vlink_app_driver_adopt(d, &pairs[i/2].end[i%2].app, &h[i]));
    CHECK(step(d, 10, 8) == 8);
    for (int i = 0; i < 8; ++i)
        CHECK(!vlink_app_driver_next_event(d, &ev) && ev.handle.slot == (uint32_t)i);
    const int order[] = {8, 9, 11, 10, 5, 6, 4, 7, 2, 3, 0, 1};
    for (unsigned i = 0; i < sizeof order / sizeof order[0]; ++i)
        CHECK(!vlink_app_driver_remove(d, h[order[i]]));
    for (int i = 12; i < 16; ++i) {
        CHECK(step(d, 11, 1) == 1 && pairs[i/2].end[i%2].calls == 1);
        CHECK(!vlink_app_driver_next_event(d, &ev) && ev.handle.slot == (uint32_t)i);
    }
    events(d);
    CHECK(!step(d, 12, 16) && vlink_app_driver_timeout_ms(d, 12) == 9999);
    for (int i = 0; i < 4; ++i) {
        vlink_app_handle old = h[i];
        CHECK(!vlink_app_driver_adopt(d, &pairs[8+i/2].end[i%2].app, &h[i]));
        CHECK(h[i].slot == old.slot && h[i].version != old.version);
        CHECK(vlink_app_driver_notify(d, old) == VLINK_E_NOT_FOUND);
    }
    CHECK(step(d, 13, 16) == 4);
    events(d);
    CHECK(vlink_app_driver_timeout_ms(d, 13) == 9998);
    for (int i = 12; i < 16; ++i) CHECK(!vlink_app_driver_remove(d, h[i]));
    CHECK(vlink_app_driver_timeout_ms(d, 13) == 10000);
    for (int i = 0; i < 4; ++i) CHECK(!vlink_app_driver_notify(d, h[i]));
    CHECK(step(d, 14, 16) == 4);
    events(d);
    CHECK(vlink_app_driver_timeout_ms(d, 14) == -1);
    CHECK(!vlink_app_driver_destroy(d));
    for (int i = 0; i < 10; ++i) pair_drop(&pairs[i]);
}

static void fairness(void) {
    enum { COUNT = 64 };
    test_pair pairs[COUNT/2];
    vlink_app_driver *d;
    vlink_app_handle h[COUNT];
    CHECK(!vlink_app_driver_create(COUNT, 0, &d));
    for (int i = 0; i < COUNT; ++i) {
        if (!(i % 2)) pair_open(&pairs[i/2], DIRECT);
        test_end *e = &pairs[i/2].end[i%2];
        CHECK(!vlink_app_driver_adopt(d, &e->app, &h[i]));
    }
    pairs[2].end[0].allow = 0; /* one failure must not abort the scan */
    for (int i = 0; i < COUNT; ++i) {
        CHECK(!vlink_app_driver_notify(d, h[0])); /* hot slot, even while others wait */
        CHECK(step(d, 1, 1) == 1 && pairs[i/2].end[i%2].calls == 1);
    }
    for (int i = 0; i < COUNT; ++i) {
        vlink_app_event ev;
        CHECK(!vlink_app_driver_next_event(d, &ev) && ev.handle.slot == h[i].slot);
        CHECK(ev.kind == VLINK_APP_STATE_CHANGED);
    }
    vlink_app_status st = VLINK_APP_STATUS_INIT;
    CHECK(!vlink_app_driver_get_status(d, h[4], &st) && st.last_result == VLINK_E_REJECTED);
    events(d);
    CHECK(step(d, 2, COUNT) == 1);
    events(d);
    CHECK(!step(d, 3, COUNT)); /* idle sessions do not run policy */
    CHECK(!vlink_app_driver_destroy(d));
    for (int i = 0; i < COUNT/2; ++i) pair_drop(&pairs[i]);
}

int main(void) {
    exercise(DIRECT); exercise(SHARED); exercise(ENCRYPTED);
    deadlines_and_slots(); socket_wakes(); expired_policy(); rebind();
    sparse_slots(); fragmented_slots(); fairness();
    puts("app driver: handles, wakeups, deadlines, fairness, policy and rebind passed");
    return 0;
}
