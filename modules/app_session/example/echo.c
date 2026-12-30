/* POSIX, two endpoints on one owner thread. The default uses a Noise session
 * over a socket pair. --local is a separate, deliberately unencrypted demo. */
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE 1
#else
#define _POSIX_C_SOURCE 200809L
#endif
#include <vlink_app_driver.h>
#include <vlink/carrier.h>
#ifdef EXAMPLE_DIRECT_IPC
#include <vlink_app_ipc.h>
#endif
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

typedef struct endpoint {
    vlink_app_session *app; /* temporary, until adopted outside the callback */
    vlink_app_handle handle;
    vlink_node *node;
    vlink_app_options opt;
    char expected[65], home[64];
    int local;
} endpoint;

static uint64_t now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) abort();
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

static uint32_t allow(void *ctx, const vlink_app_peer_view *peer, const char *service, uint32_t requested) {
    const endpoint *e = ctx;
    if (strcmp(service, "demo/echo")) return 0;
    if (e->local) {
        /* Suitable only for this low-privilege demo: UID is not an app ID. */
        if (peer->evidence != VLINK_APP_LOCAL_UID || strcmp(peer->local_principal, e->expected)) return 0;
    } else if (peer->evidence != VLINK_APP_DEVICE_PIN || strcmp(peer->device_id, e->expected)) return 0;
    return requested & VLINK_APP_MESSAGE;
}

static void accept_one(void *ctx, vlink_session *core) {
    endpoint *e = ctx;
    if (e->app || e->handle.instance || vlink_app_bind_core(core, &e->opt, &e->app))
        vlink_session_close(core);
}

static int encrypted(endpoint p[2]) {
    for (int i = 0; i < 2; ++i) {
        vlink_options options = VLINK_OPTIONS_INIT;
        options.config.identity_home = p[i].home;
        if (vlink_carrier_open(&options, &p[i].node)) return -1;
        /* In a real app this pin comes from trusted enrollment, not the wire. */
        snprintf(p[1-i].expected, sizeof p[1-i].expected, "%s", vlink_node_public_key(p[i].node));
    }
    vlink_node_set_accept(p[1].node, accept_one, &p[1]);
    int fd[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd)) return -1;
    char *text = vlink_pairing_text(p[1].node, 60);
    vlink_session *core = NULL;
    int failed = !text || fcntl(fd[0], F_SETFL, O_NONBLOCK) || fcntl(fd[1], F_SETFL, O_NONBLOCK) ||
        vlink_carrier_accept_fd(p[1].node, fd[1]) ||
        vlink_carrier_dial_fd(p[0].node, fd[0], text, NULL, &core) ||
        vlink_app_bind_core(core, &p[0].opt, &p[0].app);
    vlink_free(text);
    close(fd[0]); close(fd[1]); /* the core duplicates the stream descriptors */
    return failed;
}

#ifdef EXAMPLE_DIRECT_IPC
static int local(endpoint p[2]) {
    char name[96];
    snprintf(name, sizeof name, "%s/socket", p[1].home);
    vlink_ipc_server *server = NULL;
    vlink_ipc_conn *c[2] = {NULL, NULL};
    int failed = vlink_ipc_listen(name, VLINK_IPC_SAME_UID_ONLY, &server) ||
        vlink_ipc_connect(name, VLINK_IPC_SAME_UID_ONLY, 1000, &c[0]) ||
        vlink_ipc_accept(server, 1000, &c[1]) != 1;
    vlink_ipc_server_close(server);
    for (int i = 0; i < 2; ++i) {
        p[i].local = 1;
        snprintf(p[i].expected, sizeof p[i].expected, "%u", (unsigned)geteuid());
        if (!failed && !vlink_app_bind_ipc(c[i], &p[i].opt, &p[i].app)) continue;
        vlink_ipc_conn_close(c[i]); /* ownership transfers only on success */
        failed = 1;
    }
    return failed;
}
#endif

/* One host wait for both endpoints. These two demo nodes have just one
 * carrier each. A general host can size the array with node_watches(NULL,0). */
static int advance(vlink_app_driver *d, endpoint p[2], uint64_t deadline) {
    struct pollfd fds[8];
    int local_fd[2] = {-1, -1}, count = 0;
    uint64_t now = now_ms();
    if (now >= deadline) return -1;
    int timeout = (int)(deadline - now);
    int wait = vlink_app_driver_timeout_ms(d, now);
    if (wait >= 0 && wait < timeout) timeout = wait;
    for (int i = 0; i < 2; ++i) {
        if (p[i].node) {
            vlink_watch watches[4];
            int n = vlink_node_watches(p[i].node, watches, 4);
            if (n < 0 || n > 4) return -1;
            for (int k = 0; k < n; ++k) {
                short events = (watches[k].events & VLINK_IO_READ ? POLLIN : 0) |
                               (watches[k].events & VLINK_IO_WRITE ? POLLOUT : 0);
                fds[count++] = (struct pollfd){watches[k].fd, events, 0};
            }
            wait = vlink_next_timeout_ms(p[i].node);
            if (wait >= 0 && wait < timeout) timeout = wait;
        } else {
            vlink_app_wait w;
            if (vlink_app_driver_get_wait(d, p[i].handle, &w)) return -1;
            if (w.fd < 0) continue;
            short events = (w.flags & VLINK_APP_WAIT_READ ? POLLIN : 0) |
                           (w.flags & VLINK_APP_WAIT_WRITE ? POLLOUT : 0);
            local_fd[i] = count;
            fds[count++] = (struct pollfd){w.fd, events, 0};
        }
    }
    if (poll(fds, (nfds_t)count, timeout) < 0) return errno == EINTR ? 0 : -1;
    for (int i = 0; i < 2; ++i) {
        if (p[i].node && vlink_poll(p[i].node, 0)) return -1;
        if (p[i].app) { /* accepted during poll */
            if (vlink_app_driver_adopt(d, &p[i].app, &p[i].handle)) return -1;
        } else if (p[i].handle.instance &&
                   (p[i].node || (local_fd[i] >= 0 && fds[local_fd[i]].revents))) {
            vlink_result r = vlink_app_driver_notify(d, p[i].handle);
            if (r && r != VLINK_E_CLOSED) return -1;
        }
    }
    uint32_t stepped;
    return vlink_app_driver_step(d, now_ms(), 2, &stepped);
}

static int echo(vlink_app_driver *d, endpoint p[2]) {
    uint64_t deadline = now_ms() + 5000;
    int sent = 0, echoed = 0, closed = 0;
    for (int i = 0; i < 2; ++i)
        if (p[i].app && vlink_app_driver_adopt(d, &p[i].app, &p[i].handle)) return -1;
    while (closed != 3) {
        if (advance(d, p, deadline)) return -1;
        vlink_app_event ev;
        vlink_result r;
        while (!(r = vlink_app_driver_next_event(d, &ev))) {
            /* Fixed pair, no slot reuse in this example. Use the full handle
             * on every operation, and the connection generation on data. */
            int i = ev.handle.slot == p[0].handle.slot ? 0 : 1;
            if (ev.kind == VLINK_APP_STATE_CHANGED) {
                vlink_app_status st = VLINK_APP_STATUS_INIT;
                if (vlink_app_driver_get_status(d, ev.handle, &st) || st.last_result) return -1;
                if (st.state == VLINK_APP_CLOSED) closed |= 1 << i;
                if (!i && !sent && st.state == VLINK_APP_READY) {
                    if (vlink_app_driver_send(d, ev.handle, ev.generation, "hello", 5)) return -1;
                    sent = 1;
                }
            } else if (ev.kind == VLINK_APP_READABLE) {
                char buf[32]; size_t n;
                if (vlink_app_driver_recv(d, ev.handle, ev.generation, buf, sizeof buf, &n) ||
                    n != 5 || memcmp(buf, "hello", 5)) return -1;
                if (i) {
                    if (vlink_app_driver_send(d, ev.handle, ev.generation, buf, n)) return -1;
                } else {
                    echoed = 1;
                    if (vlink_app_driver_drain(d, ev.handle, ev.generation, deadline)) return -1;
                }
            }
        }
        if (r != VLINK_E_WOULD_BLOCK) return -1;
    }
    return echoed ? 0 : -1;
}

int main(int argc, char **argv) {
    endpoint p[2] = {0};
    vlink_app_driver *driver = NULL;
    int failed = 1;
    if (vlink_app_driver_create(2, 0, &driver)) goto cleanup;
    for (int i = 0; i < 2; ++i) {
        char path[] = "/tmp/vl-echo-XXXXXX";
        if (!mkdtemp(path)) goto cleanup;
        strcpy(p[i].home, path);
        p[i].opt = (vlink_app_options)VLINK_APP_OPTIONS_INIT;
        p[i].opt.service = "demo/echo";
        p[i].opt.policy_ctx = &p[i];
        p[i].opt.allow = allow;
    }
    if (argc == 1) failed = encrypted(p);
#ifdef EXAMPLE_DIRECT_IPC
    else if (argc == 2 && !strcmp(argv[1], "--local")) failed = local(p);
#else
    (void)argv;
#endif
    if (!failed) failed = echo(driver, p);
cleanup:
    vlink_app_driver_destroy(driver);
    for (int i = 0; i < 2; ++i) {
        vlink_app_destroy(p[i].app);
        vlink_node_close(p[i].node);
        if (!p[i].home[0]) continue;
        char name[96];
        snprintf(name, sizeof name, "%s/identity", p[i].home); unlink(name);
        snprintf(name, sizeof name, "%s/peers", p[i].home); unlink(name);
        rmdir(p[i].home);
    }
    puts(failed ? "echo failed" : "echo: hello, drained");
    return failed ? 1 : 0;
}
