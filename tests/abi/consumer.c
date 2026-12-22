/* Build this translation unit separately against EACH historical include tree.
 * Do not include any current or private declaration in the old object. */
#include <vlink/vlink.h>
#include <stdio.h>
#include <string.h>

#define CHECK(expr) do { if (!(expr)) { fprintf(stderr, "consumer failed: %s\n", #expr); return 1; } } while (0)

int main(void) {
    char reason[80] = {0};
    vlink_config cfg = {0};
    cfg.insecure_no_aead = 1;
    cfg.bind_addr = "127.0.0.1";
    vlink_node *legacy = vlink_node_open(&cfg, reason, sizeof reason);
    CHECK(legacy != NULL);
    int fd = -1;
    CHECK(vlink_fds(legacy, &fd, 1) == 1 && fd >= 0);
    CHECK(vlink_poll(legacy, 0) == 0);
    vlink_node_close(legacy);
#if VLINK_VERSION_MAJOR > 0 || VLINK_VERSION_MINOR >= 5
    vlink_options opts = VLINK_OPTIONS_INIT;
    opts.config = cfg;
    vlink_node *node = NULL;
    CHECK(vlink_open(&opts, &node) == VLINK_OK && node);
    vlink_watch watch;
    CHECK(vlink_node_watches(node, &watch, 1) == 1 && (watch.events & VLINK_IO_READ));
    CHECK(vlink_node_udp_port(node) != 0);
    CHECK(!strcmp(vlink_error_string(VLINK_E_WOULD_BLOCK), "would-block"));
    uint8_t digest[32];
    CHECK(vlink_transfer_digest(NULL, 0, digest) == VLINK_OK && digest[0] == 0x0e);
    vlink_node_close(node);
#endif
    printf("consumer %d.%d passed\n", VLINK_VERSION_MAJOR, VLINK_VERSION_MINOR);
    return 0;
}
