#include <vlink_apple/network.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

enum { CHUNK = 16384 };

/* One operation per direction. A completion owns a reference, but never a
 * node/session pointer. Publishing pending=false hands the slot back to poll. */
typedef struct {
    nw_connection_t connection;
    atomic_uint refs;
    atomic_bool reading, writing, failed;
    int eof;
    size_t begin, end;
    unsigned char bytes[CHUNK];
} network_io;

nw_parameters_t vlink_apple_peer_parameters(void) {
    nw_parameters_t p = nw_parameters_create_secure_tcp(NW_PARAMETERS_DISABLE_PROTOCOL,
                                                        NW_PARAMETERS_DEFAULT_CONFIGURATION);
    if (p) nw_parameters_set_include_peer_to_peer(p, true);
    return p;
}

static void drop(network_io *io) {
    if (atomic_fetch_sub(&io->refs, 1) == 1) {
        nw_release(io->connection);
        free(io);
    }
}

static void stop(void *ctx) {
    network_io *io = ctx;
    nw_connection_cancel(io->connection);
    drop(io);
}

static ptrdiff_t read_some(void *ctx, void *dst, size_t cap) {
    network_io *io = ctx;
    if (atomic_load(&io->reading)) return atomic_load(&io->failed) ? VLINK_E_IO : VLINK_E_WOULD_BLOCK;
    if (io->end > io->begin) {
        size_t n = io->end - io->begin;
        if (n > cap) n = cap;
        memcpy(dst, io->bytes + io->begin, n);
        io->begin += n;
        return (ptrdiff_t)n;
    }
    if (atomic_load(&io->failed)) return VLINK_E_IO;
    if (io->eof) return 0;
    atomic_store(&io->reading, true);
    atomic_fetch_add(&io->refs, 1);
    nw_connection_receive(io->connection, 1, CHUNK, ^(dispatch_data_t data,
                          nw_content_context_t context, bool complete, nw_error_t error) {
        (void)context;
        io->begin = io->end = 0;
        if (data) {
            bool ok = dispatch_data_apply(data, ^bool(dispatch_data_t region, size_t offset,
                                                       const void *bytes, size_t count) {
                (void)region;
                if (offset != io->end || count > CHUNK - offset) return false;
                memcpy(io->bytes + offset, bytes, count);
                io->end += count;
                return true;
            });
            if (!ok) { io->end = 0; atomic_store(&io->failed, true); }
        }
        io->eof = complete;
        if (error) atomic_store(&io->failed, true);
        atomic_store(&io->reading, false);
        drop(io);
    });
    return VLINK_E_WOULD_BLOCK;
}

static ptrdiff_t write_some(void *ctx, const void *src, size_t len) {
    network_io *io = ctx;
    if (atomic_load(&io->failed)) return VLINK_E_IO;
    if (atomic_load(&io->writing)) return VLINK_E_WOULD_BLOCK;
    if (len > CHUNK) len = CHUNK;
    /* DEFAULT copies the borrowed SDK bytes synchronously. */
    dispatch_data_t data = dispatch_data_create(src, len, NULL, DISPATCH_DATA_DESTRUCTOR_DEFAULT);
    if (!data) return VLINK_E_NO_MEMORY;
    atomic_store(&io->writing, true);
    atomic_fetch_add(&io->refs, 1);
    nw_connection_send(io->connection, data, NW_CONNECTION_DEFAULT_MESSAGE_CONTEXT, true, ^(nw_error_t error) {
        if (error) atomic_store(&io->failed, true);
        atomic_store(&io->writing, false);
        drop(io);
    });
    dispatch_release(data);
    return (ptrdiff_t)len;
}

static bool is_tcp(nw_connection_t c) {
    nw_parameters_t params = nw_connection_copy_parameters(c);
    if (!params) return false;
    nw_protocol_stack_t stack = nw_parameters_copy_default_protocol_stack(params);
    nw_protocol_options_t opts = stack ? nw_protocol_stack_copy_transport_protocol(stack) : NULL;
    nw_protocol_definition_t def = opts ? nw_protocol_options_copy_definition(opts) : NULL;
    nw_protocol_definition_t tcp = nw_protocol_copy_tcp_definition();
    bool ok = def && tcp && nw_protocol_definition_is_equal(def, tcp);
    if (tcp) nw_release(tcp);
    if (def) nw_release(def);
    if (opts) nw_release(opts);
    if (stack) nw_release(stack);
    nw_release(params);
    return ok;
}

static vlink_result attach(vlink_node *node, vlink_session *session, nw_connection_t c, const char *text, const char *id,
                           vlink_session **out) {
    if (out) *out = NULL;
    if ((!node && !session) || !c) return VLINK_E_INVALID_ARGUMENT;
    if (!is_tcp(c)) return VLINK_E_UNSUPPORTED;
    network_io *io = calloc(1, sizeof *io);
    if (!io) return VLINK_E_NO_MEMORY;
    atomic_init(&io->refs, 1);
    atomic_init(&io->reading, false);
    atomic_init(&io->writing, false);
    atomic_init(&io->failed, false);
    nw_retain(c);
    io->connection = c;
    vlink_carrier_io callbacks = {io, read_some, write_some, stop};
    vlink_result rc;
    if (session) rc = vlink_carrier_attach_io(session, &callbacks);
    else if (out) rc = vlink_carrier_dial_io(node, &callbacks, text, id, out);
    else rc = vlink_carrier_accept_io(node, &callbacks);
    if (rc) { drop(io); return rc; }
    nw_connection_set_queue(c, dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0));
    nw_connection_start(c);
    return VLINK_OK;
}

vlink_result vlink_apple_network_accept(vlink_node *node, nw_connection_t c) {
    return attach(node, NULL, c, NULL, NULL, NULL);
}

vlink_result vlink_apple_network_dial(vlink_node *node, nw_connection_t c, const char *text,
                                      const char *id, vlink_session **out) {
    if (!out) return VLINK_E_INVALID_ARGUMENT;
    return attach(node, NULL, c, text, id, out);
}

vlink_result vlink_apple_network_attach(vlink_session *session, nw_connection_t c) {
    return attach(NULL, session, c, NULL, NULL, NULL);
}
