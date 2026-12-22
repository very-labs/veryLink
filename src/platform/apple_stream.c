#include <vlink_apple/stream.h>
#include <stdlib.h>

typedef struct {
    CFReadStreamRef input;
    CFWriteStreamRef output;
} stream_pair;

static ptrdiff_t unavailable(CFStreamStatus state) {
    switch (state) {
    case kCFStreamStatusAtEnd:
    case kCFStreamStatusClosed: return 0;
    case kCFStreamStatusOpen:
    case kCFStreamStatusReading:
    case kCFStreamStatusWriting: return VLINK_E_WOULD_BLOCK;
    default: return VLINK_E_IO;
    }
}

static ptrdiff_t read_some(void *ctx, void *dst, size_t len) {
    CFReadStreamRef input = ((stream_pair *)ctx)->input;
    if (!CFReadStreamHasBytesAvailable(input)) return unavailable(CFReadStreamGetStatus(input));
    CFIndex n = CFReadStreamRead(input, dst, (CFIndex)len);
    return n < 0 ? VLINK_E_IO : n;
}

static ptrdiff_t write_some(void *ctx, const void *src, size_t len) {
    CFWriteStreamRef output = ((stream_pair *)ctx)->output;
    if (!CFWriteStreamCanAcceptBytes(output)) return unavailable(CFWriteStreamGetStatus(output));
    CFIndex n = CFWriteStreamWrite(output, src, (CFIndex)len);
    return n < 0 ? VLINK_E_IO : n;
}

static void release_pair(stream_pair *p) {
    CFRelease(p->input);
    CFRelease(p->output);
    free(p);
}

static void close_pair(void *ctx) {
    stream_pair *p = ctx;
    CFReadStreamClose(p->input);
    CFWriteStreamClose(p->output);
    release_pair(p);
}

static vlink_result attach(vlink_node *node, vlink_session *session, CFReadStreamRef input, CFWriteStreamRef output,
                           const char *text, const char *id, vlink_session **out) {
    if (out) *out = NULL;
    if ((!node && !session) || !input || !output) return VLINK_E_INVALID_ARGUMENT;
    CFStreamStatus r = CFReadStreamGetStatus(input), w = CFWriteStreamGetStatus(output);
    if (r == kCFStreamStatusOpening || w == kCFStreamStatusOpening) return VLINK_E_WOULD_BLOCK;
    if (r != kCFStreamStatusOpen || w != kCFStreamStatusOpen) return VLINK_E_INVALID_ARGUMENT;
    stream_pair *p = malloc(sizeof *p);
    if (!p) return VLINK_E_NO_MEMORY;
    CFRetain(input);
    CFRetain(output);
    *p = (stream_pair){input, output};
    vlink_carrier_io io = {p, read_some, write_some, close_pair};
    vlink_result rc;
    if (session) rc = vlink_carrier_attach_io(session, &io);
    else if (out) rc = vlink_carrier_dial_io(node, &io, text, id, out);
    else rc = vlink_carrier_accept_io(node, &io);
    if (rc) release_pair(p);
    return rc;
}

vlink_result vlink_apple_stream_accept(vlink_node *node, CFReadStreamRef input, CFWriteStreamRef output) {
    return attach(node, NULL, input, output, NULL, NULL, NULL);
}

vlink_result vlink_apple_stream_dial(vlink_node *node, CFReadStreamRef input, CFWriteStreamRef output,
                                     const char *text, const char *id, vlink_session **out) {
    if (!out) return VLINK_E_INVALID_ARGUMENT;
    return attach(node, NULL, input, output, text, id, out);
}

vlink_result vlink_apple_stream_attach(vlink_session *session, CFReadStreamRef input, CFWriteStreamRef output) {
    return attach(NULL, session, input, output, NULL, NULL, NULL);
}
