#ifndef VLINK_APPLE_STREAM_H
#define VLINK_APPLE_STREAM_H
#include <vlink/carrier.h>
#include <CoreFoundation/CFStream.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Already open, ordered duplex streams with nonblocking readiness. The caller owns scheduling and
 * drives poll on its stream thread, outside event callbacks. On success
 * veryLink retains both streams and exclusively reads, writes and closes
 * them. On failure the caller keeps both streams unchanged. */
vlink_result vlink_apple_stream_accept(vlink_node *node, CFReadStreamRef input, CFWriteStreamRef output);
vlink_result vlink_apple_stream_dial(vlink_node *node, CFReadStreamRef input, CFWriteStreamRef output,
                                     const char *pairing_text, const char *device_id, vlink_session **out);
/* Both ends attach to matching OPEN UDP sessions. See vlink_carrier_attach_io. */
vlink_result vlink_apple_stream_attach(vlink_session *session, CFReadStreamRef input, CFWriteStreamRef output);

#ifdef __cplusplus
}
#endif
#endif
