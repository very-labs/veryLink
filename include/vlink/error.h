#ifndef VLINK_ERROR_H
#define VLINK_ERROR_H

#ifdef __cplusplus
extern "C" {
#endif

typedef enum vlink_result {
    VLINK_OK = 0,
    VLINK_E_INVALID_ARGUMENT = -1,
    VLINK_E_NO_MEMORY = -2,
    VLINK_E_WOULD_BLOCK = -3,
    VLINK_E_TIMEOUT = -4,
    VLINK_E_CLOSED = -5,
    VLINK_E_NOT_PAIRED = -6,
    VLINK_E_UNREACHABLE = -7,
    VLINK_E_BUFFER_TOO_SMALL = -8,
    VLINK_E_UNSUPPORTED = -9,
    VLINK_E_IO = -10,
    VLINK_E_IDENTITY = -11,
    VLINK_E_REJECTED = -12,
    VLINK_E_NOT_FOUND = -13,
    VLINK_E_UNKNOWN = -14,
    VLINK_E_INTEGRITY = -15
} vlink_result;

/* Stable, borrowed diagnostic name. NULL legacy reason means success. */
const char *vlink_error_string(vlink_result code);
vlink_result vlink_result_from_reason(const char *reason);

#ifdef __cplusplus
}
#endif
#endif
