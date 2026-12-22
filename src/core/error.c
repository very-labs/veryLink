#include "vlink/error.h"
#include <string.h>

/* First spelling is canonical. Old entry points keep their original strings. */
static const struct {
    vlink_result code;
    const char *name;
} reasons[] = {
    {VLINK_OK, "ok"},
    {VLINK_E_INVALID_ARGUMENT, "bad-request"},
    {VLINK_E_NO_MEMORY, "no-memory"},
    {VLINK_E_WOULD_BLOCK, "would-block"},
    {VLINK_E_TIMEOUT, "timeout"},
    {VLINK_E_CLOSED, "closed"},
    {VLINK_E_NOT_PAIRED, "not-paired"},
    {VLINK_E_UNREACHABLE, "unreachable"},
    {VLINK_E_BUFFER_TOO_SMALL, "buffer-too-small"},
    {VLINK_E_UNSUPPORTED, "not-supported"},
    {VLINK_E_IO, "io-error"},
    {VLINK_E_IDENTITY, "identity-required"},
    {VLINK_E_REJECTED, "rejected"},
    {VLINK_E_NOT_FOUND, "not-found"},
    {VLINK_E_UNKNOWN, "unknown"},
    {VLINK_E_INTEGRITY, "integrity-error"},
    {VLINK_E_INVALID_ARGUMENT, "bad-argument"},
    {VLINK_E_INVALID_ARGUMENT, "bad-address"},
    {VLINK_E_INVALID_ARGUMENT, "not-a-pairing-text"},
    {VLINK_E_WOULD_BLOCK, "busy"},
    {VLINK_E_WOULD_BLOCK, "no-free-slot"},
    {VLINK_E_UNREACHABLE, "connect"},
    {VLINK_E_UNREACHABLE, "connect-failed"},
    {VLINK_E_CLOSED, "tcp-closed"},
    {VLINK_E_UNSUPPORTED, "not-enabled"},
    {VLINK_E_IO, "bind"}, {VLINK_E_IO, "tcp-bind"}, {VLINK_E_IO, "bind-failed"},
    {VLINK_E_IO, "socket"}, {VLINK_E_IO, "tcp-socket"},
    {VLINK_E_IDENTITY, "home"}, {VLINK_E_IDENTITY, "peers"},
    {VLINK_E_IDENTITY, "identity-unreadable"}, {VLINK_E_IDENTITY, "no-random"},
    {VLINK_E_IDENTITY, "write"}, {VLINK_E_IDENTITY, "identity-write"},
    {VLINK_E_REJECTED, "not-accepted"}, {VLINK_E_REJECTED, "sas-mismatch"}
};

const char *vlink_error_string(vlink_result code) {
    for (size_t i = 0; i < sizeof reasons / sizeof reasons[0]; i++)
        if (reasons[i].code == code) return reasons[i].name;
    return "unknown";
}

vlink_result vlink_result_from_reason(const char *reason) {
    if (!reason) return VLINK_OK;
    for (size_t i = 0; i < sizeof reasons / sizeof reasons[0]; i++)
        if (!strcmp(reasons[i].name, reason)) return reasons[i].code;
    return VLINK_E_UNKNOWN;
}
