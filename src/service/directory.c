#include <vlink/directory.h>

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { DIR_REQUEST = 0x66, DIR_RESPONSE = 0x67, DIR_MAX_LINE = 512 };
enum phase { IDLE, SENDING, WAITING };

struct vlink_directory {
    vlink_session *session;
    char gateway[65], line[DIR_MAX_LINE + 1];
    uint64_t deadline, last_ms;
    enum phase phase;
    vlink_result failure;
    int typed;
    vlink_directory_op op;
    char service[96];
};

static void clear_bytes(void *ptr, size_t len) {
    volatile unsigned char *p = ptr;
    while (len--) *p++ = 0;
}

static vlink_result authenticate(vlink_session *s, const char *expected) {
    vlink_peer peer;
    char actual[65];
    vlink_result rc = vlink_session_peer(s, &peer);
    if (rc) return rc;
    if (vlink_peer_device_id(&peer, actual) || strcmp(actual, expected)) return VLINK_E_IDENTITY;
    return VLINK_OK;
}

vlink_result vlink_directory_open(vlink_session *s, const char *gateway_id, vlink_directory **out) {
    if (!out) return VLINK_E_INVALID_ARGUMENT;
    *out = NULL;
    if (!s || !vlink_service_key_valid(gateway_id)) return VLINK_E_INVALID_ARGUMENT;
    vlink_result rc = authenticate(s, gateway_id);
    if (rc) return rc;
    vlink_directory *d = calloc(1, sizeof *d);
    if (!d) return VLINK_E_NO_MEMORY;
    if (vlink_session_retain(s)) { free(d); return VLINK_E_NO_MEMORY; }
    d->session = s;
    strcpy(d->gateway, gateway_id);
    rc = vlink_session_enable_messages(s);
    if (rc) { vlink_directory_close(d); return rc; }
    *out = d;
    return VLINK_OK;
}

void vlink_directory_close(vlink_directory *d) {
    if (!d) return;
    vlink_session_release(d->session);
    clear_bytes(d, sizeof *d);
    free(d);
}

static vlink_result fail(vlink_directory *d, vlink_result rc) {
    clear_bytes(d->line, sizeof d->line);
    d->failure = rc;
    return rc;
}

static int printable(const char *line, size_t n) {
    if (!n) return 0;
    for (size_t i = 0; i < n; ++i) if (line[i] < 32 || line[i] > 126) return 0;
    return 1;
}

static vlink_result check_session(vlink_directory *d, uint64_t now) {
    if (d->failure) return d->failure;
    if (now < d->last_ms) return VLINK_E_INVALID_ARGUMENT;
    d->last_ms = now;
    if (d->phase != IDLE && now >= d->deadline) return fail(d, VLINK_E_TIMEOUT);
    vlink_result rc = authenticate(d->session, d->gateway);
    if (rc) return fail(d, rc == VLINK_E_WOULD_BLOCK ? VLINK_E_CLOSED : rc);
    return VLINK_OK;
}

static vlink_result send_pending(vlink_directory *d) {
    /* No message is valid before the request leaves. A zero-capacity receive
     * detects unsolicited replies, including oversized and empty messages. */
    size_t len;
    vlink_result rc = vlink_session_recv_message_ex(d->session, NULL, NULL, 0, &len);
    if (rc != VLINK_E_WOULD_BLOCK)
        return fail(d, !rc || rc == VLINK_E_BUFFER_TOO_SMALL ? VLINK_E_INTEGRITY : rc);
    rc = vlink_session_send_message_ex(d->session, DIR_REQUEST, d->line, strlen(d->line));
    if (rc == VLINK_E_WOULD_BLOCK) return rc;
    if (rc) return fail(d, rc);
    clear_bytes(d->line, sizeof d->line);
    d->phase = WAITING;
    return VLINK_OK;
}

vlink_result vlink_directory_request(vlink_directory *d, const char *line,
                                     uint64_t now_ms, uint32_t timeout_ms) {
    if (!d || !line || !timeout_ms || now_ms > UINT64_MAX - timeout_ms) return VLINK_E_INVALID_ARGUMENT;
    vlink_result rc = check_session(d, now_ms);
    if (rc) return rc;
    if (d->phase != IDLE) return VLINK_E_WOULD_BLOCK;
    size_t n = strlen(line);
    if (n > DIR_MAX_LINE || !printable(line, n)) return VLINK_E_INVALID_ARGUMENT;
    memcpy(d->line, line, n + 1);
    d->typed = 0;
    d->deadline = now_ms + timeout_ms;
    d->phase = SENDING;
    rc = send_pending(d);
    return rc == VLINK_E_WOULD_BLOCK ? VLINK_OK : rc;
}

vlink_result vlink_directory_step(vlink_directory *d, uint64_t now_ms, char reply[1024]) {
    if (!d || !reply) return VLINK_E_INVALID_ARGUMENT;
    reply[0] = 0;
    vlink_result rc = check_session(d, now_ms);
    if (rc) return rc;
    if (d->phase == IDLE) return VLINK_E_WOULD_BLOCK;
    if (d->phase == SENDING) {
        rc = send_pending(d);
        if (rc) return rc;
    }
    uint8_t kind;
    size_t n;
    rc = vlink_session_recv_message_ex(d->session, &kind, reply, 1023, &n);
    if (rc == VLINK_E_WOULD_BLOCK) return rc;
    if (rc) return fail(d, rc == VLINK_E_BUFFER_TOO_SMALL ? VLINK_E_INTEGRITY : rc);
    reply[n] = 0;
    if (kind != DIR_RESPONSE || !printable(reply, n) ||
        (strcmp(reply, "DENIED") && strcmp(reply, "BUSY") && strcmp(reply, "END") &&
         strcmp(reply, "OK") && strncmp(reply, "OK ", 3))) {
        clear_bytes(reply, n);
        return fail(d, VLINK_E_INTEGRITY);
    }
    d->phase = IDLE;
    return VLINK_OK;
}

static int hex(const char *s, size_t n) {
    return s && strlen(s) == n && strspn(s, "0123456789abcdef") == n;
}

vlink_result vlink_directory_submit(vlink_directory *d, const vlink_directory_command *cmd,
                                    uint64_t now_ms, uint32_t timeout_ms) {
    static const char *const names[] = {"PUBLISH", "RENEW", "WITHDRAW", "LIST", "STATUS",
        "INVITE", "DELEGATE", "ENROLL", "CANCEL", "RESOLVE", "REVOKE", "REVOKE_DEVICE", "GRANTS"};
    if (!d || !cmd || (unsigned)cmd->op >= sizeof names / sizeof names[0]) return VLINK_E_INVALID_ARGUMENT;
    const char *op = names[cmd->op];
    const char *s = cmd->service;
    int named = cmd->op != VLINK_DIR_LIST && cmd->op != VLINK_DIR_REVOKE_DEVICE;
    if (named && !vlink_service_name_valid(s)) return VLINK_E_INVALID_ARGUMENT;
    char line[DIR_MAX_LINE + 1];
    int n;
    switch (cmd->op) {
    case VLINK_DIR_RENEW: case VLINK_DIR_WITHDRAW:
        if (!cmd->lease.token || !cmd->lease.generation) return VLINK_E_INVALID_ARGUMENT;
        n = snprintf(line, sizeof line, "%s %s %016" PRIx64 " %016" PRIx64,
                     op, s, cmd->lease.token, cmd->lease.generation);
        break;
    case VLINK_DIR_LIST: case VLINK_DIR_GRANTS:
        if (!cmd->index) return VLINK_E_INVALID_ARGUMENT;
        n = snprintf(line, sizeof line, "%s%s%s %" PRIu32, op, named ? " " : "", named ? s : "", cmd->index);
        break;
    case VLINK_DIR_DELEGATE: case VLINK_DIR_REVOKE: case VLINK_DIR_REVOKE_DEVICE:
        if (!vlink_service_key_valid(cmd->key)) return VLINK_E_INVALID_ARGUMENT;
        n = snprintf(line, sizeof line, "%s%s%s %s", op, named ? " " : "", named ? s : "", cmd->key);
        break;
    case VLINK_DIR_ENROLL:
        if (!hex(cmd->ticket, 64)) return VLINK_E_INVALID_ARGUMENT;
        n = snprintf(line, sizeof line, "%s %s %s", op, s, cmd->ticket);
        break;
    default:
        n = snprintf(line, sizeof line, "%s %s", op, s);
        break;
    }
    vlink_result rc = n <= 0 || (size_t)n >= sizeof line ? VLINK_E_INVALID_ARGUMENT :
                      vlink_directory_request(d, line, now_ms, timeout_ms);
    clear_bytes(line, sizeof line);
    if (!rc) {
        d->typed = 1;
        d->op = cmd->op;
        strcpy(d->service, named ? s : "");
    }
    return rc;
}

static uint64_t decimal(const char *s, uint64_t max) {
    uint64_t v = 0;
    for (; *s; ++s) {
        unsigned digit = (unsigned)(*s - '0');
        if (digit > 9 || v > (max - digit) / 10) return 0;
        v = 10 * v + digit;
    }
    return v;
}

static int decode(const vlink_directory *d, char *line, vlink_directory_reply *r) {
    r->op = d->op;
    if (!strcmp(line, "DENIED")) { r->status = VLINK_DIR_DENIED; return 1; }
    if (!strcmp(line, "BUSY")) { r->status = VLINK_DIR_BUSY; return 1; }
    if (!strcmp(line, "END")) {
        r->status = VLINK_DIR_END;
        return d->op == VLINK_DIR_LIST || d->op == VLINK_DIR_GRANTS;
    }
    r->status = VLINK_DIR_OK;
    char *field[5] = {line};
    size_t count = 1;
    for (char *p = line; *p; ++p) {
        if (*p != ' ') continue;
        if (count == 5 || !p[1] || p[1] == ' ') return 0;
        *p = 0;
        field[count++] = p + 1;
    }
    switch (d->op) {
    case VLINK_DIR_PUBLISH:
        if (count != 4 || !hex(field[1], 16) || !hex(field[2], 16)) return 0;
        r->lease.token = strtoull(field[1], NULL, 16);
        r->lease.generation = strtoull(field[2], NULL, 16);
        r->lease.ttl_s = (uint32_t)decimal(field[3], 86400);
        return r->lease.token && r->lease.generation && r->lease.ttl_s;
    case VLINK_DIR_LIST:
        return count == 3 && vlink_service_id_init(&r->service, field[1], field[2]);
    case VLINK_DIR_STATUS:
        if ((count != 3 && !(count == 4 && (!strcmp(field[3], "ACTIVE") || !strcmp(field[3], "PAUSED")))) ||
            !vlink_service_id_init(&r->service, d->service, field[1])) return 0;
        r->remaining_ms = decimal(field[2], 86400000);
        return r->remaining_ms != 0;
    case VLINK_DIR_INVITE: case VLINK_DIR_DELEGATE:
        if (count != 5 || !hex(field[1], 64) || strlen(field[4]) >= sizeof r->invite.pairing) return 0;
        strcpy(r->invite.ticket, field[1]);
        r->invite.ttl_s = (uint32_t)decimal(field[2], 86400);
        r->invite.tcp_port = (uint16_t)decimal(field[3], UINT16_MAX);
        strcpy(r->invite.pairing, field[4]);
        return r->invite.ttl_s && r->invite.tcp_port;
    case VLINK_DIR_GRANTS:
        if (count != 3 || !vlink_service_key_valid(field[1]) || !vlink_service_key_valid(field[2])) return 0;
        strcpy(r->device, field[1]);
        strcpy(r->subject, field[2]);
        return 1;
    case VLINK_DIR_RESOLVE:
        if (count != 2 || strlen(field[1]) >= sizeof r->alias) return 0;
        strcpy(r->alias, field[1]);
        return 1;
    default: return count == 1;
    }
}

vlink_result vlink_directory_step_typed(vlink_directory *d, uint64_t now_ms,
                                        vlink_directory_reply *reply) {
    if (!d || !reply || (d->phase != IDLE && !d->typed && !d->failure)) return VLINK_E_INVALID_ARGUMENT;
    char raw[1024];
    vlink_result rc = vlink_directory_step(d, now_ms, raw);
    if (rc) return rc;
    *reply = (vlink_directory_reply){0};
    int valid = decode(d, raw, reply);
    clear_bytes(raw, sizeof raw);
    if (!valid) {
        clear_bytes(reply, sizeof *reply);
        return fail(d, VLINK_E_INTEGRITY);
    }
    return VLINK_OK;
}
