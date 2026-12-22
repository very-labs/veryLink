#include <vlink/service.h>
#include <string.h>

int vlink_service_name_valid(const char *s) {
    if (!s) return 0;
    unsigned part = 0, len = 0;
    for (; *s; ++s) {
        if (*s == '/') {
            if (!len || s[-1] == '-' || ++part > 2) return 0;
            len = 0;
        } else {
            if (!((*s >= 'a' && *s <= 'z') || (*s >= '0' && *s <= '9') || (*s == '-' && len))) return 0;
            if (++len > 31) return 0;
        }
    }
    return part == 2 && len && s[-1] != '-';
}

int vlink_service_key_valid(const char *id) {
    if (!id) return 0;
    int any = 0;
    for (int i = 0; i < 64; ++i) {
        char c = id[i];
        if (!(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f')) return 0;
        any |= c != '0';
    }
    return any && !id[64];
}

int vlink_service_id_init(vlink_service_id *out, const char *name, const char *publisher) {
    if (!out || !vlink_service_name_valid(name) || !vlink_service_key_valid(publisher)) return 0;
    vlink_service_id id = {0};
    strcpy(id.name, name);
    strcpy(id.publisher, publisher);
    *out = id;
    return 1;
}

static int valid(const vlink_service_id *id) {
    return id && vlink_service_name_valid(id->name) && vlink_service_key_valid(id->publisher);
}

int vlink_service_id_equal(const vlink_service_id *a, const vlink_service_id *b) {
    return valid(a) && valid(b) && !strcmp(a->name, b->name) && !strcmp(a->publisher, b->publisher);
}

static uint64_t deadline(uint64_t now, uint32_t ttl) {
    uint64_t ms = (uint64_t)ttl * 1000;
    return ttl && ttl <= 86400 && now <= UINT64_MAX - ms ? now + ms : 0;
}

int vlink_service_live(const vlink_service_lease *s, uint64_t now) {
    return s && s->token && now < s->expires_ms;
}

int vlink_service_grant(vlink_service_lease *s, const vlink_service_id *id,
                        uint64_t token, uint64_t generation, uint64_t now, uint32_t ttl) {
    uint64_t until = deadline(now, ttl);
    if (!s || !until || !token || generation <= s->generation || !valid(id) || vlink_service_live(s, now))
        return 0;
    *s = (vlink_service_lease){*id, token, generation, until};
    return 1;
}

static int matches(const vlink_service_lease *s, uint64_t token, uint64_t generation) {
    return s && token && s->token == token && s->generation == generation;
}

int vlink_service_renew(vlink_service_lease *s, uint64_t token, uint64_t generation,
                        uint64_t now, uint32_t ttl) {
    uint64_t until = deadline(now, ttl);
    if (!until || !matches(s, token, generation) || !vlink_service_live(s, now)) return 0;
    s->expires_ms = until;
    return 1;
}

int vlink_service_release(vlink_service_lease *s, uint64_t token, uint64_t generation) {
    if (!matches(s, token, generation)) return 0;
    *s = (vlink_service_lease){.generation = generation};
    return 1;
}
