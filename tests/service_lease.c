#include <vlink/service.h>
#include <stdio.h>
#include <string.h>

#define CHECK(expr) do { if (!(expr)) { fprintf(stderr, "%d: %s\n", __LINE__, #expr); return 1; } } while (0)

int main(void) {
    char key[65];
    memset(key, 'a', 64);
    key[64] = 0;
    vlink_service_id a, b;
    CHECK(vlink_service_id_init(&a, "home/studio/dsh", key));
    b = a;
    CHECK(!vlink_service_id_init(&b, "home//dsh", key));
    CHECK(vlink_service_id_equal(&a, &b));
    key[0] = 'b';
    CHECK(vlink_service_id_init(&b, a.name, key));
    CHECK(!vlink_service_id_equal(&a, &b));
    CHECK(!vlink_service_name_valid("a/b/-c"));
    CHECK(!vlink_service_name_valid("a/b/c/d"));
    CHECK(!vlink_service_name_valid("a/b/c-"));
    memset(key, '0', 64);
    CHECK(!vlink_service_key_valid(key));
    vlink_service_lease s = {0};
    CHECK(!vlink_service_grant(&s, &a, 0, 1, 0, 1));
    CHECK(!vlink_service_grant(&s, &a, 1, 1, UINT64_MAX - 999, 1));
    CHECK(!vlink_service_grant(&s, &a, 1, 1, 0, 86401));
    CHECK(vlink_service_grant(&s, &a, 1, 1, 0, 1));
    CHECK(!vlink_service_grant(&s, &b, 2, 2, 1, 1));
    CHECK(!vlink_service_renew(&s, 2, 1, 20, 1));
    CHECK(!vlink_service_renew(&s, 1, 2, 20, 1));
    CHECK(s.expires_ms == 1000 && vlink_service_id_equal(&a, &s.service));
    CHECK(vlink_service_renew(&s, 1, 1, 999, 1));
    CHECK(vlink_service_live(&s, 1998));
    CHECK(!vlink_service_live(&s, 1999));
    CHECK(!vlink_service_renew(&s, 1, 1, 1999, 1));
    CHECK(vlink_service_grant(&s, &b, 2, 2, 1999, 1));
    CHECK(!vlink_service_release(&s, 1, 1));
    CHECK(!vlink_service_release(&s, 2, 1));
    CHECK(vlink_service_release(&s, 2, 2));
    CHECK(!vlink_service_grant(&s, &b, 3, 2, 2000, 1));
    CHECK(vlink_service_grant(&s, &b, 3, 3, 2000, 1));
    return 0;
}
