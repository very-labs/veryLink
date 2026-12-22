#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sqlite3.h>
#include "grants.h"

int main(void) {
    sqlite3 *db = NULL;
    assert(sqlite3_open(":memory:", &db) == SQLITE_OK);
    assert(grants_init(db) == 1);

    const char *gw = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const char *parent = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const char *prot = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    const char *op = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
    char scope[200];
    snprintf(scope, sizeof scope, "%s:%s:home/mobile/tls:127.0.0.1:10443", gw, gw);

    assert(grants_add(db, scope, parent, parent) == 1);
    assert(grants_add(db, scope, parent, prot) == 1);
    assert(grants_has(db, scope, prot, 0) == 1);

    /* Cascade-safe drop must remove parent while preserving protected bridge consumer */
    assert(grants_drop_device_protected(db, gw, parent, prot) == 1);
    assert(grants_has(db, scope, parent, 0) == 0);
    assert(grants_has(db, scope, prot, 0) == 1);

    /* Tiered roles: operator + role deletion on REVOKE_DEVICE + guest wall-clock TTL expiry */
    char role[16];
    uint64_t exp = 0;
    assert(grants_role_set(db, gw, op, "operator", 0) == 1);
    assert(grants_role_get(db, gw, op, 1000, role, &exp) == 1 && strcmp(role, "operator") == 0);
    assert(grants_role_delete(db, gw, op) == 1);
    assert(grants_role_get(db, gw, op, 1000, role, &exp) == 1 && strcmp(role, "member") == 0);

    assert(grants_role_set(db, gw, parent, "guest", 5000) == 1);
    assert(grants_role_get(db, gw, parent, 4999, role, &exp) == 1 && strcmp(role, "guest") == 0);
    assert(grants_role_get(db, gw, parent, 5000, role, &exp) == 1 && strcmp(role, "expired") == 0);

    /* Invalid role name must be rejected */
    assert(grants_role_set(db, gw, op, "superadmin", 0) == 0);

    sqlite3_close(db);
    printf("test_grants_roles: ok\n");
    return 0;
}
