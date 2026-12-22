#include "grants.h"
#include <stddef.h>
#include <string.h>
#include <vlink/service.h>

int grants_init(sqlite3 *db) {
    /* Set busy_timeout BEFORE switching to WAL so concurrent blue/green hot-swap never trips SQLITE_BUSY. */
    if (sqlite3_exec(db, "PRAGMA busy_timeout=3000; PRAGMA journal_mode=WAL;", NULL, NULL, NULL) != SQLITE_OK)
        return 0;
    return sqlite3_exec(db,
        "CREATE TABLE IF NOT EXISTS grants_v1("
        "scope TEXT NOT NULL, device TEXT NOT NULL, subject TEXT NOT NULL,"
        "PRIMARY KEY(scope, subject)) WITHOUT ROWID;"
        "CREATE TABLE IF NOT EXISTS roles_v2("
        "gateway TEXT NOT NULL, subject TEXT NOT NULL, role TEXT NOT NULL,"
        "expires_ms INTEGER NOT NULL DEFAULT 0,"
        "PRIMARY KEY(gateway, subject)) WITHOUT ROWID;",
        NULL, NULL, NULL) == SQLITE_OK;
}

/* Only after the entire policy and relay configuration have been validated. */
int grants_reconcile(sqlite3 *db, const char *gateway, const char *const *scopes, int count) {
    sqlite3_stmt *st = NULL;
    if (count < 1 || sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL)) return 0;
    int ok = !sqlite3_exec(db, "CREATE TEMP TABLE live_scopes(scope TEXT PRIMARY KEY)", NULL, NULL, NULL) &&
        !sqlite3_prepare_v2(db, "INSERT INTO live_scopes VALUES(?)", -1, &st, NULL);
    for (int i = 0; ok && i < count; ++i)
        ok = !sqlite3_bind_text(st, 1, scopes[i], -1, SQLITE_STATIC) &&
             sqlite3_step(st) == SQLITE_DONE && !sqlite3_reset(st);
    if (sqlite3_finalize(st)) ok = 0;
    st = NULL;
    ok = ok && !sqlite3_prepare_v2(db, "DELETE FROM grants_v1 WHERE substr(scope,1,65)=(?1 || ':') "
        "AND scope NOT IN (SELECT scope FROM live_scopes)", -1, &st, NULL) &&
        !sqlite3_bind_text(st, 1, gateway, -1, SQLITE_STATIC) && sqlite3_step(st) == SQLITE_DONE;
    if (sqlite3_finalize(st)) ok = 0;
    if (ok && !sqlite3_exec(db, "DROP TABLE live_scopes; COMMIT", NULL, NULL, NULL)) return 1;
    sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    return 0;
}

int grants_at(sqlite3 *db, const char *scope, unsigned index, char device[65], char subject[65]) {
    sqlite3_stmt *st = NULL;
    int result = -1;
    if (!index || sqlite3_prepare_v2(db, "SELECT device,subject FROM grants_v1 WHERE scope=?1 "
        "ORDER BY subject LIMIT 1 OFFSET ?2", -1, &st, NULL) != SQLITE_OK) return -1;
    if (sqlite3_bind_text(st, 1, scope, -1, SQLITE_STATIC) == SQLITE_OK &&
        sqlite3_bind_int64(st, 2, index - 1) == SQLITE_OK) {
        int rc = sqlite3_step(st);
        if (rc == SQLITE_DONE) result = 0;
        if (rc == SQLITE_ROW) {
            const char *d = (const char *)sqlite3_column_text(st, 0);
            const char *s = (const char *)sqlite3_column_text(st, 1);
            if (vlink_service_key_valid(d) && vlink_service_key_valid(s) &&
                sqlite3_column_bytes(st, 0) == 64 && sqlite3_column_bytes(st, 1) == 64) {
                memcpy(device, d, 65);
                memcpy(subject, s, 65);
                result = 1;
            }
        }
    }
    return sqlite3_finalize(st) == SQLITE_OK ? result : -1;
}

static int run(sqlite3 *db, const char *sql, const char *scope, const char *subject,
               const char *device, int query) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return 0;
    int ok = sqlite3_bind_text(st, 1, scope, -1, SQLITE_STATIC) == SQLITE_OK &&
             sqlite3_bind_text(st, 2, subject, -1, SQLITE_STATIC) == SQLITE_OK &&
             (!device || sqlite3_bind_text(st, 3, device, -1, SQLITE_STATIC) == SQLITE_OK) &&
             sqlite3_step(st) == (query ? SQLITE_ROW : SQLITE_DONE);
    return sqlite3_finalize(st) == SQLITE_OK && ok;
}

int grants_has(sqlite3 *db, const char *scope, const char *subject, int root_only) {
    return run(db, root_only ?
        "SELECT 1 FROM grants_v1 WHERE scope=?1 AND subject=?2 AND device=subject" :
        "SELECT 1 FROM grants_v1 WHERE scope=?1 AND subject=?2", scope, subject, NULL, 1);
}

int grants_add(sqlite3 *db, const char *scope, const char *device, const char *subject) {
    /* Check the parent in the insertion statement, not just at invitation time. */
    return run(db, "INSERT INTO grants_v1(scope,device,subject) SELECT ?1,?3,?2 "
        "WHERE ?2=?3 OR EXISTS(SELECT 1 FROM grants_v1 WHERE scope=?1 AND subject=?3 AND device=?3)",
        scope, subject, device, 0) && sqlite3_changes(db) == 1;
}

int grants_drop(sqlite3 *db, const char *scope, const char *subject, const char *parent) {
    return grants_drop_protected(db, scope, subject, parent, NULL);
}

int grants_drop_protected(sqlite3 *db, const char *scope, const char *subject,
                          const char *parent, const char *protected_subject) {
    const char *prot = (protected_subject && *protected_subject) ? protected_subject : "";
    sqlite3_stmt *st = NULL;
    const char *sql = parent
        ? "DELETE FROM grants_v1 WHERE scope=?1 AND subject=?2 AND device=?3 AND subject<>device AND subject<>?4"
        : "DELETE FROM grants_v1 WHERE scope=?1 AND (subject=?2 OR device=?2) AND subject<>?4";
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return 0;
    int ok = sqlite3_bind_text(st, 1, scope, -1, SQLITE_STATIC) == SQLITE_OK &&
             sqlite3_bind_text(st, 2, subject, -1, SQLITE_STATIC) == SQLITE_OK &&
             (!parent || sqlite3_bind_text(st, 3, parent, -1, SQLITE_STATIC) == SQLITE_OK) &&
             sqlite3_bind_text(st, 4, prot, -1, SQLITE_STATIC) == SQLITE_OK &&
             sqlite3_step(st) == SQLITE_DONE;
    return sqlite3_finalize(st) == SQLITE_OK && ok;
}

int grants_drop_device(sqlite3 *db, const char *gateway, const char *subject) {
    return grants_drop_device_protected(db, gateway, subject, NULL);
}

int grants_drop_device_protected(sqlite3 *db, const char *gateway, const char *subject,
                                 const char *protected_subject) {
    const char *prot = (protected_subject && *protected_subject) ? protected_subject : "";
    return run(db, "DELETE FROM grants_v1 WHERE substr(scope,1,65) = (?1 || ':') "
                   "AND (subject=?2 OR device=?2) AND subject<>?3", gateway, subject, prot, 0);
}

int grants_role_set(sqlite3 *db, const char *gateway, const char *subject,
                    const char *role, uint64_t expires_ms) {
    if (!db || !gateway || !vlink_service_key_valid(subject) || !role) return 0;
    if (strcmp(role, "guest") != 0 && strcmp(role, "member") != 0 && strcmp(role, "operator") != 0)
        return 0;
    sqlite3_stmt *st = NULL;
    const char *sql = "INSERT INTO roles_v2(gateway,subject,role,expires_ms) VALUES(?1,?2,?3,?4) "
                      "ON CONFLICT(gateway,subject) DO UPDATE SET role=excluded.role, expires_ms=excluded.expires_ms";
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return 0;
    int ok = sqlite3_bind_text(st, 1, gateway, -1, SQLITE_STATIC) == SQLITE_OK &&
             sqlite3_bind_text(st, 2, subject, -1, SQLITE_STATIC) == SQLITE_OK &&
             sqlite3_bind_text(st, 3, role, -1, SQLITE_STATIC) == SQLITE_OK &&
             sqlite3_bind_int64(st, 4, (sqlite3_int64)expires_ms) == SQLITE_OK &&
             sqlite3_step(st) == SQLITE_DONE;
    return sqlite3_finalize(st) == SQLITE_OK && ok;
}

int grants_role_get(sqlite3 *db, const char *gateway, const char *subject, uint64_t now_ms,
                    char role_out[16], uint64_t *expires_out) {
    if (role_out) strcpy(role_out, "member");
    if (expires_out) *expires_out = 0;
    if (!db || !gateway || !vlink_service_key_valid(subject)) return 0;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "SELECT role, expires_ms FROM roles_v2 WHERE gateway=?1 AND subject=?2",
                           -1, &st, NULL) != SQLITE_OK) return 0;
    int ok = sqlite3_bind_text(st, 1, gateway, -1, SQLITE_STATIC) == SQLITE_OK &&
             sqlite3_bind_text(st, 2, subject, -1, SQLITE_STATIC) == SQLITE_OK;
    if (ok) {
        int rc = sqlite3_step(st);
        if (rc == SQLITE_ROW) {
            const char *r = (const char *)sqlite3_column_text(st, 0);
            uint64_t exp = (uint64_t)sqlite3_column_int64(st, 1);
            if (expires_out) *expires_out = exp;
            if (exp > 0 && now_ms >= exp) {
                if (role_out) strcpy(role_out, "expired");
            } else if (r && strlen(r) < 16) {
                if (role_out) strcpy(role_out, r);
            }
        } else if (rc != SQLITE_DONE) {
            ok = 0;
        }
    }
    return sqlite3_finalize(st) == SQLITE_OK && ok;
}

int grants_role_delete(sqlite3 *db, const char *gateway, const char *subject) {
    if (!db || !gateway || !vlink_service_key_valid(subject)) return 0;
    return run(db, "DELETE FROM roles_v2 WHERE gateway=?1 AND subject=?2", gateway, subject, NULL, 0);
}

static int sq_init(void *ctx) { return grants_init((sqlite3 *)ctx); }
static int sq_reconcile(void *ctx, const char *gw, const char *const *scopes, int count) {
    return grants_reconcile((sqlite3 *)ctx, gw, scopes, count);
}
static int sq_at(void *ctx, const char *scope, unsigned idx, char dev[65], char sub[65]) {
    return grants_at((sqlite3 *)ctx, scope, idx, dev, sub);
}
static int sq_has(void *ctx, const char *scope, const char *sub, int root_only) {
    return grants_has((sqlite3 *)ctx, scope, sub, root_only);
}
static int sq_add(void *ctx, const char *scope, const char *dev, const char *sub) {
    return grants_add((sqlite3 *)ctx, scope, dev, sub);
}
static int sq_drop_p(void *ctx, const char *scope, const char *sub, const char *par, const char *prot) {
    return grants_drop_protected((sqlite3 *)ctx, scope, sub, par, prot);
}
static int sq_drop_dev_p(void *ctx, const char *gw, const char *sub, const char *prot) {
    return grants_drop_device_protected((sqlite3 *)ctx, gw, sub, prot);
}
static int sq_role_set(void *ctx, const char *gw, const char *sub, const char *role, uint64_t exp) {
    return grants_role_set((sqlite3 *)ctx, gw, sub, role, exp);
}
static int sq_role_get(void *ctx, const char *gw, const char *sub, uint64_t now, char out[16], uint64_t *exp) {
    return grants_role_get((sqlite3 *)ctx, gw, sub, now, out, exp);
}
static int sq_role_del(void *ctx, const char *gw, const char *sub) {
    return grants_role_delete((sqlite3 *)ctx, gw, sub);
}

static const vlink_grant_store_ops k_sqlite_grant_ops = {
    .init = sq_init,
    .reconcile = sq_reconcile,
    .at = sq_at,
    .has = sq_has,
    .add = sq_add,
    .drop_protected = sq_drop_p,
    .drop_device_protected = sq_drop_dev_p,
    .role_set = sq_role_set,
    .role_get = sq_role_get,
    .role_delete = sq_role_del,
};

int grants_sqlite_store(vlink_grant_store *out, sqlite3 *db) {
    if (!out || !db) return 0;
    out->ops = &k_sqlite_grant_ops;
    out->ctx = db;
    return 1;
}
