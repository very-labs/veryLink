#ifndef VLINKD_GRANTS_H
#define VLINKD_GRANTS_H

#include <sqlite3.h>
#include <stdint.h>

/* scope is constructed exclusively from gateway identity and local policy.
 * A root enrollment has device == subject. Children cannot delegate. */
int grants_init(sqlite3 *db);
int grants_reconcile(sqlite3 *db, const char *gateway, const char *const *scopes, int count);
/* 1 row, 0 end, -1 storage failure. One-based, ordered by subject. */
int grants_at(sqlite3 *db, const char *scope, unsigned index, char device[65], char subject[65]);
int grants_has(sqlite3 *db, const char *scope, const char *subject, int root_only);
int grants_add(sqlite3 *db, const char *scope, const char *device, const char *subject);
int grants_drop(sqlite3 *db, const char *scope, const char *subject, const char *parent);
int grants_drop_device(sqlite3 *db, const char *gateway, const char *subject);
/* Cascade-safe drop variants that never delete `protected_subject` (if non-NULL/non-empty). */
int grants_drop_protected(sqlite3 *db, const char *scope, const char *subject,
                          const char *parent, const char *protected_subject);
int grants_drop_device_protected(sqlite3 *db, const char *gateway, const char *subject,
                                 const char *protected_subject);

/* Tiered role authorization (roles_v2): "guest" | "member" | "operator" (admin is CLI-pinned).
 * expires_ms == 0 means no expiration; expired rows report role_out = "expired". */
int grants_role_set(sqlite3 *db, const char *gateway, const char *subject,
                    const char *role, uint64_t expires_ms);
int grants_role_get(sqlite3 *db, const char *gateway, const char *subject, uint64_t now_ms,
                    char role_out[16], uint64_t *expires_out);
int grants_role_delete(sqlite3 *db, const char *gateway, const char *subject);

/* Abstract grant store interface for swapping SQLite with remote/in-memory backends
 * without rewriting vlinkd authorization logic. */
typedef struct vlink_grant_store_ops {
    int (*init)(void *ctx);
    int (*reconcile)(void *ctx, const char *gateway, const char *const *scopes, int count);
    int (*at)(void *ctx, const char *scope, unsigned index, char device[65], char subject[65]);
    int (*has)(void *ctx, const char *scope, const char *subject, int root_only);
    int (*add)(void *ctx, const char *scope, const char *device, const char *subject);
    int (*drop_protected)(void *ctx, const char *scope, const char *subject,
                          const char *parent, const char *protected_subject);
    int (*drop_device_protected)(void *ctx, const char *gateway, const char *subject,
                                 const char *protected_subject);
    int (*role_set)(void *ctx, const char *gateway, const char *subject,
                    const char *role, uint64_t expires_ms);
    int (*role_get)(void *ctx, const char *gateway, const char *subject, uint64_t now_ms,
                    char role_out[16], uint64_t *expires_out);
    int (*role_delete)(void *ctx, const char *gateway, const char *subject);
} vlink_grant_store_ops;

typedef struct vlink_grant_store {
    const vlink_grant_store_ops *ops;
    void *ctx;
} vlink_grant_store;

/* Bind an existing SQLite handle to a vlink_grant_store adapter. */
int grants_sqlite_store(vlink_grant_store *out, sqlite3 *db);

#endif
