/*
 * vlink-ctrl — Lightweight Federated Network Control Daemon (docs/34).
 *
 * Manages multiple decentralized `vlinkd` sites & `vlink-mesh` clients without touching
 * data-plane traffic:
 *   - Persists node roster & monotonic revocation table in SQLite WAL (0600, busy_timeout=3000).
 *   - Persists a 32-byte 0600 `ctrl.key` to sign `vlink_mesh_ctrl` wire frames (0x91/0x92).
 *   - Exposes a kernel-authenticated same-host `vlink_local_ipc` control endpoint (`--ipc`)
 *     for CLI / Web UI / MCP administration (uniform DENIED on any unauthorized/invalid cmd).
 */
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#endif
#define _POSIX_C_SOURCE 200809L
#include "vlink_mesh_ctrl.h"
#include "vlink_local_ipc.h"
#include <vlink/vlink.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <signal.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;
static void on_sig(int s) { (void)s; g_stop = 1; }

static uint64_t now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static int load_or_create_key(const char *home, uint8_t key[32]) {
    char path[512];
    int n = snprintf(path, sizeof path, "%s/ctrl.key", home);
    if (n <= 0 || (size_t)n >= sizeof path) return -1;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd >= 0) {
        struct stat st;
        int ok = (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0077) == 0 &&
                  st.st_size == 32 && read(fd, key, 32) == 32);
        close(fd);
        return ok ? 0 : -1;
    }
    int rfd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (rfd < 0) return -1;
    size_t got = 0;
    while (got < 32u) {
        ssize_t r = read(rfd, key + got, 32u - got);
        if (r <= 0) { close(rfd); return -1; }
        got += (size_t)r;
    }
    close(rfd);
    fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    int ok = (write(fd, key, 32) == 32);
    close(fd);
    if (!ok) { (void)unlink(path); return -1; }
    return 0;
}

static sqlite3 *open_ctrl_db(const char *home) {
    char path[512];
    int n = snprintf(path, sizeof path, "%s/mesh-ctrl.db", home);
    if (n <= 0 || (size_t)n >= sizeof path) return NULL;
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return NULL;
    }
    (void)chmod(path, 0600);
    /* Set busy_timeout FIRST before WAL pragma */
    sqlite3_busy_timeout(db, 3000);
    const char *schema =
        "PRAGMA journal_mode=WAL;"
        "PRAGMA synchronous=NORMAL;"
        "CREATE TABLE IF NOT EXISTS mesh_nodes("
        "  pubkey TEXT PRIMARY KEY,"
        "  hostname TEXT NOT NULL UNIQUE,"
        "  site_id TEXT NOT NULL,"
        "  role TEXT NOT NULL,"
        "  is_exit INTEGER NOT NULL DEFAULT 0,"
        "  updated_ms INTEGER NOT NULL DEFAULT 0"
        ");"
        "CREATE TABLE IF NOT EXISTS mesh_revoked("
        "  pubkey TEXT PRIMARY KEY,"
        "  gen INTEGER NOT NULL"
        ");";
    if (sqlite3_exec(db, schema, NULL, NULL, NULL) != SQLITE_OK) {
        sqlite3_close(db);
        return NULL;
    }
    return db;
}

static void wipe_bytes(void *p, size_t n) {
    volatile uint8_t *vp = (volatile uint8_t *)p;
    while (n--) *vp++ = 0;
}

static int db_load_roster(sqlite3 *db, vlink_mesh_roster *roster) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "SELECT pubkey, gen FROM mesh_revoked ORDER BY gen ASC", -1, &st, NULL) != SQLITE_OK)
        return -1;
    int rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        const char *pub = (const char *)sqlite3_column_text(st, 0);
        uint64_t gen = (uint64_t)sqlite3_column_int64(st, 1);
        if (!pub || vlink_mesh_roster_revoke(roster, pub, gen) != 0) {
            sqlite3_finalize(st);
            return -1; /* Fail-closed: never boot with dropped revocations! */
        }
    }
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) return -1;

    if (sqlite3_prepare_v2(db, "SELECT pubkey, hostname, site_id, role, is_exit, updated_ms FROM mesh_nodes", -1, &st, NULL) != SQLITE_OK)
        return -1;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        const char *pub = (const char *)sqlite3_column_text(st, 0);
        const char *host = (const char *)sqlite3_column_text(st, 1);
        const char *site = (const char *)sqlite3_column_text(st, 2);
        const char *role = (const char *)sqlite3_column_text(st, 3);
        uint8_t is_exit = (uint8_t)(sqlite3_column_int(st, 4) != 0);
        uint64_t ts = (uint64_t)sqlite3_column_int64(st, 5);
        if (!pub || !host || !site || !role ||
            vlink_mesh_roster_upsert(roster, pub, host, site, role, is_exit, ts) != 0) {
            sqlite3_finalize(st);
            return -1; /* Fail-closed: never boot with diverged SQLite/memory roster */
        }
    }
    sqlite3_finalize(st);
    return (rc == SQLITE_DONE) ? 0 : -1;
}

static int db_save_node(sqlite3 *db, const char *pub, const char *host, const char *site,
                        const char *role, uint8_t is_exit, uint64_t ts) {
    sqlite3_stmt *st = NULL;
    const char *sql =
        "INSERT INTO mesh_nodes(pubkey,hostname,site_id,role,is_exit,updated_ms) VALUES(?1,?2,?3,?4,?5,?6) "
        "ON CONFLICT(pubkey) DO UPDATE SET hostname=?2, site_id=?3, role=?4, is_exit=?5, updated_ms=?6";
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    sqlite3_bind_text(st, 1, pub, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, host, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 3, site, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 4, role, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(st, 5, (int)is_exit);
    sqlite3_bind_int64(st, 6, (sqlite3_int64)ts);
    int ok = (sqlite3_step(st) == SQLITE_DONE);
    sqlite3_finalize(st);
    return ok ? 0 : -1;
}

static int db_save_revoke(sqlite3 *db, const char *pub, uint64_t gen) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK) return -1;
    int ok = 1;
    if (sqlite3_prepare_v2(db, "DELETE FROM mesh_nodes WHERE pubkey=?1", -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, pub, -1, SQLITE_TRANSIENT);
        ok = ok && (sqlite3_step(st) == SQLITE_DONE);
        sqlite3_finalize(st);
    } else ok = 0;
    if (ok && sqlite3_prepare_v2(db, "INSERT OR REPLACE INTO mesh_revoked(pubkey,gen) VALUES(?1,?2)", -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, pub, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 2, (sqlite3_int64)gen);
        ok = ok && (sqlite3_step(st) == SQLITE_DONE);
        sqlite3_finalize(st);
    } else ok = 0;
    if (ok) {
        if (sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK) {
            (void)sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
            ok = 0;
        }
    } else {
        (void)sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    }
    return ok ? 0 : -1;
}

static void handle_ipc_cmd(sqlite3 *db, vlink_mesh_roster *roster, char *cmd, char *out, size_t out_cap) {
    char *tok[8];
    int nt = 0;
    char *save = NULL;
    for (char *p = strtok_r(cmd, " \t\r\n", &save); p && nt < 8; p = strtok_r(NULL, " \t\r\n", &save))
        tok[nt++] = p;

    snprintf(out, out_cap, "DENIED");
    if (nt == 0) return;

    if (nt == 1 && strcmp(tok[0], "STATUS") == 0) {
        unsigned active = 0;
        for (size_t i = 0; i < VLINK_MESH_MAX_NODES; ++i)
            if (roster->nodes[i].used && !roster->nodes[i].revoked) active++;
        snprintf(out, out_cap, "OK nodes=%u revoked=%zu rev_gen=%" PRIu64,
                 active, roster->revoked_count, roster->revocation_gen);
        return;
    }
    if (nt == 1 && strcmp(tok[0], "NODES") == 0) {
        size_t pos = (size_t)snprintf(out, out_cap, "OK");
        for (size_t i = 0; i < VLINK_MESH_MAX_NODES; ++i) {
            const vlink_mesh_node *n = &roster->nodes[i];
            if (!n->used || n->revoked) continue;
            int w = snprintf(out + pos, out_cap - pos, "\n%s %u.%u.%u.%u %s %s %u %s",
                             n->hostname, n->vip[0], n->vip[1], n->vip[2], n->vip[3],
                             n->site_id, n->role, (unsigned)n->is_exit_node, n->pubkey);
            if (w <= 0 || pos + (size_t)w >= out_cap) {
                snprintf(out, out_cap, "DENIED"); /* Fail-closed rather than silent truncation */
                return;
            }
            pos += (size_t)w;
        }
        return;
    }
    if (nt == 2 && strcmp(tok[0], "RESOLVE") == 0) {
        const vlink_mesh_node *n = vlink_mesh_lookup_host(roster, tok[1]);
        if (!n) return;
        snprintf(out, out_cap, "OK %u.%u.%u.%u %s %s %u",
                 n->vip[0], n->vip[1], n->vip[2], n->vip[3], n->pubkey, n->site_id, (unsigned)n->is_exit_node);
        return;
    }
    if (nt == 6 && strcmp(tok[0], "UPSERT") == 0) {
        if (strcmp(tok[5], "0") != 0 && strcmp(tok[5], "1") != 0) return;
        uint8_t is_exit = (tok[5][0] == '1') ? 1u : 0u;
        uint64_t ts = now_ms();
        /* Stage into copy so DB failure NEVER leaves in-memory roster diverged from SQLite! */
        vlink_mesh_roster staged = *roster;
        if (vlink_mesh_roster_upsert(&staged, tok[1], tok[2], tok[3], tok[4], is_exit, ts) != 0 ||
            db_save_node(db, tok[1], tok[2], tok[3], tok[4], is_exit, ts) != 0) {
            wipe_bytes(staged.ctrl_key, sizeof staged.ctrl_key);
            return;
        }
        *roster = staged;
        wipe_bytes(staged.ctrl_key, sizeof staged.ctrl_key);
        const vlink_mesh_node *n = vlink_mesh_lookup_key(roster, tok[1]);
        if (n) snprintf(out, out_cap, "OK %u.%u.%u.%u", n->vip[0], n->vip[1], n->vip[2], n->vip[3]);
        return;
    }
    if (nt == 2 && strcmp(tok[0], "REVOKE") == 0) {
        uint64_t next_gen = roster->revocation_gen + 1u;
        vlink_mesh_roster staged = *roster;
        if (vlink_mesh_roster_revoke(&staged, tok[1], next_gen) != 0 ||
            db_save_revoke(db, tok[1], next_gen) != 0) {
            wipe_bytes(staged.ctrl_key, sizeof staged.ctrl_key);
            return;
        }
        *roster = staged;
        wipe_bytes(staged.ctrl_key, sizeof staged.ctrl_key);
        snprintf(out, out_cap, "OK %" PRIu64, next_gen);
        return;
    }
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: vlink-ctrl HOME IPC_ENDPOINT\n");
        return 2;
    }
    const char *home = argv[1];
    const char *ipc_ep = argv[2];
    (void)umask(0077);
    struct stat st;
    if (lstat(home, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 0077) != 0) {
        fprintf(stderr, "error: HOME must be an existing 0700 directory owned by current user\n");
        return 1;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_sig;
    sigemptyset(&sa.sa_mask);
    (void)sigaction(SIGINT, &sa, NULL);
    (void)sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    uint8_t ctrl_key[32];
    if (load_or_create_key(home, ctrl_key) != 0) {
        wipe_bytes(ctrl_key, sizeof ctrl_key);
        fprintf(stderr, "error: failed to load/create 0600 ctrl.key\n");
        return 1;
    }
    sqlite3 *db = open_ctrl_db(home);
    if (!db) {
        wipe_bytes(ctrl_key, sizeof ctrl_key);
        fprintf(stderr, "error: failed to open mesh-ctrl.db\n");
        return 1;
    }

    vlink_mesh_roster roster;
    vlink_mesh_roster_init(&roster, ctrl_key, NULL, NULL);
    wipe_bytes(ctrl_key, sizeof ctrl_key);
    if (db_load_roster(db, &roster) != 0) {
        wipe_bytes(roster.ctrl_key, sizeof roster.ctrl_key);
        fprintf(stderr, "error: failed to load mesh-ctrl.db (fail-closed)\n");
        sqlite3_close(db);
        return 1;
    }

    vlink_ipc_server *srv = NULL;
    if (vlink_ipc_listen(ipc_ep, VLINK_IPC_SAME_UID_ONLY | VLINK_IPC_EXCLUSIVE_FIRST_INSTANCE, &srv) != 0) {
        wipe_bytes(roster.ctrl_key, sizeof roster.ctrl_key);
        fprintf(stderr, "error: failed to listen on %s\n", ipc_ep);
        sqlite3_close(db);
        return 1;
    }

    printf("READY %s\n", ipc_ep);
    fflush(stdout);

    while (!g_stop) {
        vlink_ipc_conn *conn = NULL;
        int ar = vlink_ipc_accept(srv, 100, &conn);
        if (ar != 1 || !conn) continue;

        uint8_t lane = 0, mtype = 0;
        char req[1024];
        uint32_t rlen = 0;
        if (vlink_ipc_recv_frame(conn, &lane, &mtype, req, sizeof(req) - 1u, &rlen, 1000) == 1 &&
            memchr(req, 0, rlen) == NULL) {
            req[rlen] = '\0';
            char reply[16384];
            handle_ipc_cmd(db, &roster, req, reply, sizeof reply);
            (void)vlink_ipc_send_frame(conn, lane, mtype, reply, (uint32_t)strlen(reply), 1000);
        }
        vlink_ipc_conn_close(conn);
    }

    vlink_ipc_server_close(srv);
    wipe_bytes(roster.ctrl_key, sizeof roster.ctrl_key);
    sqlite3_close(db);
    return 0;
}
