#ifndef VL_LOCAL_IPC_LEASE_H
#define VL_LOCAL_IPC_LEASE_H
#include "vlink_local_ipc.h"

/* POSIX only. Transition to the incremental protocol once, on the owning
 * thread, before any framed I/O or outbox is started. Never switch back. */
int vl_ipc_use_legacy(vlink_ipc_conn *conn);
int vl_ipc_claim(vlink_ipc_conn *conn);
uint32_t vl_ipc_quantum(const vlink_ipc_conn *conn);
void vl_ipc_release(vlink_ipc_conn *conn);
#endif
