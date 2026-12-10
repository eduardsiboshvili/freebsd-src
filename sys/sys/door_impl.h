/*-
 * Copyright (c) 2026 Eduard Siboshvili
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#ifndef _SYS_DOOR_IMPL_H_
#define _SYS_DOOR_IMPL_H_

#ifdef _KERNEL

#include <sys/capsicum.h>
#include <sys/types.h>
#include <sys/condvar.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/queue.h>
#include <sys/event.h>
#include <sys/selinfo.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/sched.h>
#include <sys/refcount.h>
#include <sys/taskqueue.h>
#include <sys/ucred.h>
#include <vm/vm.h>
#include <vm/vm_page.h>
#include <vm/vm_map.h>
#include <vm/vm_object.h>
#include <vm/uma.h>

#include <sys/door_core.h>

/*
 * DoorFS requires the shuttle scheduler API provided by the DOORFS kernel.
 * There is no separate module-local scheduler feature switch.
 */
#define DOOR_SHUTTLE_F_INTERRUPTIBLE SCHED_SHUTTLE_F_INTERRUPTIBLE
#define DOOR_SHUTTLE_F_DISPATCH SCHED_SHUTTLE_F_DISPATCH
#define DOOR_SHUTTLE_F_REPLY SCHED_SHUTTLE_F_REPLY
#define DOOR_SHUTTLE_F_IDLE_WAIT SCHED_SHUTTLE_F_IDLE_WAIT
#define DOOR_SHUTTLE_F_ASYNC_WAKE SCHED_SHUTTLE_F_ASYNC_WAKE

MALLOC_DECLARE(M_DOORFS);

struct door_receive_backup {
    struct door *door;
    struct file *file; /* weak; source d_lock, cleared before close teardown */
    struct filecaps caps;
    struct selinfo sel;
    struct knlist knlist;
    u_int refs;
    uint64_t epoch;
    uint32_t state;
    bool armed, counted, callback;
};

enum door_xfer_mode {
	DOOR_XFER_NONE = 0,
	DOOR_XFER_BUFFER,
	DOOR_XFER_PAGES,
};

/*
 * Per-worker reusable reply storage.
 *
 * A binding holds one reference.  A BUFFER reply can atomically claim the
 * cache and hold another reference until the client has completed copyout.
 * Busy cache => ordinary malloc fallback; a worker never waits for storage.
 */

struct door_reply_cache {
	u_int drc_refs;
	volatile u_int drc_busy;
	size_t drc_capacity;
	uint8_t drc_data[];
};

struct door_xfer {
	enum door_xfer_mode dx_mode;
	size_t dx_size;
	uint8_t *dx_buffer;
	vm_page_t *dx_pages;
	int dx_npages;
	vm_offset_t dx_page_offset;

	bool dx_buffer_owned;
	struct door_reply_cache *dx_reply_cache;
};

struct door_shm_region;

struct door_receive_guard;
struct door_gc_record;

struct door_fd_bundle {
	struct file **df_files;
	struct filecaps *df_caps;
	int *df_source_fds;
	uint32_t *df_flags;
	uint32_t df_count;
	struct door_receive_guard *df_receive_guard;
	struct door_gc_record *df_gc;
};

enum door_call_state {
	DOOR_CALL_PENDING = 0,
	DOOR_CALL_ACTIVE,
	DOOR_CALL_DONE,
	DOOR_CALL_CANCELLED,
	DOOR_CALL_REVOKED,
};

enum door_call_type {
	DOOR_CALL_RPC = 0,
	DOOR_CALL_UNREF,
};

struct door_call {
	TAILQ_ENTRY(door_call) dc_link;
	LIST_ENTRY(door_call) dc_id_link;
	struct door *dc_id_owner; /* queue or provisional admission ID; protected by d_lock */
	struct cv dc_cv;
	u_int dc_refs;
	enum door_call_state dc_state;
	enum door_call_type dc_type;
	uint64_t dc_id;
	uint64_t dc_unref_generation;
	int dc_error;
	struct ucred *dc_cred;
	struct proc *dc_client;
	struct thread *dc_client_td;
	struct thread *dc_server_td;
	bool dc_client_shuttle_armed;
	/*
	 * Allocation class.  Every normal RPC call object comes from
	 * one of the UMA zones below; the class selects the matching zfree path.
	 */
	uint8_t dc_alloc_class;
#define DOOR_CALL_ALLOC_FIXED 1
#define DOOR_CALL_ALLOC_INLINE_256 2
#define DOOR_CALL_ALLOC_INLINE_1K 3
#define DOOR_CALL_ALLOC_INLINE_4K 4
#define DOOR_CALL_ALLOC_INLINE_8K 5
#define DOOR_CALL_ALLOC_MALLOC 6
	struct door_fd_bundle dc_request_fds;
	struct door_fd_bundle dc_reply_fds;
	pid_t dc_pid;
	struct door_xfer dc_request;
	struct door_xfer dc_reply;

	/* Kernel-managed persistent SHM reference for this invocation. */
	struct door_shm_region *dc_shm_region;
	size_t dc_shm_offset;
	size_t dc_shm_size;

	/*
	 * Descriptor-only early-dispatch state.
	 * dc_early_dispatch is immutable after call publication.
	 */
	volatile u_int dc_request_ready;
	bool dc_early_dispatch;
	bool dc_oneway;
	bool dc_send_once; /* message-only receive: no detached reply */
	/* Kernel async: one terminal schedule; endpoint loss can prevent delivery. */
	bool dc_async;
	bool dc_async_scheduled; /* protected by the request Door's d_lock */
	bool dc_async_reserved;
	bool dc_async_reply_desc;
	bool dc_reply_admitted; /* reply-FD descriptors committed at send */
	bool dc_reply_notification_gone; /* protected by async source lock */
	bool dc_async_receiving; /* protected by dc_async_source->d_lock */
	TAILQ_ENTRY(door_call) dc_async_reply_link;
	struct door *dc_async_source; /* held while descriptor reply exists */
	struct door_call *dc_async_origin; /* notification holds origin */
	struct door *dc_async_target; /* held through completion task */
	/* A kernel-only send-once reply object; independent of relay lifetime. */
	struct door_forward_reply *dc_forward_reply;
	bool dc_forward_detached; /* original client waits on private reply state */
	uint32_t dc_forward_depth;
	struct task dc_async_task;
	struct door_call *dc_async_enqueue_next; /* temporary post-unlock batch */
	uint8_t *dc_async_result;
	size_t dc_async_result_size;
	int dc_async_status;
	/* Lockless release/acquire publication for bounded client spinning. */
	volatile u_int dc_client_ready;

	/*
	 * Protected by d_lock.  Distinguishes an ONEWAY request merely assigned
	 * to a worker from one already committed for export to server userspace.
	 */
	bool dc_server_delivered;

	bool dc_reply_install_done;
	int dc_reply_install_error;

	/*
	 * A successful reply descriptor MOVE is not complete until the server
	 * thread has removed the source descriptor from its own file table.
	 * install_done first authorizes the sender to close its source fd;
	 * move_done then acknowledges that close to the client before CALL returns.
	 */
	bool dc_reply_move_required;
	bool dc_reply_move_done;
};

struct door_server_binding {
    uint64_t ds_receive_epoch;
	LIST_ENTRY(door_server_binding) ds_link;
	LIST_ENTRY(door_server_binding) ds_global_link;
	struct door *ds_door;
	struct thread *ds_td;
	struct proc *ds_proc;
	struct door_call *ds_call;
	struct door_reply_cache *ds_reply_cache;
	struct cv ds_cv;
	u_int ds_refs;
	bool ds_waiting;
	bool ds_door_ref;
	bool ds_linked;
	bool ds_global_linked;
};

TAILQ_HEAD(door_call_head, door_call);
LIST_HEAD(door_call_id_head, door_call);
#define DOOR_CALL_ID_BUCKETS 256
LIST_HEAD(door_server_head, door_server_binding);
TAILQ_HEAD(door_shm_region_head, door_shm_region);

LIST_HEAD(door_reply_watch_head, door_forward_reply);
LIST_HEAD(door_no_senders_watch_head, door_no_senders_watch);
LIST_HEAD(door_send_once_watch_head, door_send_once_watch);
LIST_HEAD(door_send_possible_head, door_send_possible);
#define DOOR_ONEWAY_PENDING_MAX 4096U
#define DOOR_ASYNC_OUTSTANDING_MAX 256U

struct door {
	struct door_reply_watch_head d_reply_watches;
	struct door_send_once_watch_head d_send_once_watches;
	struct door_send_possible_head d_send_possible_watches;
	struct knlist d_send_possible_knlist;
	struct selinfo d_send_possible_sel;
	struct knlist d_send_once_knlist;
	struct selinfo d_send_once_sel;
	struct mtx d_lock;
	struct knlist d_completion_knlist;
	struct knlist d_death_knlist;
	struct selinfo d_death_sel;
	struct knlist d_no_senders_knlist;
	struct selinfo d_no_senders_sel;
	uint64_t d_no_senders_generation;
	uint64_t d_client_issued;
	struct door_no_senders_watch_head d_no_senders_watches;
	struct door_call *d_completion_held;
	bool d_completion_manual;
    /* Weak primary completion file; d_lock. Unknown extra files force roots. */
    struct file *d_gc_completion_file;
    bool d_gc_completion_opaque;
	bool d_completion_reading;
	struct door_receive_backup *d_receive_backup;
    struct door_receive_offer *d_callback_offer;
    uint32_t d_callback_pool_target; /* staged xattach worker count, or zero */
    bool d_callback_paused, d_callback_needs_attach, d_callback_configured;
	bool d_receive_manual;
	bool d_receive_busy;
	struct cv d_receive_cv;
	struct selinfo d_receive_sel;
	u_int d_refs;
	u_int d_file_count;
	uint64_t d_unref_generation;
	bool d_unref_once_fired;

	struct proc *d_owner;
	pid_t d_owner_pid;
	struct ucred *d_owner_cred;
	TAILQ_ENTRY(door) d_owner_link;
	bool d_owner_linked;

	/*
	 * Every allocated Door remains on the all-object list until its final
	 * reference is released.  Unlike d_owner_link this membership survives
	 * owner exit/orphaning and is used to prevent module unload while an
	 * unlinked Door is still referenced by a file, client, publication or
	 * server binding.
	 */
	TAILQ_ENTRY(door) d_all_link;
	bool d_all_linked;

	/*
	 * doorctl LIVE entries own a publication count and a Door ref. namefs
	 * instead holds its target struct file; each open clones an independent
	 * native Door capability pinned to that generation.
	 */
	u_int d_publications;
	u_int d_client_count;
	u_int d_async_reserved; /* completion slots or pre-publication OOL sends */
	/*
	 * Set while the owner-list anchor is being removed.  This closes the
	 * small lifetime window between unlinking the Door from door_list and
	 * the later revoke pass: no new client/publication may attach there.
	 */
	bool d_orphaning;
	bool d_revoked;

	/*
	 * Lockless CALL precheck state.
	 *
	 * d_revoked remains the authoritative value under d_lock.  These bits
	 * only allow the overwhelmingly common default-policy path to reject
	 * cheaply or skip the first d_lock acquisition.  The post-capture check
	 * under d_lock remains authoritative for races with SETPARAM/REVOKE.
	 */
	volatile u_int d_hot_flags;
#define DOOR_HOT_REVOKED 0x00000001u
#define DOOR_HOT_CUSTOM_LIMITS 0x00000002u

	/* Index of pending, active and descriptor-held replies; d_lock. */
	struct door_call_id_head d_call_ids[DOOR_CALL_ID_BUCKETS];
	struct door_call_head d_pending;
	struct door_call_head d_active;
	struct door_call_head d_async_replies; /* server-owned descriptor replies */
	struct door_server_head d_servers;
	struct door_shm_region_head d_shm_regions;
	uint64_t d_next_shm_region;
	u_int d_shm_region_count;
	vm_size_t d_shm_bytes;

	/*
	 * The idle-server hint is protected by d_lock and extends no lifetime.
	 * A miss falls back to d_servers; td_door_server is the separate worker binding.
	 */
	struct door_server_binding *d_idle_server_hint;

	uint64_t d_next_call_id;
	uint64_t d_receive_epoch; /* exclusive receiver generation; d_lock */
	u_int d_pending_count;
	u_int d_active_count;
	u_int d_server_count;

	uint64_t d_cookie;
	uint64_t d_uniquifier;
	uint32_t d_attributes;

	/* Per-door invocation limits, matching illumos door_node_t. */
	size_t d_data_min;
	size_t d_data_max;
	u_int d_desc_max;
	/* Protected only by the receive-dependency graph mutex. */
	struct door_receive_edge *d_receive_edges;
	struct door *d_receive_walk;
	bool d_receive_seen;
};

void door_gc_init(void);
void door_gc_fini(void);
bool door_gc_busy(void);
void door_gc_changed(void);
struct door_gc_record *door_gc_record_create(struct file *, struct door *,
    struct file **, uint32_t, volatile u_int *, bool, int);
void door_gc_record_drop(struct door_gc_record *);
int door_gc_bundle_prepare(struct door *, struct door_call *);
void door_gc_bundle_publish(struct door_gc_record *);
int door_gc_reply_prepare(struct door *, struct door_fd_bundle *);
struct door *door_gc_file_target(const struct file *);
bool door_gc_victim_lock(struct door *, uint64_t, struct file *);
bool door_gc_owner_root(struct door *);
void door_gc_victim_unlock(struct door *, bool);

int door_core_init(void);
int door_core_fini(void);
extern u_int door_max_servers_per_door;
extern u_int door_max_shm_regions_per_door;
extern u_long door_max_shm_bytes_per_door;
int kern_door(struct thread *, long, long, long, long, long, long);
int door_rpc_cache_init(void);
void door_rpc_cache_fini(void);
bool door_rpc_calls_busy(void);
struct uio;
int door_completion_read(struct door *, struct uio *, struct thread *);

int door_alloc(struct proc *, uint64_t, uint32_t, uint32_t, struct door **);
void door_hold(struct door *);
void door_drop(struct door *);
int door_revoke(struct door *);
void door_thread_cleanup_all(struct thread *);
void door_thread_exit(struct thread *);
void door_process_exit(struct proc *);
bool door_rpc_bindings_busy(void);
bool door_is_owner(struct door *, struct proc *);
void door_owner_remove(struct door *);
void door_file_installed(struct door *);
void door_last_file_closed(struct door *);
struct door_send_once {
    struct door *door; /* object pin, never a service file or logical client */
    bool busy, spent; /* protected by door->d_lock */
    LIST_HEAD(, door_send_once_watch) watches;
};
struct door_client_batch {
    struct door *door;
    uint32_t makes;
    bool owner_required, move_receive;
    uint64_t receive_epoch;
};
struct door_cap_array_txn;
int door_receive_guard_prepare(struct door *, struct file **, uint32_t,
    struct door_receive_guard **);
int door_cap_array_guard_prepare(struct door_cap_array_txn *, struct door *,
    struct door_receive_guard **);
void door_receive_guard_drop(struct door_receive_guard *);
uint32_t door_reply_cap_targets(const struct file *, struct door **);

int door_client_batch_lock(struct door_client_batch *, uint32_t, struct proc *);
void door_client_batch_unlock(struct door_client_batch *, uint32_t);
int door_receive_batch_lock(struct door_client_batch *, uint32_t, struct proc *);
void door_receive_batch_release_list(void);
void door_receive_move_commit_locked(struct door_receive_backup *);
int door_cap_array_prepare(struct thread *, uint64_t, uint32_t, struct door *, struct door_cap_array_txn **);
int door_cap_array_txn_add_endpoint(struct door_cap_array_txn *, struct door *);
int door_cap_array_txn_add_completion(struct door_cap_array_txn *, struct door *);
int door_cap_array_txn_lock(struct thread *, struct door_cap_array_txn *);
void door_cap_array_txn_unlock(struct door_cap_array_txn *);
void door_cap_array_txn_unlock_except(struct door_cap_array_txn *, struct door *);
int door_forward_cap_array_bound(struct door *, struct thread *,
    const struct door_ioc_forward_cap_array *);
struct file *door_cap_array_txn_file(struct door_cap_array_txn *);
void door_cap_array_commit_locked(struct door_cap_array_txn *);
void door_cap_array_finish(struct thread *, struct door_cap_array_txn *);
void door_cap_array_txn_drop(struct thread *, struct door_cap_array_txn *);
int door_send_once_cap_array_fd(struct thread *, int, const struct door_ioc_cap_array_send *);
int door_send_once_cap_array_submit(struct door_send_once *, struct thread *, const struct door_ioc_cap_array_send *);
bool door_cap_array_is_file(const struct file *);
int door_cap_array_create_fd(struct thread *, const struct door_ioc_cap_array *, int *);
int door_cap_array_count_fd(struct thread *, int, uint32_t *);
int door_cap_array_unpack_fd(struct thread *, int, struct door_ioc_cap_array *, void *);
void door_send_possible_notify_locked(struct door *);
int door_send_possible_watch_fd(struct thread *, int, uint32_t, int *);
int door_send_possible_status_fd(struct thread *, int, struct door_ioc_send_possible *);
void door_send_once_notify_locked(struct door_send_once *);
void door_send_once_dead_locked(struct door *);
int door_send_once_watch_fd(struct thread *, int, int *);
int door_send_once_watch_status_fd(struct thread *, int,
    struct door_ioc_send_once_watch *);
struct door_ool_batch {
    uint32_t count;
    struct door_ool_range ranges[DOOR_OOL_CONSUMEV_MAX];
};
int door_ool_consumev_files(struct thread *, const struct door_ool_range *,
    uint32_t, struct file **);
int door_send_once_oolv_fd(struct thread *, int,
    const struct door_ioc_send_once_send *, const struct door_ool_batch *);
int door_send_once_ool_submit_impl(struct door_send_once *, struct thread *,
    const struct door_ioc_send_once_ool *, const struct door_ool_batch *);
int door_send_once_ool_fd(struct thread *, int, const struct door_ioc_send_once_ool *);
int door_send_once_ool_submit(struct door_send_once *, struct thread *,
    const struct door_ioc_send_once_ool *);
int door_ool_consumev_fd(struct thread *, const struct door_ool_range *,
    uint32_t, uint64_t);
int door_ool_consume_file(struct thread *, uint64_t, uint64_t, struct file **);
int door_send_once_create_fd(struct thread *, int,
    const struct door_ioc_send_once_create *, int *);
int door_send_once_send_fd(struct thread *, int,
    const struct door_ioc_send_once_send *);
int door_send_once_info_fd(struct thread *, int, struct door_ioc_send_once_info *);
int door_send_once_submit(struct door_send_once *, struct thread *,
    const struct door_ioc_send_once_send *);
int door_client_export_fd(struct thread *, int,
    const struct door_ioc_client_export *, int *);
int door_client_admit_locked(struct door *);
int door_client_open(struct door *);
void door_client_closed(struct door *);
void door_maybe_orphan(struct door *);
void door_owner_snapshot(struct door *, struct proc *, pid_t *, bool *);
void door_unref_enqueue(struct door *, uint64_t);
void door_unref_drop(struct door_call *);
void door_call_id_insert_locked(struct door *, struct door_call *);
void door_call_id_remove_locked(struct door *, struct door_call *);
void door_oneway_drop(struct door_call *);
void door_oneway_server_drop(struct door_call *);
void door_call_wake_client_locked(struct door_call *, int);
void door_server_wake_locked(struct door_server_binding *);
void door_server_wake_async_locked(struct door_server_binding *);

/* Persistent kernel-managed SHM regions. */
int door_shm_create(
    struct door *, struct door_ioc_shm_create *, struct thread *);
int door_shm_attach(
    struct door *, struct door_ioc_shm_attach *, struct thread *);
int door_shm_destroy_handle(
    struct door *, struct door_ioc_shm_destroy *, struct thread *);
int door_shm_call_capture_locked(struct door *, struct thread *,
    const struct door_ioc_shm_ref *, struct door_call *);
int door_shm_server_export_locked(
    struct door_call *, struct thread *, struct door_ioc_shm_ref *, uint64_t *);
bool door_shm_transfer_idle_locked(struct door *);
bool door_shm_transfer_ready_locked(struct door *, struct thread *);
void door_shm_receive_handoff_locked(struct door *);
void door_shm_receive_notify_locked(struct door *);
void door_shm_rebind_epoch_locked(struct door *, uint64_t);
int door_shm_next(struct door *, struct door_ioc_shm_next *, struct thread *);
void door_shm_region_drop(struct door_shm_region *);
void door_shm_revoke_all(struct door *);
int door_shm_pair_op(struct door *, const struct door_ioc_shm_pair *,
    unsigned int, struct thread *);
void door_shm_view_attach_complete(struct door *, struct door_ioc_shm_view *, bool);
int door_shm_view_op(struct door *, struct door_ioc_shm_view *,
    const struct door_ioc_shm_view_segment *, unsigned int, struct thread *);
bool door_shm_view_exit_pending(struct door *, pid_t);
void door_shm_view_process_exit(struct door *, pid_t);

int door_check_jail(struct door *, struct ucred *);
int door_publication_hold(struct door *);
int door_owner_publication_hold(struct door *, struct proc *);
void door_publication_drop(struct door *);
int door_owner_lock(struct door *, struct proc *);
int door_owner_lock_any(struct door *, struct proc *);
int door_receive_owner_claim(struct door *, struct thread *, uint64_t);
struct door_receive_claim_txn;
int door_receive_claim_prepare(struct thread *, struct door *,
    const struct door_fd_bundle *, struct door_receive_claim_txn **);
struct file *door_receive_claim_import(struct door_receive_claim_txn *,
    struct file *, const struct filecaps **);
int door_receive_claim_lock(struct thread *, struct door_receive_claim_txn *);
void door_receive_claim_commit(struct thread *, struct door_receive_claim_txn *);
void door_receive_claim_unlock(struct thread *, struct door_receive_claim_txn *);
void door_receive_claim_drop(struct thread *, struct door_receive_claim_txn *);
int door_receive_claim_batch_lock(struct thread *, struct door **, uint32_t,
    struct door_receive_backup **, uint32_t);
void door_receive_claim_batch_commit(struct thread *, struct door_receive_backup *);
void door_receive_claim_batch_unlock(struct thread *, struct door **, uint32_t,
    struct door *);
int door_backup_queue_token_create_fd(struct thread *, int, bool, int *, struct file **);
int door_backup_queue_create_fd(struct thread *, int, int, uint64_t, bool, int *);
int door_backup_queue_cancel_fd(struct thread *, int);
void door_backup_queue_source_locked(struct door *, bool);
void door_backup_queue_target_dead(struct door *);
int door_backup_queue_owner_lock(struct thread *, struct door *, struct door *);
void door_backup_queue_owner_unlock(struct thread *, struct door *, struct door *);
int door_receive_backup_claim_owner(struct door_receive_backup *, struct thread *);
bool door_receive_backup_owner_exit_locked(struct door *);
void door_receive_backup_notify_locked(struct door *);
void door_receive_backup_invalidate_locked(struct door *, uint32_t);
int door_callback_backup_create_fd(struct thread *, int, int *);
int door_callback_backup_claim_fd(struct thread *, int, int *);
int door_receive_backup_create_fd(struct thread *, int, int *);
int door_receive_backup_claim_fd(struct thread *, int, int *);
int door_receive_backup_query_fd(struct thread *, int, struct door_ioc_receive_backup *);
int door_receive_offer_fd(struct thread *, int, int *);
int door_receive_claim_fd(struct thread *, int, int *);
int door_revoke_owned(struct door *, struct proc *);

struct door_call_consume {
    const struct door_ool_batch *batch; /* NULL for legacy single/array CALL. */
	uint64_t source, size, result_ptr;
	bool consumed;
    bool array_mode; /* source/size describe array entries/count, not a VA range. */
};
int door_call_cap_array(struct door *, struct door_ioc_call_cap_array *,
    struct thread *, uint64_t, bool *);
int door_call_ool_consumev(struct door *, struct door_ioc_call_oolv *,
    const struct door_ool_batch *, struct thread *, uint64_t, bool *);
int door_call_ool_consume(struct door *, struct door_ioc_call_ool *,
    struct thread *, uint64_t, bool *);
int door_call_full(struct door *, struct door_ioc_call *, struct thread *);
int door_async_call_cap_array(struct door *, struct door *,
    const struct door_ioc_async_call_cap_array *, struct thread *);
int door_async_call_ool_consumev(struct door *, struct door *,
    const struct door_ioc_async_call_oolv *, const struct door_ool_batch *, struct thread *);
int door_async_call_ool_consume(struct door *, struct door *,
    const struct door_ioc_async_call_ool *, struct thread *);
int door_async_call(struct door *, struct door *,
    const struct door_ioc_async_call *, struct thread *, uint64_t, uint32_t);
int door_async_cancel(struct door *, struct door *, uint64_t);
int door_async_recv_desc(struct door *, struct door *,
    const struct door_ioc_async_recv_desc *, struct thread *, uint32_t *);
/*
 * Collect under the request Door's d_lock; flush after unlocking, before
 * releasing any caller-owned call references.  Each queued call has its own
 * task reference, including when revoke removes it from the Door queues.
 */
struct door_async_batch {
	struct door_call *head;
	struct door_call **tail;
};
void door_async_batch_init(struct door_async_batch *);
void door_async_batch_flush(struct door_async_batch *);
int door_forward_ool_consumev_bound(struct door *, struct thread *,
    const struct door_ioc_forward_oolv *, const struct door_ool_batch *);
int door_forward_ool_consume_bound(struct door *, struct thread *,
    const struct door_ioc_forward_ool *);
int door_forward_bound(struct door *, struct thread *,
    const struct door_ioc_forward *, const struct door_ioc_forward_resources *);
int door_client_issuance_fd(struct thread *, int, struct door_ioc_no_senders_sync *);
int door_no_senders_watch_sync_fd(struct thread *, int, uint64_t, int *);
int door_no_senders_status_sync_fd(struct thread *, int, struct door_ioc_no_senders_sync *);
void door_no_senders_notify_locked(struct door *);
int door_no_senders_watch_fd(struct thread *, int, int *);
int door_no_senders_status_fd(struct thread *, int, struct door_ioc_no_senders_watch *);
void door_endpoint_notify_locked(struct door *);
int door_endpoint_watch_fd(struct thread *, int, int *);
int door_endpoint_status_fd(struct thread *, int, struct door_ioc_endpoint_watch *);
void door_reply_watch_revoke(struct door *);
bool door_ool_busy(void);
bool door_ool_is_file(const struct file *);
int door_ool_receive_map(struct thread *, struct file *,
    const struct filecaps *, struct door_receive_ool *);
void door_ool_receive_unmap(struct thread *, const struct door_receive_ool *);
int door_ool_create_fd(struct thread *, const struct door_ioc_ool_create *, int *);
int door_ool_info_fd(struct thread *, int, struct door_ioc_ool_info *);
int door_reply_watch_fd(struct thread *, int, struct door_ioc_reply_watch *);
int door_reply_export_bound(struct thread *,
    const struct door_ioc_reply_export *, int *);
int door_return_cap_array_bound(struct thread *,
    const struct door_ioc_return_cap_array *);
int door_return_ool_consumev_bound(struct thread *,
    const struct door_ioc_return_oolv *, const struct door_ool_batch *);
int door_return_ool_consume_bound(struct thread *,
    const struct door_ioc_return_ool *);
int door_reply_cap_array_fd(struct thread *, int,
    const struct door_ioc_reply_cap_array *);
int door_reply_ool_consumev_fd(struct thread *, int,
    const struct door_ioc_reply_oolv *, const struct door_ool_batch *);
int door_reply_ool_consume_fd(struct thread *, int,
    const struct door_ioc_reply_ool *);
int door_reply_send_desc_fd(struct thread *, int,
    const struct door_ioc_reply_send_desc *);
int door_reply_send_fd(struct thread *, int, const struct door_ioc_reply_send *);
int door_receive_request(struct door *, struct thread *, struct door_ioc_receive *,
    void *, int *, struct door_ioc_receive_desc *);
void door_receive_set_init(void);
void door_receive_set_fini(void);
bool door_receive_set_busy(void);
void door_receive_sets_owner_exit(struct proc *);
int door_receive_set_create_fd(struct thread *, int *);
int door_receive_set_ctl_fd(struct thread *, int, struct door_ioc_receive_set_ctl *);
int door_receive_set_wait_fd(struct thread *, int, struct door_ioc_receive_set_wait *, void *, int *);
void door_receive_set_notify_locked(struct door *);
int door_receive_set_request(struct thread *, struct door_ioc_receive_set *, void *, int *);
int door_receive_request_full(struct door *, struct thread *, struct door_ioc_receive *,
    void *, int *, struct door_ioc_receive_desc *, size_t, uint64_t);
void door_receiver_notify_locked(struct door *);
void door_async_schedule_locked(struct door *, struct door_call *, int,
    uint8_t *, size_t, struct door_async_batch *);
int door_call_shm(struct door *, struct door_ioc_call_shm *, struct thread *);
int door_server_bind(struct door *, struct thread *);
int door_server_bind_epoch(struct door *, struct thread *, uint64_t);
bool door_callback_transfer_idle_locked(struct door *);
void door_callback_notify_locked(struct door *);
int door_callback_offer_fd(struct thread *, int, int *);
int door_callback_claim_fd(struct thread *, int, int *);
int door_callback_owner_claim(struct door *, struct thread *, uint64_t);
int door_callback_control(struct door *, struct thread *, struct door_ioc_callback_control *);
int door_cancel(struct door *, struct door_ioc_cancel *, struct thread *);
int door_getparam(struct door *, struct door_ioc_param *);
int door_setparam(struct door *, struct door_ioc_param *, struct thread *);
int door_info(struct door *, struct door_ioc_info *, struct thread *);
int door_xfer_capture_request(
    struct door_xfer *, struct thread *, uint64_t, size_t);
int door_xfer_capture_request_snapshot(
    struct door_xfer *, struct thread *, uint64_t, size_t);
int door_xfer_capture_request_prealloc(
    struct door_xfer *, struct thread *, uint64_t, size_t, void *, size_t);
int door_xfer_capture_reply(
    struct door_xfer *, struct thread *, uint64_t, size_t);
int door_xfer_capture_reply_cached(struct door_xfer *, struct thread *,
    uint64_t, size_t, struct door_reply_cache *);
int door_xfer_copyout(struct door_xfer *, struct thread *, uint64_t);
void door_xfer_destroy(struct door_xfer *);

struct door_reply_cache *door_reply_cache_alloc(size_t);
void door_reply_cache_hold(struct door_reply_cache *);
void door_reply_cache_drop(struct door_reply_cache *);
int door_file_install(struct thread *, struct door *, int *);
int door_file_get(struct thread *, int, struct door **);
int door_file_get_ref(struct thread *, int, const cap_rights_t *,
    struct file **, struct door **);
int door_server_cred(struct door *, struct thread *, struct door_ioc_cred *);
int door_server_unbind_bound(struct thread *);
int door_server_worker_exit_bound(struct thread *);
int door_server_cred_bound(struct thread *, struct door_ioc_cred *);

int door_client_file_install(struct thread *, struct door *, int *);
int door_client_file_install_policy(struct thread *, struct door *, bool, int *);
bool door_file_is_door(const struct file *);
bool door_receive_backup_is_file(const struct file *);
bool door_file_is_live(const struct file *);
int door_file_clone(struct file *, struct file *, int, struct ucred *);
int door_oneway_submit(struct door *, struct thread *, uint64_t, size_t);
int door_call_scalar(struct door *, struct thread *, uint64_t, size_t, uint64_t,
    size_t, uint64_t, bool, uint64_t *, uint32_t *, uint64_t *);
int door_return_bound_direct(struct door *, struct thread *,
    struct door_server_binding *, struct door_ioc_return_shm *, uint64_t *);
int doorctl_init(void);
int doorctl_fini(void);
void doorctl_generation_revoked(struct door *);
void doorctl_purge_dead(void);

#endif /* _KERNEL */

#endif /* _SYS_DOOR_IMPL_H_ */
