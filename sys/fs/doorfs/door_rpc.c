/*-
 * Copyright (c) 2026 Eduard Siboshvili
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include "opt_doorfs.h"

#include <sys/param.h>
#include <sys/kernel.h>
#include <sys/poll.h>
#include <machine/atomic.h>
#include <sys/systm.h>
#include <sys/jail.h>
#include <sys/file.h>
#include <sys/capsicum.h>
#include <sys/stat.h>
#include <sys/event.h>
#include <sys/user.h>
#include <sys/uio.h>
#include <sys/filedesc.h>
#include <sys/fcntl.h>
#include <sys/malloc.h>
#include <sys/mman.h>
#include <sys/pcpu.h>
#include <sys/proc.h>
#include <sys/sysent.h>
#include <sys/refcount.h>
#include <sys/signalvar.h>
#include <sys/syscallsubr.h>
#include <sys/sysctl.h>
#include <sys/ucred.h>
#include <sys/syslimits.h>

#include <vm/vm.h>
#include <vm/vm_object.h>
#include <vm/vm_page.h>
#include <vm/pmap.h>
#include <vm/vm_map.h>
#include <vm/vm_extern.h>
#include <vm/uma.h>

#include <sys/door_impl.h>
#ifdef DOORFS_TEST
#include <sys/door_test.h>
#endif

/*
 * Descriptor-only early dispatch.
 *
 * Buffer and page payloads both keep capture-before-dispatch
 * ordering.  Early dispatch is retained only for descriptor/fd capture so
 * page-transport setup cost can be measured independently.
 */
#define DOOR_REQUEST_READY_SPINS 128

static uma_zone_t door_call_zone;
static uma_zone_t door_call_inline_256_zone;
static uma_zone_t door_call_inline_1k_zone;
static uma_zone_t door_call_inline_4k_zone;
static uma_zone_t door_call_inline_8k_zone;

static int door_return(struct door *, struct door_ioc_return *, struct thread *,
    struct door_ioc_shm_ref *, uint64_t *, struct door_server_binding *, bool,
    uint64_t *);

static int
door_reply_map(struct thread *td, size_t reply_size, uint64_t *addrp,
    vm_size_t *map_sizep)
{
	vm_object_t object;
	vm_offset_t addr;
	vm_size_t map_size;
	int error;

	if ((td->td_proc->p_sysent->sv_flags & SV_ILP32) != 0 &&
	    reply_size > UINT32_MAX)
		return (EOVERFLOW);
	if (reply_size == 0)
		return (EINVAL);
	map_size = round_page((vm_size_t)reply_size);
	if (map_size == 0 || map_size < reply_size)
		return (EOVERFLOW);

	object = vm_object_allocate(OBJT_DEFAULT, atop(map_size));
	if (object == NULL)
		return (ENOMEM);
	addr = 0;
	vm_object_reference(object); /* mapping reference */
	error = vm_mmap_object(&td->td_proc->p_vmspace->vm_map, &addr,
	    map_size, VM_PROT_READ | VM_PROT_WRITE,
	    VM_PROT_READ | VM_PROT_WRITE, MAP_PRIVATE, object, 0, FALSE, td);
	if (error != 0)
		vm_object_deallocate(object); /* failed mapping reference */
	vm_object_deallocate(object); /* local reference */
	if (error != 0)
		return (error);

	*addrp = (uint64_t)addr;
	*map_sizep = map_size;
	return (0);
}

static int
door_call_zone_init(void *mem, int size __unused, int flags __unused)
{
	struct door_call *call;

	call = mem;
	bzero(call, sizeof(*call));
	cv_init(&call->dc_cv, "doorcall");
	return (0);
}

static void
door_call_zone_fini(void *mem, int size __unused)
{
	struct door_call *call;

	call = mem;
	cv_destroy(&call->dc_cv);
}

/* Reset per-invocation state while preserving the UMA-lifetime CV. */
static __inline void
door_call_reset(struct door_call *call)
{
	size_t cv_end;

	cv_end = offsetof(struct door_call, dc_cv) + sizeof(call->dc_cv);
	bzero(call, offsetof(struct door_call, dc_cv));
	bzero((char *)call + cv_end, sizeof(*call) - cv_end);
}

/*
 * Linked bindings are counted here for busy/unload checks. Thread cleanup
 * uses td_door_server with a temporary ds_refs pin, not a registry lookup.
 * Never acquire d_lock while holding door_binding_registry_lock; removal may link
 * or unlink registry state while already holding d_lock.
 */
static LIST_HEAD(, door_server_binding)
    door_binding_registry = LIST_HEAD_INITIALIZER(door_binding_registry);
static struct mtx door_binding_registry_lock;

/*
 * Minimal production lifetime accounting.
 *
 * This one counter is retained because module unload must never destroy the
 * door_call UMA zones while a detached call object is still alive.  Cost:
 * one atomic increment per call allocation and one atomic decrement on final
 * free.
 */
static volatile u_int door_call_live;
static volatile u_int door_backup_queue_live;

/*
 * Bounded reply spinning can avoid a park for short handoffs on 4BSD.
 * Default 0 avoids consuming CPU on ULE; tuning depends on placement/load.
 */
static u_int door_client_spins = 0;

SYSCTL_NODE(_kern, OID_AUTO, doorfs, CTLFLAG_RD | CTLFLAG_MPSAFE, 0,
    "DoorFS runtime state");
SYSCTL_UINT(_kern_doorfs, OID_AUTO, call_outstanding, CTLFLAG_RD,
    __DEVOLATILE(u_int *, &door_call_live), 0, "Live door_call objects");
SYSCTL_UINT(_kern_doorfs, OID_AUTO, client_spins, CTLFLAG_RWTUN,
    &door_client_spins, 0, "Remote synchronous reply spin iterations");
#define DOOR_CALL_INLINE_256_CAP 256
#define DOOR_CALL_INLINE_1K_CAP 1024
#define DOOR_CALL_INLINE_4K_CAP 4096
#define DOOR_CALL_INLINE_8K_CAP (8 * 1024)
/* Bound undelivered ONEWAY snapshots even for raw syscall callers. */
/* Shared admission limits are declared in door_impl.h. */
#define DOOR_ASYNC_REQUEST_MAX (1024U * 1024U)
#define DOOR_ASYNC_REPLY_MAX (64U * 1024U)


static __inline void
door_call_allocated(struct door_call *call)
{
	atomic_add_int(&door_call_live, 1);
#ifdef DOORFS_TEST
	door_test_object_add(DOOR_TEST_OBJ_CALL);
#endif

	(void)call;
}

static __inline void
door_call_freed(struct door_call *call)
{
	(void)call;

	KASSERT(atomic_load_acq_int(&door_call_live) != 0,
	    ("door_call live count underflow"));
	atomic_subtract_int(&door_call_live, 1);
#ifdef DOORFS_TEST
	door_test_object_drop(DOOR_TEST_OBJ_CALL);
#endif
}

int
door_rpc_cache_init(void)
{
	/* The loader zero-initializes this static lifetime count. */
	door_call_live = 0;

	mtx_init(&door_binding_registry_lock, "door binding registry", NULL,
	    MTX_DEF);

	door_call_zone =
	    uma_zcreate("door_call", sizeof(struct door_call), NULL, NULL,
		door_call_zone_init, door_call_zone_fini, UMA_ALIGN_PTR, 0);
	if (door_call_zone == NULL)
		goto fail;

	door_call_inline_256_zone = uma_zcreate("door_call_256",
	    sizeof(struct door_call) + DOOR_CALL_INLINE_256_CAP, NULL, NULL,
	    door_call_zone_init, door_call_zone_fini, UMA_ALIGN_PTR, 0);
	if (door_call_inline_256_zone == NULL)
		goto fail;

	door_call_inline_1k_zone = uma_zcreate("door_call_1k",
	    sizeof(struct door_call) + DOOR_CALL_INLINE_1K_CAP, NULL, NULL,
	    door_call_zone_init, door_call_zone_fini, UMA_ALIGN_PTR, 0);
	if (door_call_inline_1k_zone == NULL)
		goto fail;

	door_call_inline_4k_zone = uma_zcreate("door_call_4k",
	    sizeof(struct door_call) + DOOR_CALL_INLINE_4K_CAP, NULL, NULL,
	    door_call_zone_init, door_call_zone_fini, UMA_ALIGN_PTR, 0);
	if (door_call_inline_4k_zone == NULL)
		goto fail;

	door_call_inline_8k_zone = uma_zcreate("door_call_8k",
	    sizeof(struct door_call) + DOOR_CALL_INLINE_8K_CAP, NULL, NULL,
	    door_call_zone_init, door_call_zone_fini, UMA_ALIGN_PTR, 0);
	if (door_call_inline_8k_zone == NULL)
		goto fail;

	return (0);

fail:
	if (door_call_inline_8k_zone != NULL) {
		uma_zdestroy(door_call_inline_8k_zone);
		door_call_inline_8k_zone = NULL;
	}
	if (door_call_inline_4k_zone != NULL) {
		uma_zdestroy(door_call_inline_4k_zone);
		door_call_inline_4k_zone = NULL;
	}
	if (door_call_inline_1k_zone != NULL) {
		uma_zdestroy(door_call_inline_1k_zone);
		door_call_inline_1k_zone = NULL;
	}
	if (door_call_inline_256_zone != NULL) {
		uma_zdestroy(door_call_inline_256_zone);
		door_call_inline_256_zone = NULL;
	}
	if (door_call_zone != NULL) {
		uma_zdestroy(door_call_zone);
		door_call_zone = NULL;
	}
	mtx_destroy(&door_binding_registry_lock);
	return (ENOMEM);
}

void
door_rpc_cache_fini(void)
{
	KASSERT(atomic_load_acq_int(&door_call_live) == 0,
	    ("door RPC cache fini with %u live calls",
		atomic_load_acq_int(&door_call_live)));

	mtx_lock(&door_binding_registry_lock);
	KASSERT(LIST_EMPTY(&door_binding_registry),
	    ("door RPC cache fini with live server bindings"));
	mtx_unlock(&door_binding_registry_lock);

	if (door_call_inline_8k_zone != NULL) {
		uma_zdestroy(door_call_inline_8k_zone);
		door_call_inline_8k_zone = NULL;
	}
	if (door_call_inline_4k_zone != NULL) {
		uma_zdestroy(door_call_inline_4k_zone);
		door_call_inline_4k_zone = NULL;
	}
	if (door_call_inline_1k_zone != NULL) {
		uma_zdestroy(door_call_inline_1k_zone);
		door_call_inline_1k_zone = NULL;
	}
	if (door_call_inline_256_zone != NULL) {
		uma_zdestroy(door_call_inline_256_zone);
		door_call_inline_256_zone = NULL;
	}
	if (door_call_zone != NULL) {
		uma_zdestroy(door_call_zone);
		door_call_zone = NULL;
	}
	mtx_destroy(&door_binding_registry_lock);
}

bool
door_rpc_calls_busy(void)
{
	return (atomic_load_acq_int(&door_call_live) != 0 ||
        atomic_load_acq_int(&door_backup_queue_live) != 0);
}

bool
door_rpc_bindings_busy(void)
{
	bool busy;

	mtx_lock(&door_binding_registry_lock);
	busy = !LIST_EMPTY(&door_binding_registry);
	mtx_unlock(&door_binding_registry_lock);
	return (busy);
}

static struct door_call *
door_call_alloc_fixed(void)
{
	struct door_call *call;

	call = uma_zalloc(door_call_zone, M_WAITOK);
	door_call_reset(call);
	call->dc_alloc_class = DOOR_CALL_ALLOC_FIXED;
	door_call_allocated(call);
	return (call);
}

static void door_fd_bundle_drop(struct door_fd_bundle *, struct thread *);

static struct door_call *
door_call_alloc_inline(
    size_t request_size, uint8_t **storage, size_t *storage_capacity)
{
	struct door_call *call;
	uma_zone_t zone;
	size_t capacity;
	uint8_t alloc_class;

	KASSERT(request_size != 0 && request_size < DOOR_REQUEST_PAGE_THRESHOLD,
	    ("invalid inline door request size"));

	if (request_size <= DOOR_CALL_INLINE_256_CAP) {
		zone = door_call_inline_256_zone;
		capacity = DOOR_CALL_INLINE_256_CAP;
		alloc_class = DOOR_CALL_ALLOC_INLINE_256;
	} else if (request_size <= DOOR_CALL_INLINE_1K_CAP) {
		zone = door_call_inline_1k_zone;
		capacity = DOOR_CALL_INLINE_1K_CAP;
		alloc_class = DOOR_CALL_ALLOC_INLINE_1K;
	} else if (request_size <= DOOR_CALL_INLINE_4K_CAP) {
		zone = door_call_inline_4k_zone;
		capacity = DOOR_CALL_INLINE_4K_CAP;
		alloc_class = DOOR_CALL_ALLOC_INLINE_4K;
	} else {
		zone = door_call_inline_8k_zone;
		capacity = DOOR_CALL_INLINE_8K_CAP;
		alloc_class = DOOR_CALL_ALLOC_INLINE_8K;
	}

	call = uma_zalloc(zone, M_WAITOK);
	door_call_reset(call);
	call->dc_alloc_class = alloc_class;
	door_call_allocated(call);
	*storage = (uint8_t *)(call + 1);
	*storage_capacity = capacity;

	return (call);
}

/*
 * Queue membership and ID membership change under the same d_lock. The index
 * owns no reference: its lifetime is exactly the union of d_pending, d_active
 * and d_async_replies, plus provisional async-consume admission protected by
 * the submitter local reference and a reserved request slot. Provisional IDs
 * are removed before publication or abort. Queue-to-queue transitions may unlink/relink while the
 * mutex remains held. Generated IDs retain their existing collision semantics;
 * caller-supplied IDs reject any matching entry in the bucket.
 */
static __inline u_int
door_call_id_bucket(uint64_t id)
{

	/* Mix both halves: sequential IDs and context-prefixed IDs share buckets. */
	id ^= id >> 30;
	id *= 0xbf58476d1ce4e5b9ULL;
	id ^= id >> 27;
	id *= 0x94d049bb133111ebULL;
	id ^= id >> 31;
	return ((u_int)id & (DOOR_CALL_ID_BUCKETS - 1));
}

void
door_call_id_insert_locked(struct door *door, struct door_call *call)
{

	mtx_assert(&door->d_lock, MA_OWNED);
	KASSERT(call->dc_id_owner == NULL, ("indexing an indexed Door call"));
	LIST_INSERT_HEAD(&door->d_call_ids[door_call_id_bucket(call->dc_id)],
	    call, dc_id_link);
	call->dc_id_owner = door;
}

void
door_call_id_remove_locked(struct door *door, struct door_call *call)
{

	mtx_assert(&door->d_lock, MA_OWNED);
	KASSERT(call->dc_id_owner == door, ("Door call ID index owner mismatch"));
	LIST_REMOVE(call, dc_id_link);
	call->dc_id_owner = NULL;
}

/* Private reply capability. Only one terminal publisher may claim it.
 * Async roots retain their original completion/ID anchor, not relay history. */
struct door_forward_reply {
	struct mtx dr_lock;
	struct cv dr_cv;
	u_int dr_refs;
    struct selinfo dr_sel;
    struct knlist dr_knlist;
    struct door *dr_watch_target; /* held; release-published once under dr_lock */
    LIST_ENTRY(door_forward_reply) dr_watch_link;
    bool dr_watch_linked; /* protected by target d_lock */
    bool dr_receiver_lost; /* protected by dr_lock */
	bool dr_done;
	bool dr_publishing; /* committed FD send, source close precedes visibility */
	bool dr_ool_busy; /* exclusive consume preparation; cancellation may win */
	bool dr_accept_desc;
	u_int dr_desc_max;
	struct door_fd_bundle dr_fds;
	/* Immutable source pin; origin ownership is consumed under dr_lock. */
	struct door *dr_async_source;
    /* Immutable graph anchors, set before a reply FD can be exported. */
    struct door *dr_resource_source, *dr_resource_target;
	struct door_call *dr_async_origin;
	/* Protected by dr_lock. The client clears these before leaving CALL. */
	struct thread *dr_client;
	struct thread *dr_peer;
	const void *dr_wchan;
	struct cv *dr_legacy_cv;
	int dr_error;
	uint8_t *dr_data;
	size_t dr_size;
	size_t dr_min;
	size_t dr_max;
};

static struct door_forward_reply *
door_forward_reply_alloc(void)
{
	struct door_forward_reply *reply;

	reply = malloc(sizeof(*reply), M_DOORFS, M_WAITOK | M_ZERO);
	mtx_init(&reply->dr_lock, "door reply", NULL, MTX_DEF);
	cv_init(&reply->dr_cv, "door reply");
	knlist_init_mtx(&reply->dr_knlist, &reply->dr_lock);
	refcount_init(&reply->dr_refs, 1);
	return (reply);
}

static void
door_forward_reply_drop(struct door_forward_reply *reply)
{
	if (!refcount_release(&reply->dr_refs))
		return;
	if (reply->dr_data != NULL)
		free(reply->dr_data, M_DOORFS);
	door_fd_bundle_drop(&reply->dr_fds, curthread);
	KASSERT(reply->dr_async_origin == NULL,
	    ("destroying uncompleted async forward root"));
	if (reply->dr_async_source != NULL)
		door_drop(reply->dr_async_source);
    if (reply->dr_resource_source != NULL)
        door_drop(reply->dr_resource_source);
    if (reply->dr_resource_target != NULL)
        door_drop(reply->dr_resource_target);
    KASSERT(!reply->dr_watch_linked, ("destroying registered reply watcher"));
    if (reply->dr_watch_target != NULL)
        door_drop(reply->dr_watch_target);
    seldrain(&reply->dr_sel);
    knlist_destroy(&reply->dr_knlist);
	cv_destroy(&reply->dr_cv);
	mtx_destroy(&reply->dr_lock);
	free(reply, M_DOORFS);
}


/* Source and call are pinned by the caller. The two anchors never change,
 * including after async origin ownership is consumed or a relay exits. */
static void
door_reply_resource_bind_locked(struct door_forward_reply *reply,
    struct door *source, struct door_call *call)
{
    mtx_assert(&reply->dr_lock, MA_OWNED);
    if (reply->dr_resource_source != NULL)
        return;
    door_hold(source);
    reply->dr_resource_source = source;
    if (call->dc_async && call->dc_async_target != NULL) {
        door_hold(call->dc_async_target);
        reply->dr_resource_target = call->dc_async_target;
    }
}

/* No endpoint locks are acquired. The bundle owns every successful group,
 * including a partial multi-holder prepare that its caller must roll back. */
static int
door_reply_resource_guard_locked(struct door_forward_reply *reply,
    struct door_fd_bundle *fds, struct door_cap_array_txn *txn)
{
    struct door *holders[2] = {
        reply->dr_resource_source, reply->dr_resource_target
    };
    int error = 0;

    mtx_assert(&reply->dr_lock, MA_OWNED);
    for (uint32_t i = 0; i < nitems(holders) && error == 0; i++) {
        if (holders[i] == NULL)
            continue;
        if (txn != NULL)
            error = door_cap_array_guard_prepare(txn, holders[i],
                &fds->df_receive_guard);
        else
            error = door_receive_guard_prepare(holders[i], fds->df_files,
                fds->df_count, &fds->df_receive_guard);
    }
    if (error == 0)
        error = door_gc_reply_prepare(reply->dr_resource_target != NULL ?
            reply->dr_resource_target : reply->dr_resource_source, fds);
    return (error);
}

static int
door_bound_resource_guard_locked(struct door *source, struct door_call *call,
    struct door_fd_bundle *fds)
{
    int error;

    mtx_assert(&source->d_lock, MA_OWNED);
    if (call->dc_forward_reply != NULL) {
        mtx_lock(&call->dc_forward_reply->dr_lock);
        error = door_reply_resource_guard_locked(call->dc_forward_reply,
            fds, NULL);
        mtx_unlock(&call->dc_forward_reply->dr_lock);
        return (error);
    }
    error = door_receive_guard_prepare(source, fds->df_files, fds->df_count,
        &fds->df_receive_guard);
    if (error == 0 && call->dc_async && call->dc_async_target != NULL)
        error = door_receive_guard_prepare(call->dc_async_target, fds->df_files,
            fds->df_count, &fds->df_receive_guard);
    if (error == 0)
        error = door_gc_reply_prepare(call->dc_async && call->dc_async_target != NULL ?
            call->dc_async_target : source, fds);
    return (error);
}

static void door_reply_receiver_lost(struct door_forward_reply *, int);

/* No source lock is held. Registration and unlink both order target -> reply.
 * List ownership pins the reply until completion or target revoke unlinks it. */
static void
door_reply_watch_finish(struct door_forward_reply *reply)
{
    struct door *target;
    bool drop;
    /* Unwatched replies pay no additional mutex acquisition. A terminal
     * winner prevents any later registration from publishing a target. */
    target = (struct door *)atomic_load_acq_ptr(
        (volatile uintptr_t *)&reply->dr_watch_target);
    if (target == NULL)
        return;
    drop = false;
    mtx_lock(&target->d_lock);
    mtx_lock(&reply->dr_lock);
    if (reply->dr_done && reply->dr_watch_linked) {
        LIST_REMOVE(reply, dr_watch_link);
        reply->dr_watch_linked = false;
        drop = true;
    }
    mtx_unlock(&reply->dr_lock);
    mtx_unlock(&target->d_lock);
    if (drop)
        door_forward_reply_drop(reply);
}

static void
door_reply_watch_register(struct door_forward_reply *reply)
{
    struct door *target;
    bool lost;
    mtx_lock(&reply->dr_lock);
    target = reply->dr_watch_target;
    if (!reply->dr_done && target == NULL && reply->dr_async_origin != NULL) {
        target = reply->dr_async_origin->dc_async_target;
        door_hold(target);
        atomic_store_rel_ptr((volatile uintptr_t *)&reply->dr_watch_target,
            (uintptr_t)target);
    }
    mtx_unlock(&reply->dr_lock);
    if (target == NULL)
        return;
    mtx_lock(&target->d_lock);
    mtx_lock(&reply->dr_lock);
    lost = target->d_revoked || target->d_orphaning;
    if (!lost && !reply->dr_done && !reply->dr_watch_linked) {
        refcount_acquire(&reply->dr_refs);
        LIST_INSERT_HEAD(&target->d_reply_watches, reply, dr_watch_link);
        reply->dr_watch_linked = true;
    }
    mtx_unlock(&reply->dr_lock);
    mtx_unlock(&target->d_lock);
    if (lost)
        door_reply_receiver_lost(reply, ECONNRESET);
}

void
door_reply_watch_revoke(struct door *target)
{
    struct door_forward_reply *reply;
    for (;;) {
        mtx_lock(&target->d_lock);
        reply = LIST_FIRST(&target->d_reply_watches);
        if (reply != NULL) {
            LIST_REMOVE(reply, dr_watch_link);
            reply->dr_watch_linked = false;
        }
        mtx_unlock(&target->d_lock);
        if (reply == NULL)
            break;
        door_reply_receiver_lost(reply, ECONNRESET);
        door_forward_reply_drop(reply); /* former list ownership */
    }
}

static void
door_reply_notify_locked(struct door_forward_reply *reply)
{
    mtx_assert(&reply->dr_lock, MA_OWNED);
    if (reply->dr_done && !reply->dr_publishing) {
        selwakeup(&reply->dr_sel);
        KNOTE_LOCKED(&reply->dr_knlist, 0);
    }
}

static int door_shuttle_wait_mtx_locked(struct mtx *, struct thread *,
    struct thread *, const void *, int, struct door_server_binding *, bool *);

/* dr_lock pins the registered client until it clears this registration.
 * A direct reservation is permitted only when the caller immediately switches
 * after dropping dr_lock. Lifecycle/cancel callers always use async wake. */
static bool
door_forward_reply_wake_locked(struct door_forward_reply *reply, bool direct)
{
	enum sched_shuttle_result result;
	bool reserved;

	mtx_assert(&reply->dr_lock, MA_OWNED);
    door_reply_notify_locked(reply);
	reserved = false;
	if (reply->dr_client != NULL) {
		result = SCHED_SHUTTLE_FALLBACK;
		if (direct && reply->dr_peer == curthread)
			result = sched_shuttle_resume_to(reply->dr_client,
			    curthread, DOOR_SHUTTLE_F_REPLY);
		reserved = result == SCHED_SHUTTLE_OK;
		if (result != SCHED_SHUTTLE_OK && result != SCHED_SHUTTLE_RETRY)
			(void)sched_shuttle_resume(reply->dr_client,
			    DOOR_SHUTTLE_F_REPLY | DOOR_SHUTTLE_F_ASYNC_WAKE);
		/* If the initial wait used CV fallback it was already enqueued
		 * before forward obtained its endpoint mutex. No later initial
		 * CV wait can start: it rechecks dc_forward_detached first. */
		if (reply->dr_legacy_cv != NULL)
			cv_broadcast(reply->dr_legacy_cv);
	}
	cv_broadcast(&reply->dr_cv);
	return (reserved);
}

static void
door_forward_reply_retarget_locked(struct door_forward_reply *reply,
    struct thread *peer)
{
	mtx_assert(&reply->dr_lock, MA_OWNED);
	if (reply->dr_client != NULL && !reply->dr_done)
		(void)sched_shuttle_retarget(reply->dr_client, reply->dr_peer,
		    peer, reply->dr_wchan);
	reply->dr_peer = peer;
}

/* Caller may hold its original endpoint lock; completion never takes it. */
static int
door_forward_reply_cancel(struct door_forward_reply *reply, int error)
{
	int result;

	mtx_lock(&reply->dr_lock);
	result = EALREADY;
	if (!reply->dr_done) {
		reply->dr_done = true;
		reply->dr_receiver_lost = true;
		reply->dr_error = error;
		(void)door_forward_reply_wake_locked(reply, false);
		result = 0;
	}
	mtx_unlock(&reply->dr_lock);
	return (result);
}

/* Enter/leave with the original endpoint mutex held. Backend publication
 * uses only dr_lock; this original endpoint is merely the CALL/ID anchor. */
static void
door_forward_reply_wait_locked(struct door *door, struct door_call *call,
    bool interruptible)
{
	struct door_forward_reply *reply;
	uint8_t *data;
	struct door_fd_bundle fds;
	size_t size;
	int error, flags;
	bool used;

	mtx_assert(&door->d_lock, MA_OWNED);
	reply = call->dc_forward_reply;
	mtx_unlock(&door->d_lock);
	mtx_lock(&reply->dr_lock);
	flags = DOOR_SHUTTLE_F_REPLY;
	if (interruptible)
		flags |= DOOR_SHUTTLE_F_INTERRUPTIBLE;
	while (!reply->dr_done || reply->dr_publishing) {
		if (reply->dr_publishing) {
			cv_wait(&reply->dr_cv, &reply->dr_lock);
			continue;
		}
		reply->dr_wchan = &reply->dr_cv;
		error = door_shuttle_wait_mtx_locked(&reply->dr_lock,
		    curthread, reply->dr_peer, reply->dr_wchan, flags, NULL, &used);
		if (!used && error == EOPNOTSUPP) {
			if (interruptible)
				error = cv_wait_sig(&reply->dr_cv, &reply->dr_lock);
			else {
				cv_wait(&reply->dr_cv, &reply->dr_lock);
				error = 0;
			}
		}
		if (error != 0 && !reply->dr_done) {
			reply->dr_done = true;
			reply->dr_error = EINTR;
			reply->dr_receiver_lost = true;
			door_reply_notify_locked(reply);
		}
	}
	/* Publication and owner transfer can no longer dereference this thread
	 * or the original CALL's CV after this interlocked unregister. */
	reply->dr_client = NULL;
	reply->dr_peer = NULL;
	reply->dr_wchan = NULL;
	reply->dr_legacy_cv = NULL;
	error = reply->dr_error;
	fds = reply->dr_fds;
	bzero(&reply->dr_fds, sizeof(reply->dr_fds));
	data = reply->dr_data;
	size = reply->dr_size;
	reply->dr_data = NULL;
	reply->dr_size = 0;
	mtx_unlock(&reply->dr_lock);
	mtx_lock(&door->d_lock);

	TAILQ_REMOVE(&door->d_active, call, dc_link);
	door_call_id_remove_locked(door, call);
	door->d_active_count--;
	call->dc_state = DOOR_CALL_DONE;
	call->dc_error = error;
	call->dc_reply_fds = fds;
	call->dc_reply_admitted = fds.df_count != 0;
	call->dc_reply.dx_buffer = data;
	call->dc_reply.dx_size = size;
	call->dc_reply.dx_mode = data == NULL ? DOOR_XFER_NONE : DOOR_XFER_BUFFER;
	call->dc_reply.dx_buffer_owned = data != NULL;
}

static void door_call_drop(struct door_call *);
static void door_forward_finish(struct door_call *);
static bool door_forward_publish(struct door_call *, bool);

static void
door_async_notification_drop(struct door_call *event)
{
	struct door_call *origin;
	struct door *source;

	origin = event->dc_async_origin;
	if (origin == NULL)
		return;

	source = origin->dc_async_source;
	/* Destruction runs without either endpoint's lock. */
	mtx_lock(&source->d_lock);
    if (origin->dc_reply_admitted) {
        origin->dc_reply_notification_gone = true;
        if (!origin->dc_async_receiving && origin->dc_id_owner == source) {
            TAILQ_REMOVE(&source->d_async_replies, origin, dc_async_reply_link);
            door_call_id_remove_locked(source, origin);
        }
    }
	if (!origin->dc_reply_install_done && !origin->dc_async_receiving) {
		origin->dc_reply_install_error = ECANCELED;
		origin->dc_reply_install_done = true;
		cv_broadcast(&origin->dc_cv);
	}
	mtx_unlock(&source->d_lock);
	door_call_drop(origin);
}


static void
door_call_local_drop(struct door_call *call)
{
	door_call_drop(call);
}

static void
door_call_detached_drop_locked(struct door *door, struct door_call *call)
{
	mtx_assert(&door->d_lock, MA_OWNED);
	/* Client release can race: atomically drop only a non-final reference
	 * under d_lock. Final SHM/fd destruction may reacquire this mutex. */
	if (refcount_release_if_not_last(&call->dc_refs))
		return;
	mtx_unlock(&door->d_lock);
	door_call_drop(call);
	mtx_lock(&door->d_lock);
}

static void
door_call_hold(struct door_call *call)
{
	refcount_acquire(&call->dc_refs);
}

static void
door_call_drop(struct door_call *call)
{
	if (!refcount_release(&call->dc_refs))
		return;
	KASSERT(call->dc_id_owner == NULL,
	    ("destroying an indexed Door call"));
	KASSERT(!call->dc_async_reserved,
	    ("destroying async call with reserved completion slot"));
	door_async_notification_drop(call);
	if (call->dc_forward_reply != NULL)
		door_forward_reply_drop(call->dc_forward_reply);
	if (call->dc_async_source != NULL)
		door_drop(call->dc_async_source);
	if (call->dc_async_target != NULL)
		door_drop(call->dc_async_target);
	if (call->dc_async_result != NULL)
		free(call->dc_async_result, M_DOORFS);
	if (call->dc_request.dx_mode != DOOR_XFER_NONE)
		door_xfer_destroy(&call->dc_request);
	if (call->dc_reply.dx_mode != DOOR_XFER_NONE)
		door_xfer_destroy(&call->dc_reply);
	if (call->dc_shm_region != NULL) {
		door_shm_region_drop(call->dc_shm_region);
		call->dc_shm_region = NULL;
	}
	if (call->dc_request_fds.df_files != NULL)
		door_fd_bundle_drop(&call->dc_request_fds, curthread);
	if (call->dc_reply_fds.df_files != NULL)
		door_fd_bundle_drop(&call->dc_reply_fds, curthread);
	if (call->dc_cred != NULL) {
		crfree(call->dc_cred);
	}
	KASSERT(!call->dc_client_shuttle_armed,
	    ("destroying call with armed client shuttle"));

	/*
	 * From this point no code may dereference call after the class-specific
	 * free.  Decrement outstanding before releasing class-specific storage.
	 */
	door_call_freed(call);

	switch (call->dc_alloc_class) {
	case DOOR_CALL_ALLOC_FIXED:
		uma_zfree(door_call_zone, call);
		break;
	case DOOR_CALL_ALLOC_INLINE_256:
		uma_zfree(door_call_inline_256_zone, call);
		break;
	case DOOR_CALL_ALLOC_INLINE_1K:
		uma_zfree(door_call_inline_1k_zone, call);
		break;
	case DOOR_CALL_ALLOC_INLINE_4K:
		uma_zfree(door_call_inline_4k_zone, call);
		break;
	case DOOR_CALL_ALLOC_INLINE_8K:
		uma_zfree(door_call_inline_8k_zone, call);
		break;
	case DOOR_CALL_ALLOC_MALLOC:
		free(call, M_DOORFS);
		break;
	default:
		panic("door_call_drop: invalid allocation class %u",
		    call->dc_alloc_class);
	}
}

/*
 * Cancel scheduler wait intent before reusing the call. Private shuttle
 * waits bypass sleepqueues; CV is the fallback for unsupported waits.
 */
static void
door_call_shuttle_disarm_locked(struct door_call *call, struct thread *td)
{
	if (call->dc_client_shuttle_armed) {
		thread_lock(td);
		sched_shuttle_abort(td);
		thread_unlock(td);
		call->dc_client_shuttle_armed = false;
	}
}

/*
 * Private Door wait (the v6.2 hot path) bypasses CV/sleepqueue.
 * ULE and 4BSD publish PREPARED under d_lock, then park only after unlock:
 * a mutex owner must remain RUNNING for turnstile priority propagation.
 * Unsupported waits return EOPNOTSUPP for CV fallback. A pre-existing AST
 * returns neutrally without arming; the caller rechecks state and ASTs.
 */
static int
door_shuttle_wait_mtx_locked(struct mtx *lock, struct thread *td,
    struct thread *peer, const void *wchan, int flags,
    struct door_server_binding *dispatch_ds, bool *usedp)
{
	enum sched_shuttle_result sr;
	int error;

	mtx_assert(lock, MA_OWNED);
	*usedp = false;
#ifdef DOORFS_TEST
	if (door_test_cv_requested())
		return (EOPNOTSUPP);
#endif

	if ((flags & DOOR_SHUTTLE_F_INTERRUPTIBLE) != 0 &&
	    ((td->td_pflags & TDP_WAKEUP) != 0 || td_ast_pending(td, TDA_SIG) ||
		td_ast_pending(td, TDA_SUSPEND)))
		return (0);

	thread_lock(td);
	sr = sched_shuttle_sleep(td, peer, wchan, flags);
	thread_unlock(td);
	if (sr != SCHED_SHUTTLE_OK)
		return (EOPNOTSUPP);

	*usedp = true;

	/*
	 * Initial CALL dispatch is done while d_lock is still held, exactly like
	 * illumos shuttle_resume(..., &door_knob).  door_server_wake_locked()
	 * first attempts a same-CPU exact successor and then performs a normal
	 * scheduler wake for a remote/non-direct target.
	 */
	if (dispatch_ds != NULL)
		door_server_wake_locked(dispatch_ds);

	mtx_unlock(lock);
#ifdef DOORFS_TEST
	if ((flags & DOOR_SHUTTLE_F_IDLE_WAIT) == 0)
		door_test_gate(DOOR_TEST_PREPARK);
#endif

	/*
	 * sched_shuttle_sleep() only published a private PREPARED intent while
	 * d_lock was held.  The scheduler may turn it into SHUTTLE_WAIT only
	 * after this unlock.  This avoids exposing a non-running Door mutex owner
	 * to FreeBSD turnstile priority propagation on remote-CPU handoffs.
	 *
	 * A signal/suspend which becomes pending in this window does not need to
	 * manufacture a wakeup: abort the intent and let the existing Door
	 * post-wake AST code process it after d_lock is reacquired.
	 */
	if ((flags & DOOR_SHUTTLE_F_INTERRUPTIBLE) != 0 &&
	    (td_ast_pending(td, TDA_SIG) || td_ast_pending(td, TDA_SUSPEND))) {
		thread_lock(td);
		sched_shuttle_abort(td);
		thread_unlock(td);
		sr = SCHED_SHUTTLE_ABORTED;
	} else {
		thread_lock(td);
		sr = sched_shuttle_swtch(td, flags);
		if (sr != SCHED_SHUTTLE_OK)
			thread_unlock(td);
		KASSERT(sr == SCHED_SHUTTLE_OK || sr == SCHED_SHUTTLE_ABORTED,
		    ("Door private shuttle switch failed: %d", sr));
	}

	thread_lock(td);
	error =
	    ((flags & DOOR_SHUTTLE_F_INTERRUPTIBLE) != 0) ? td->td_intrval : 0;
	td->td_intrval = 0;
	td->td_flags &= ~TDF_SINTR;
	thread_unlock(td);

	mtx_lock(lock);
	return (error);
}

static int
door_shuttle_wait_locked(struct door *door, struct thread *td,
    struct thread *peer, const void *wchan, int flags,
    struct door_server_binding *dispatch_ds, bool *usedp)
{
	return (door_shuttle_wait_mtx_locked(&door->d_lock, td, peer, wchan,
	    flags, dispatch_ds, usedp));
}

static int
door_call_spin_client_locked(struct door *door, struct door_call *call,
    struct thread *peer, struct door_server_binding *dispatch_ds)
{
	u_int i, spins;
	int client_cpu, peer_cpu;

	mtx_assert(&door->d_lock, MA_OWNED);
	spins = door_client_spins;
	if (spins == 0 || peer == NULL || dispatch_ds == NULL)
		return (0);

	/*
	 * td_lastcpu is advisory here.  A migration can only turn this bounded
	 * optimization into a miss; the d_lock interlock below preserves the
	 * ordinary wait path.  Never spin deliberately when both partners are
	 * known to share a CPU, because the worker could not run.
	 */
	client_cpu = PCPU_GET(cpuid);
	peer_cpu = peer->td_lastcpu;
	if (peer_cpu == NOCPU || peer_cpu == client_cpu)
		return (0);

	door_server_wake_locked(dispatch_ds);
	mtx_unlock(&door->d_lock);
	for (i = 0; i < spins; i++) {
		if (atomic_load_acq_int(&call->dc_client_ready) != 0)
			break;
		cpu_spinwait();
	}
	mtx_lock(&door->d_lock);

	/* The assigned worker was already woken; the caller must not repeat it. */
	return (1);
}

static int
door_call_wait_client_locked(struct door *door, struct door_call *call,
    struct thread *td, bool interruptible,
    struct door_server_binding *dispatch_ds)
{
	struct thread *peer;
	int flags, error;
	bool used;

	flags = DOOR_SHUTTLE_F_REPLY;
	if (interruptible)
		flags |= DOOR_SHUTTLE_F_INTERRUPTIBLE;

	peer = NULL;
	if (call->dc_server_td != NULL && call->dc_server_td != td)
		peer = call->dc_server_td;
	if (door_call_spin_client_locked(door, call, peer, dispatch_ds)) {
		dispatch_ds = NULL;
		if (atomic_load_acq_int(&call->dc_client_ready) != 0)
			return (0);
	}

	if (call->dc_forward_detached)
		return (0);

	/*
	 * Arm client wakeup independently of whether a concrete server is
	 * already known.  A pending caller with peer == NULL is still a private
	 * shuttle waiter and revoke/cancel must wake it through scheduler state,
	 * not merely broadcast dc_cv.
	 */
	call->dc_client_shuttle_armed = true;

	error = door_shuttle_wait_locked(
	    door, td, peer, &call->dc_cv, flags, dispatch_ds, &used);
	if (used) {
		call->dc_client_shuttle_armed = false;
		return (error);
	}

	call->dc_client_shuttle_armed = false;
	if (error != EOPNOTSUPP)
		return (error);

	/*
	 * Only an unsupported private wait reaches the CV fallback.
	 * Neutral AST returns are handled by the caller's state/AST recheck.
	 */
	if (peer != NULL)
		call->dc_client_shuttle_armed = true;

	if (call->dc_client_shuttle_armed) {
		if (interruptible)
			error = cv_wait_sig_shuttle(&call->dc_cv, &door->d_lock,
			    peer,
			    dispatch_ds != NULL ? dispatch_ds->ds_td : NULL,
			    dispatch_ds != NULL ? &dispatch_ds->ds_cv : NULL,
			    flags);
		else {
			cv_wait_shuttle(&call->dc_cv, &door->d_lock, peer,
			    dispatch_ds != NULL ? dispatch_ds->ds_td : NULL,
			    dispatch_ds != NULL ? &dispatch_ds->ds_cv : NULL,
			    flags);
			error = 0;
		}
	} else if (interruptible) {
		error = cv_wait_sig(&call->dc_cv, &door->d_lock);
	} else {
		cv_wait(&call->dc_cv, &door->d_lock);
		error = 0;
	}

	door_call_shuttle_disarm_locked(call, td);
	return (error);
}

/*
 * Stop/ptrace is handled with resource-safe deferred suspension. Drop d_lock
 * for the suspend check, then recheck dc_state: completion may have raced it.
 * CALL enters with SIGDEFERSTOP_SILENT in door_syscall.c; this check does not
 * suspend the live kernel stack. A required unwind or interrupting signal
 * returns to the normal syscall/AST path with existing cancellation rules.
 */
static int
door_call_postwake_ast_locked(struct door *door, struct door_call *call,
    struct thread *td, bool interruptible)
{
	struct proc *p;
	int error;

	mtx_assert(&door->d_lock, MA_OWNED);

	if (!interruptible)
		return (0);

	if (call->dc_state == DOOR_CALL_DONE ||
	    call->dc_state == DOOR_CALL_CANCELLED ||
	    call->dc_state == DOOR_CALL_REVOKED)
		return (0);

	/*
	 * Do not suspend while owning RPC resources. return_instead=1 checks for
	 * required unwind; ordinary deferred stops are handled at the syscall boundary.
	 */
	if (td_ast_pending(td, TDA_SUSPEND)) {
		p = td->td_proc;

		mtx_unlock(&door->d_lock);
		PROC_LOCK(p);
		/*
		 * CALL syscall entry defers ordinary stops with TDF_SBDRY.  Use the
		 * resource-safe form: it never suspends or exits this kernel stack.
		 * SIGSTOP/ptrace therefore returns 0 while deferred; SINGLE_EXIT
		 * returns EINTR and forces a normal syscall unwind.
		 */
		error = thread_suspend_check(1);
		PROC_UNLOCK(p);
		mtx_lock(&door->d_lock);

		if (call->dc_state == DOOR_CALL_DONE ||
		    call->dc_state == DOOR_CALL_CANCELLED ||
		    call->dc_state == DOOR_CALL_REVOKED)
			return (0);
		if (error != 0)
			return (error);
	}

	/*
	 * A deferred stop need not have been consumed. Process remaining signal
	 * ASTs through the ordinary interruptible-call path after the state recheck.
	 */
	if (!td_ast_pending(td, TDA_SIG))
		return (0);

	mtx_unlock(&door->d_lock);
	error = sig_intr();
	mtx_lock(&door->d_lock);

	if (call->dc_state == DOOR_CALL_DONE ||
	    call->dc_state == DOOR_CALL_CANCELLED ||
	    call->dc_state == DOOR_CALL_REVOKED)
		return (0);

	return (error);
}

void
door_call_wake_client_locked(struct door_call *call, int flags)
{
	enum sched_shuttle_result result;
	struct thread *client;

	if (__predict_false(call->dc_oneway))
		return;
	if (call->dc_state == DOOR_CALL_DONE ||
	    call->dc_state == DOOR_CALL_CANCELLED ||
	    call->dc_state == DOOR_CALL_REVOKED)
		atomic_store_rel_int(&call->dc_client_ready, 1);

	client = call->dc_client_td;
	if (call->dc_client_shuttle_armed && client != NULL) {
		/*
		 * Only the assigned server owns a direct client continuation.  A
		 * cancel, revoke, process-exit, or other third-party wake returns to
		 * its own caller and therefore cannot consume a scheduler shuttle
		 * reservation.  Publish those clients through the ordinary runnable
		 * path instead.
		 */
		if (call->dc_server_td == curthread) {
			result =
			    sched_shuttle_resume_to(client, curthread, flags);
			if (result != SCHED_SHUTTLE_OK)
				result = sched_shuttle_resume(client, flags);
		} else {
			result = sched_shuttle_resume(
			    client, flags | DOOR_SHUTTLE_F_ASYNC_WAKE);
		}
		if (result == SCHED_SHUTTLE_OK || result == SCHED_SHUTTLE_RETRY)
			return;
		call->dc_client_shuttle_armed = false;
	}
	cv_broadcast(&call->dc_cv);
}

/*
 * Wake private ULE/4BSD waiters through sched_shuttle_resume(). Unsupported
 * or generic CV waits use cv_signal(); d_lock serializes assignment and wake.
 */
static void
door_server_wake_flags_locked(struct door_server_binding *ds, int flags)
{
	enum sched_shuttle_result result;

	result = sched_shuttle_resume_to(ds->ds_td, curthread, flags);

	if (result != SCHED_SHUTTLE_OK) {
		result = sched_shuttle_resume(ds->ds_td, flags);
	}
	if (result == SCHED_SHUTTLE_OK || result == SCHED_SHUTTLE_RETRY)
		return;
	cv_signal(&ds->ds_cv);
}

void
door_server_wake_locked(struct door_server_binding *ds)
{
	door_server_wake_flags_locked(ds, DOOR_SHUTTLE_F_DISPATCH);
}

/*
 * Wake a worker when the current thread will return instead of consuming a
 * direct-successor reservation with mi_switch_shuttle().  ONEWAY, UNREF and
 * revoke all have this asynchronous ownership model.
 */
void
door_server_wake_async_locked(struct door_server_binding *ds)
{
	door_server_wake_flags_locked(
	    ds, DOOR_SHUTTLE_F_DISPATCH | DOOR_SHUTTLE_F_ASYNC_WAKE);
}

/*
 * d_lock must be held.
 *
 * Normal Door servers spend most of their life with the same one/few workers
 * cycling through RETURN.  Remember an already-published idle worker so CALL
 * does not linearly scan d_servers on every RPC.  The list remains
 * authoritative; the hint never owns a reference.
 */
static struct door_server_binding *
door_idle_server_find_locked(struct door *door)
{
	struct door_server_binding *ds;

	mtx_assert(&door->d_lock, MA_OWNED);

    if (door->d_callback_paused) {
        return (NULL);
    }
	ds = door->d_idle_server_hint;
	if (__predict_true(ds != NULL && ds->ds_waiting && ds->ds_call == NULL &&
        ds->ds_receive_epoch == door->d_receive_epoch))
		return (ds);

	door->d_idle_server_hint = NULL;
	LIST_FOREACH(ds, &door->d_servers, ds_link)
	{
		if (ds->ds_waiting && ds->ds_call == NULL &&
        ds->ds_receive_epoch == door->d_receive_epoch) {
			door->d_idle_server_hint = ds;
			return (ds);
		}
	}
	return (NULL);
}

/* d_lock must be held. */
static void
door_server_set_waiting_locked(
    struct door *door, struct door_server_binding *ds, bool waiting)
{
	mtx_assert(&door->d_lock, MA_OWNED);

	ds->ds_waiting = waiting;
	if (waiting) {
		if (door->d_idle_server_hint == NULL)
			door->d_idle_server_hint = ds;
	} else if (door->d_idle_server_hint == ds) {
		/*
		 * Do not scan for a replacement here.  The next dispatch miss will
		 * find and cache another idle worker if one exists.
		 */
		door->d_idle_server_hint = NULL;
	}
}

bool
door_callback_transfer_idle_locked(struct door *door)
{
    struct door_server_binding *ds;
    mtx_assert(&door->d_lock, MA_OWNED);
    LIST_FOREACH(ds, &door->d_servers, ds_link)
        if (ds->ds_call != NULL)
            return (false);
    return (door_shm_transfer_idle_locked(door));
}

void
door_callback_notify_locked(struct door *door)
{
    struct door_server_binding *ds;
    mtx_assert(&door->d_lock, MA_OWNED);
    door_shm_receive_notify_locked(door);
    door->d_idle_server_hint = NULL;
    LIST_FOREACH(ds, &door->d_servers, ds_link)
        door_server_wake_async_locked(ds);
}

/* d_lock must be held; call must not be linked on either call queue. */
static void
door_call_activate_locked(
    struct door *door, struct door_call *call, struct door_server_binding *ds)
{
	door_gc_bundle_publish(call->dc_request_fds.df_gc);
	KASSERT(ds->ds_call == NULL, ("dispatching to busy server"));
	KASSERT(call->dc_state == DOOR_CALL_PENDING,
	    ("dispatching call in state %d", call->dc_state));

	door_server_set_waiting_locked(door, ds, false);
	if (call->dc_type == DOOR_CALL_RPC) {
		door_call_hold(call); /* server reference */
	}
	call->dc_state = DOOR_CALL_ACTIVE;
	TAILQ_INSERT_TAIL(&door->d_active, call, dc_link);
	door_call_id_insert_locked(door, call);
	door->d_active_count++;
	ds->ds_call = call;
	call->dc_server_td = ds->ds_td;
	if (call->dc_async && call->dc_forward_reply != NULL) {
		mtx_lock(&call->dc_forward_reply->dr_lock);
		door_forward_reply_retarget_locked(call->dc_forward_reply, ds->ds_td);
		mtx_unlock(&call->dc_forward_reply->dr_lock);
	}

	/*
	 * A pending ONEWAY call owns one asynchronous queue reference after the
	 * submitting thread returns.  Once a server owns the call, transfer that
	 * lifetime to the server reference.
	 */
	if (__predict_false(call->dc_oneway)) {
		door_call_drop(call);
	}
}

/*
 * Assign or queue only; waking is a separate step. A waiting RPC client
 * prepares its own wait before door_server_wake_locked() tries resume_to/resume.
 * Producers and UNREF have no reply waiter and use the async wake helper.
 */
static struct door_server_binding *
door_call_dispatch_locked(struct door *door, struct door_call *call)
{
	struct door_server_binding *ds;
	door_gc_bundle_publish(call->dc_request_fds.df_gc);

	ds = (door->d_completion_manual || door->d_receive_manual ||
        door->d_callback_paused) ? NULL :
	    door_idle_server_find_locked(door);
	if (ds != NULL) {
		door_call_activate_locked(door, call, ds);
		return (ds);
	}

	TAILQ_INSERT_TAIL(&door->d_pending, call, dc_link);
	door_call_id_insert_locked(door, call);
	door->d_pending_count++;
	if (door->d_completion_manual)
		KNOTE_LOCKED(&door->d_completion_knlist, 0);
	door_receiver_notify_locked(door);
	return (NULL);
}

void
door_unref_drop(struct door_call *call)
{
	KASSERT(call->dc_type == DOOR_CALL_UNREF,
	    ("dropping non-UNREF call as UNREF"));
	door_call_drop(call);
}

void
door_oneway_drop(struct door_call *call)
{
	KASSERT(call->dc_type == DOOR_CALL_RPC && call->dc_oneway,
	    ("dropping non-ONEWAY call as ONEWAY"));
	door_call_drop(call);
}

/*
 * One complete notification per read. A successful read retains the event
 * until the next read or revoke: its descriptor transaction must remain alive
 * while userspace collects descriptors. A failed/short read does not dequeue.
 * No two endpoint locks are held and uiomove never runs under d_lock.
 */
int
door_completion_read(struct door *door, struct uio *uio, struct thread *td)
{
	struct door_call *call, *previous;
	int error;

	/* The read's file reference pins door. Owner removal also holds d_lock. */
	mtx_lock(&door->d_lock);
	if (!door->d_completion_manual) {
		door_send_possible_notify_locked(door);
		mtx_unlock(&door->d_lock);
		return (EOPNOTSUPP);
	}
	if (!door->d_owner_linked || door->d_owner != td->td_proc ||
	    door->d_revoked || door->d_orphaning) {
		error = !door->d_owner_linked || door->d_owner != td->td_proc ?
		    EPERM : EBADF;
		door_send_possible_notify_locked(door);
		mtx_unlock(&door->d_lock);
		return (error);
	}
	if (door->d_completion_reading) {
		door_send_possible_notify_locked(door);
		mtx_unlock(&door->d_lock);
		return (EBUSY);
	}

	door->d_completion_reading = true;
	previous = door->d_completion_held;
	door->d_completion_held = NULL;
	if (previous != NULL) {
		door_send_possible_notify_locked(door);
		mtx_unlock(&door->d_lock);
		door_oneway_drop(previous);
		mtx_lock(&door->d_lock);
	}

	call = NULL;
	if (door->d_revoked || door->d_orphaning)
		error = EBADF;
	else if (TAILQ_EMPTY(&door->d_pending))
		error = EAGAIN;
	else {
		call = TAILQ_FIRST(&door->d_pending);
		if (call->dc_request.dx_size > INT_MAX || uio->uio_resid < 0 ||
		    (size_t)uio->uio_resid < call->dc_request.dx_size) {
			call = NULL;
			error = EMSGSIZE;
		} else {
			door_call_hold(call); /* Copyout survives concurrent revoke. */
			door_send_possible_notify_locked(door);
			mtx_unlock(&door->d_lock);
			error = uiomove(call->dc_request.dx_buffer,
			    (int)call->dc_request.dx_size, uio);
			mtx_lock(&door->d_lock);
			if (error == 0) {
				if (door->d_revoked || door->d_orphaning)
					error = EBADF;
				else {
					TAILQ_REMOVE(&door->d_pending, call, dc_link);
					door_call_id_remove_locked(door, call);
					door->d_pending_count--;
					door->d_completion_held = call; /* Queue ref transfers. */
					/* Rearm EV_CLEAR users when a budget leaves records. */
					if (door->d_pending_count != 0)
						KNOTE_LOCKED(&door->d_completion_knlist, 0);
				}
			}
		}
	}

	door->d_completion_reading = false;
	door_send_possible_notify_locked(door);
	mtx_unlock(&door->d_lock);
	if (call != NULL)
		door_call_drop(call); /* Copyout reference, not the retained event. */

	return (error);
}

/*
 * Drop an ONEWAY call whose lifetime is currently owned by an assigned server
 * binding.  Revoke uses this after detaching ds_call under d_lock.
 */
void
door_oneway_server_drop(struct door_call *call)
{
	KASSERT(call->dc_type == DOOR_CALL_RPC && call->dc_oneway,
	    ("dropping non-ONEWAY server call as ONEWAY"));
	door_call_drop(call);
}

void
door_unref_enqueue(struct door *door, uint64_t generation)
{
	struct door_server_binding *dispatch_ds;
	struct door_call *call;

	call = door_call_alloc_fixed();
	refcount_init(&call->dc_refs, 1);
	call->dc_type = DOOR_CALL_UNREF;
	call->dc_state = DOOR_CALL_PENDING;
	atomic_store_rel_int(&call->dc_request_ready, 1);
	call->dc_unref_generation = generation;

	mtx_lock(&door->d_lock);
	if (door->d_revoked) {
		mtx_unlock(&door->d_lock);
		door_call_drop(call);
		return;
	}
	call->dc_id = door->d_next_call_id++;
	if (door->d_next_call_id == 0)
		door->d_next_call_id = 1;
	dispatch_ds = door_call_dispatch_locked(door, call);
	if (dispatch_ds != NULL)
		door_server_wake_async_locked(dispatch_ds);
	mtx_unlock(&door->d_lock);
}

static int
door_capture_fd(struct thread *td, int fd, struct file **fpp,
    struct filecaps *fcaps)
{
	struct file *fp;
	int error;

	*fpp = NULL;
	if (fd < 0)
		return (0);
	error = fget_cap(td, fd, &cap_no_rights, NULL, &fp, fcaps);
	if (error != 0)
		return (error);
	if ((fp->f_ops->fo_flags & DFLAG_PASSABLE) == 0) {
		fdrop(fp, td);
		filecaps_free(fcaps);
		return (EOPNOTSUPP);
	}
	*fpp = fp;
	return (0);
}

/*
 * Remove fd from the current process only if it still names fp.  fdclose()
 * is specifically designed to handle a concurrent close/reuse race.
 */
static void
door_move_source_fd(struct thread *td, struct door *door __unused,
    struct door_call *call __unused, struct file *fp, int fd)
{
	if (fp != NULL && fd >= 0)
		fdclose(td, fp, fd);
}

static void
door_fd_bundle_drop(struct door_fd_bundle *bundle, struct thread *td)
{
	uint32_t i;
	door_gc_record_drop(bundle->df_gc);
	bundle->df_gc = NULL;
	door_receive_guard_drop(bundle->df_receive_guard);
	bundle->df_receive_guard = NULL;
	if (bundle->df_files != NULL) {
		for (i = 0; i < bundle->df_count; i++) {
			if (bundle->df_files[i] != NULL) {
				fdrop(bundle->df_files[i], td);
			}
		}
		free(bundle->df_files, M_DOORFS);
	}
	if (bundle->df_caps != NULL) {
		for (i = 0; i < bundle->df_count; i++)
			filecaps_free(&bundle->df_caps[i]);
		free(bundle->df_caps, M_DOORFS);
	}
	free(bundle->df_source_fds, M_DOORFS);
	free(bundle->df_flags, M_DOORFS);
	bzero(bundle, sizeof(*bundle));
}

static int
door_fd_bundle_capture(struct thread *td, uint64_t desc_ptr,
    uint32_t desc_count, int legacy_fd, struct door_fd_bundle *bundle)
{
	struct door_kdesc *descs;
	uint32_t i, count;
	int error;

	bzero(bundle, sizeof(*bundle));
	if (desc_count > DOOR_MAX_DESC)
		return (E2BIG);
	if (desc_count != 0 && desc_ptr == 0)
		return (EINVAL);
	if (desc_count != 0 && legacy_fd >= 0)
		return (EINVAL);
	count = desc_count != 0 ? desc_count : (legacy_fd >= 0 ? 1 : 0);
	if (count == 0)
		return (0);

	descs = mallocarray(count, sizeof(*descs), M_DOORFS, M_WAITOK | M_ZERO);
	if (desc_count != 0) {
		error = copyin((const void *)(uintptr_t)desc_ptr, descs,
		    count * sizeof(*descs));
		if (error != 0) {
			free(descs, M_DOORFS);
			return (error);
		}
	} else {
		descs[0].dd_fd = legacy_fd;
		descs[0].dd_flags = DOOR_DESC_F_MOVE;
	}

	bundle->df_files = mallocarray(
	    count, sizeof(*bundle->df_files), M_DOORFS, M_WAITOK | M_ZERO);
	bundle->df_caps = mallocarray(
	    count, sizeof(*bundle->df_caps), M_DOORFS, M_WAITOK | M_ZERO);
	bundle->df_source_fds = mallocarray(
	    count, sizeof(*bundle->df_source_fds), M_DOORFS, M_WAITOK | M_ZERO);
	bundle->df_flags = mallocarray(
	    count, sizeof(*bundle->df_flags), M_DOORFS, M_WAITOK | M_ZERO);
	bundle->df_count = count;
	for (i = 0; i < count; i++)
		filecaps_init(&bundle->df_caps[i]);
	for (i = 0; i < count; i++) {
		if (descs[i].dd_fd < 0 ||
		    (descs[i].dd_flags & ~DOOR_DESC_F_MOVE) != 0) {
			error = EINVAL;
			goto fail;
		}
		bundle->df_source_fds[i] = descs[i].dd_fd;
		bundle->df_flags[i] = descs[i].dd_flags;
		error = door_capture_fd(td, descs[i].dd_fd,
		    &bundle->df_files[i], &bundle->df_caps[i]);
		if (error != 0)
			goto fail;
	}
	free(descs, M_DOORFS);
	return (0);
fail:
	free(descs, M_DOORFS);
	door_fd_bundle_drop(bundle, td);
	return (error);
}

static int
door_fd_bundle_install_flags(struct thread *td, struct door_fd_bundle *bundle,
    uint64_t out_ptr, uint32_t capacity, int *legacy_out, int flags)
{
	struct door_kdesc *out;
	uint32_t i;
	int error;

	if (legacy_out != NULL)
		*legacy_out = -1;
	if (bundle->df_count == 0)
		return (0);
	if (bundle->df_count > capacity && out_ptr != 0)
		return (EMSGSIZE);
	if (out_ptr == 0 && bundle->df_count > 1)
		return (EMSGSIZE);

	out = mallocarray(
	    bundle->df_count, sizeof(*out), M_DOORFS, M_WAITOK | M_ZERO);
	for (i = 0; i < bundle->df_count; i++) {
		struct filecaps caps;

		filecaps_init(&caps);
		(void)filecaps_copy(&bundle->df_caps[i], &caps, true);
		error = finstall(td, bundle->df_files[i], &out[i].dd_fd, flags, &caps);
		filecaps_free(&caps);
		if (error != 0)
			goto rollback;
		/* MOVE is a sender-side transfer instruction, not receiver state. */
		out[i].dd_flags = 0;
	}
	if (out_ptr != 0) {
		error = copyout(out, (void *)(uintptr_t)out_ptr,
		    bundle->df_count * sizeof(*out));
		if (error != 0)
			goto rollback;
	}
	if (legacy_out != NULL)
		*legacy_out = out[0].dd_fd;
	free(out, M_DOORFS);
	return (0);
rollback:
	while (i-- != 0)
		fdclose(td, bundle->df_files[i], out[i].dd_fd);
	free(out, M_DOORFS);
	return (error);
}

static int
door_fd_bundle_install(struct thread *td, struct door_fd_bundle *bundle,
    uint64_t out_ptr, uint32_t capacity, int *legacy_out, int flags)
{
    return (door_fd_bundle_install_flags(td, bundle, out_ptr, capacity,
        legacy_out, flags));
}

static bool
door_fd_bundle_has_move(const struct door_fd_bundle *bundle)
{
	uint32_t i;

	for (i = 0; i < bundle->df_count; i++) {
		if ((bundle->df_flags[i] & DOOR_DESC_F_MOVE) != 0)
			return (true);
	}
	return (false);
}

static void
door_fd_bundle_move_sources(struct thread *td, struct door *door,
    struct door_call *call, struct door_fd_bundle *bundle)
{
	uint32_t i;

	for (i = 0; i < bundle->df_count; i++) {
		if ((bundle->df_flags[i] & DOOR_DESC_F_MOVE) == 0)
			continue;
		door_move_source_fd(td, door, call, bundle->df_files[i],
		    bundle->df_source_fds[i]);
	}
}

static void
door_server_binding_hold(struct door_server_binding *ds)
{
	refcount_acquire(&ds->ds_refs);
}

static void
door_server_binding_drop(struct door_server_binding *ds)
{
	struct door *door;

	if (!refcount_release(&ds->ds_refs))
		return;

	KASSERT(!ds->ds_linked, ("freeing linked door server binding"));
	KASSERT(!ds->ds_global_linked,
	    ("freeing globally linked door server binding"));
	KASSERT(ds->ds_call == NULL,
	    ("freeing door server binding with assigned call"));
	KASSERT(ds->ds_td == NULL || ds->ds_td->td_door_server != ds,
	    ("freeing published door server binding"));

	door = ds->ds_door;
	ds->ds_door = NULL;

	cv_destroy(&ds->ds_cv);
	door_reply_cache_drop(ds->ds_reply_cache);
	ds->ds_reply_cache = NULL;

	if (ds->ds_door_ref) {
		ds->ds_door_ref = false;
		door_drop(door);
	}
#ifdef DOORFS_TEST
	door_test_object_drop(DOOR_TEST_OBJ_BINDING);
#endif
	free(ds, M_DOORFS);
}

static struct door_server_binding *
door_server_find_locked(struct door *door, struct thread *td)
{
	struct door_server_binding *ds;

	mtx_assert(&door->d_lock, MA_OWNED);

	ds = td->td_door_server;
	if (__predict_true(ds != NULL && ds->ds_td == td &&
			   ds->ds_door == door && ds->ds_linked))
		return (ds);
	return (NULL);
}

int
door_server_bind_epoch(struct door *door, struct thread *td, uint64_t epoch)
{
	struct door_server_binding *ds;
	int error;

	if (door->d_completion_manual || door->d_receive_manual)
		return (EOPNOTSUPP);

	if (__predict_false(td->td_door_server != NULL))
		return (EBUSY);

	ds = malloc(sizeof(*ds), M_DOORFS, M_WAITOK | M_ZERO);
#ifdef DOORFS_TEST
	door_test_object_add(DOOR_TEST_OBJ_BINDING);
#endif
	ds->ds_reply_cache = door_reply_cache_alloc(DOOR_REPLY_PAGE_THRESHOLD);
	cv_init(&ds->ds_cv, "doorsrv");
	refcount_init(&ds->ds_refs, 1); /* structural binding reference */
	ds->ds_door = door;
	ds->ds_td = td;
	ds->ds_proc = td->td_proc;

	error = door_owner_lock(door, td->td_proc);
	if (error != 0) {
		cv_destroy(&ds->ds_cv);
		door_reply_cache_drop(ds->ds_reply_cache);
		ds->ds_reply_cache = NULL;
#ifdef DOORFS_TEST
		door_test_object_drop(DOOR_TEST_OBJ_BINDING);
#endif
		free(ds, M_DOORFS);
		return (error);
	}

    if (epoch != 0 && epoch != door->d_receive_epoch)
        error = ESTALE;
    else if (door->d_callback_needs_attach && !door->d_callback_configured)
        error = EBUSY;
    else if (door_server_find_locked(door, td) != NULL)
		error = EINVAL;
	else if (door->d_server_count >= door_max_servers_per_door)
		error = EAGAIN;
	else {
		/*
		 * A binding is a first-class reference to the door object.  The
		 * descriptor used to bind is only a lookup handle; closing
		 * or duplicating that descriptor does not affect the binding.
		 */
        ds->ds_receive_epoch = door->d_receive_epoch;
        if (door->d_callback_needs_attach && door->d_callback_pool_target == 0) {
            door->d_callback_needs_attach = false;
            door->d_callback_configured = false;
            door->d_callback_paused = false;
        }
		door_hold(door);
		ds->ds_door_ref = true;
		LIST_INSERT_HEAD(&door->d_servers, ds, ds_link);
		ds->ds_linked = true;
		door->d_server_count++;

		mtx_lock(&door_binding_registry_lock);
		LIST_INSERT_HEAD(&door_binding_registry, ds, ds_global_link);
		ds->ds_global_linked = true;
		mtx_unlock(&door_binding_registry_lock);

		/* Publish last: a non-NULL thread slot always names a live binding. */
		td->td_door_server = ds;

		ds = NULL;
	}
	mtx_unlock(&door->d_lock);

	if (ds != NULL) {
		cv_destroy(&ds->ds_cv);
		door_reply_cache_drop(ds->ds_reply_cache);
		ds->ds_reply_cache = NULL;
#ifdef DOORFS_TEST
		door_test_object_drop(DOOR_TEST_OBJ_BINDING);
#endif
		free(ds, M_DOORFS);
	}
	return (error);
}

int
door_callback_control(struct door *door, struct thread *td,
    struct door_ioc_callback_control *arg)
{
    struct door_server_binding *ds;
    uint32_t ready;
    int error;

    if (arg->dicb_version != DOOR_ABI_VERSION || arg->dicb_reserved != 0 ||
        arg->dicb_operation < DOOR_CALLBACK_QUERY ||
        arg->dicb_operation > DOOR_CALLBACK_ABORT_POOL)
        return (EINVAL);
    if (arg->dicb_operation == DOOR_CALLBACK_BIND) {
        if (arg->dicb_epoch == 0 || arg->dicb_cookie != 0 || arg->dicb_attributes != 0)
            return (EINVAL);
        return (door_server_bind_epoch(door, td, arg->dicb_epoch));
    }
    error = door_owner_lock(door, td->td_proc);
    if (error != 0)
        return (error);
    if (door->d_receive_manual || door->d_completion_manual)
        error = EOPNOTSUPP;
    else if (arg->dicb_operation == DOOR_CALLBACK_QUERY) {
        arg->dicb_epoch = door->d_receive_epoch;
        arg->dicb_cookie = door->d_cookie;
        arg->dicb_attributes = door->d_attributes;
    } else if (arg->dicb_epoch == 0)
        error = EINVAL;
    else if (arg->dicb_epoch != door->d_receive_epoch)
        error = ESTALE;
    else if (!door->d_callback_needs_attach || door->d_callback_offer != NULL)
        error = EALREADY;
    else if ((arg->dicb_operation == DOOR_CALLBACK_CONFIGURE ||
        arg->dicb_operation == DOOR_CALLBACK_CONFIGURE_POOL) &&
        !door_shm_transfer_ready_locked(door, td))
        error = EBUSY;
    else if (arg->dicb_operation == DOOR_CALLBACK_CONFIGURE) {
        if (arg->dicb_attributes != 0)
            error = EINVAL;
        else if ((door->d_attributes & DOOR_PRIVCREATE) != 0)
            error = EOPNOTSUPP;
        else {
            door->d_cookie = arg->dicb_cookie;
            door->d_callback_configured = true;
        }
    } else if (arg->dicb_operation == DOOR_CALLBACK_CONFIGURE_POOL) {
        if ((door->d_attributes & DOOR_PRIVCREATE) == 0)
            error = EOPNOTSUPP;
        else if (arg->dicb_attributes == 0 ||
            arg->dicb_attributes > door_max_servers_per_door)
            error = EINVAL;
        else if (door->d_callback_configured)
            error = EBUSY;
        else if (door->d_receive_epoch == UINT64_MAX)
            error = EOVERFLOW; /* reserve an epoch for startup rollback */
        else {
            door->d_cookie = arg->dicb_cookie;
            door->d_callback_pool_target = arg->dicb_attributes;
            door->d_callback_configured = true;
        }
    } else if (arg->dicb_cookie != 0 || arg->dicb_attributes != 0)
        error = EINVAL;
    else if (!door->d_callback_configured || door->d_callback_pool_target == 0)
        error = EINVAL;
    else if (arg->dicb_operation == DOOR_CALLBACK_ACTIVATE_POOL) {
        ready = 0;
        LIST_FOREACH(ds, &door->d_servers, ds_link) {
            if (ds->ds_receive_epoch == door->d_receive_epoch)
                ready++;
        }
        if (ready < door->d_callback_pool_target)
            error = EBUSY;
        else {
            door->d_callback_pool_target = 0;
            door->d_callback_configured = false;
            door->d_callback_needs_attach = false;
            door->d_callback_paused = false;
            door_callback_notify_locked(door);
        }
    } else {
        /* No staged worker has seen a request. Retire it on its own thread,
         * preserving both queue ownership and the ability to retry attach. */
        KASSERT(door->d_receive_epoch != UINT64_MAX, ("xattach rollback epoch"));
        door->d_receive_epoch++;
        door_shm_rebind_epoch_locked(door, door->d_receive_epoch - 1);
        door->d_callback_pool_target = 0;
        door->d_callback_configured = false;
        door->d_cookie = 0;
        door_callback_notify_locked(door);
    }
    mtx_unlock(&door->d_lock);
    return (error);
}

int
door_server_bind(struct door *door, struct thread *td)
{
    return (door_server_bind_epoch(door, td, 0));
}

/*
 * Remove a binding while d_lock is held.  The caller MUST drop the binding's
 * door reference after releasing d_lock.
 */
static bool
door_server_remove_locked(struct door *door, struct door_server_binding *ds)
{
	bool drop_ref;

	KASSERT(ds->ds_call == NULL, ("removing bound door server"));

	/*
	 * Removal is idempotent from the binding owner's point of view.  Owner
	 * process teardown only revokes/wakes; nevertheless this also makes
	 * RETURN robust against a second owner-side cleanup path.
	 */
	if (!ds->ds_linked)
		return (false);

	door_server_set_waiting_locked(door, ds, false);
	if (ds->ds_td != NULL && ds->ds_td->td_door_server == ds)
		ds->ds_td->td_door_server = NULL;
	LIST_REMOVE(ds, ds_link);
	ds->ds_linked = false;
	door->d_server_count--;

	/*
	 * Removal holds d_lock before the registry lock. No registry user acquires
	 * d_lock while holding that lock; thread cleanup pins the direct thread slot.
	 */
	mtx_lock(&door_binding_registry_lock);
	if (ds->ds_global_linked) {
		LIST_REMOVE(ds, ds_global_link);
		ds->ds_global_linked = false;
	}
	mtx_unlock(&door_binding_registry_lock);

	/*
	 * Return true when the structural binding reference must be dropped
	 * after d_lock is released.  The Door reference is released only when the
	 * final ds reference disappears, so a temporary thread-dtor lookup keeps
	 * both binding and Door alive.
	 */
	drop_ref = true;
	return (drop_ref);
}

static int
door_server_unbind(struct door *door, struct thread *td)
{
	struct door_server_binding *ds;
	bool drop_ref;
	int error;

	drop_ref = false;
	error = 0;
	mtx_lock(&door->d_lock);
	ds = door_server_find_locked(door, td);
	if (ds == NULL)
		error = EINVAL;
	else if (ds->ds_call != NULL)
		error = EBUSY;
	else
		drop_ref = door_server_remove_locked(door, ds);
	mtx_unlock(&door->d_lock);

	if (drop_ref)
		door_server_binding_drop(ds);
	return (error);
}

/*
 * Tear down the binding owned by td.  This is the synchronous counterpart
 * to thread_dtor cleanup and is used when libdoor observes pthread_exit() in
 * a server callback.  The active client is released immediately instead of
 * waiting for the kernel thread object to be reaped.
 */
static int
door_server_worker_exit(struct door *door, struct thread *td)
{
	struct door_async_batch batch;
	struct door_server_binding *ds;
	struct door_call *call;
	bool drop_ref;

	call = NULL;
	drop_ref = false;
	door_async_batch_init(&batch);

	mtx_lock(&door->d_lock);
	ds = door_server_find_locked(door, td);
	if (ds == NULL) {
		mtx_unlock(&door->d_lock);
		return (EINVAL);
	}

	call = ds->ds_call;
	if (call != NULL) {
		ds->ds_call = NULL;
		if (call->dc_state == DOOR_CALL_ACTIVE ||
		    call->dc_state == DOOR_CALL_CANCELLED) {
			TAILQ_REMOVE(&door->d_active, call, dc_link);
			door_call_id_remove_locked(door, call);
			door->d_active_count--;
		}
		if (call->dc_state == DOOR_CALL_ACTIVE) {
			call->dc_error = ECONNRESET;
			call->dc_state = DOOR_CALL_DONE;
			if (call->dc_async)
				door_async_schedule_locked(
				    door, call, ECONNRESET, NULL, 0, &batch);
			if (call->dc_type != DOOR_CALL_UNREF)
				door_call_wake_client_locked(
				    call, DOOR_SHUTTLE_F_REPLY);
		}
		call->dc_server_td = NULL;
	}

	drop_ref = door_server_remove_locked(door, ds);
	mtx_unlock(&door->d_lock);
	door_async_batch_flush(&batch);

	if (call != NULL) {
		door_call_drop(call);
	}
	if (drop_ref)
		door_server_binding_drop(ds);
	return (0);
}

int
door_server_unbind_bound(struct thread *td)
{
	struct door_server_binding *ds;

	ds = td->td_door_server;
	if (ds == NULL || ds->ds_td != td || ds->ds_door == NULL)
		return (EINVAL);
	return (door_server_unbind(ds->ds_door, td));
}

int
door_server_worker_exit_bound(struct thread *td)
{
	struct door_server_binding *ds;

	ds = td->td_door_server;
	if (ds == NULL || ds->ds_td != td || ds->ds_door == NULL)
		return (EINVAL);
	return (door_server_worker_exit(ds->ds_door, td));
}

int
door_return_bound_direct(struct door *door, struct thread *td,
    struct door_server_binding *ds, struct door_ioc_return_shm *ret,
    uint64_t *fast_result)
{
	/* A vfork child has a new thread and cannot inherit td_door_server. */
	return (door_return(door, &ret->dirs_return, td, &ret->dirs_shm,
	    &ret->dirs_shm_ptr, ds, true, fast_result));
}

static void
door_export_cred(struct door_call *call, struct door_kcred *out)
{
	struct ucred *cr;
	u_int i, n;

	bzero(out, sizeof(*out));
	cr = call->dc_cred;
	out->dc_euid = cr->cr_uid;
	out->dc_ruid = cr->cr_ruid;
	out->dc_suid = cr->cr_svuid;
	out->dc_egid = cr->cr_gid;
	out->dc_rgid = cr->cr_rgid;
	out->dc_sgid = cr->cr_svgid;
	out->dc_pid = call->dc_pid;
	out->dc_jid = cr->cr_prison->pr_id;
	n = MIN((u_int)cr->cr_ngroups, (u_int)DOOR_CRED_MAX_GROUPS);
	out->dc_ngroups = n;
	for (i = 0; i < n; i++)
		out->dc_groups[i] = cr->cr_groups[i];
}

int
door_server_cred(
    struct door *door, struct thread *td, struct door_ioc_cred *arg)
{
	struct door_server_binding *ds;
	struct door_call *call;
	int error;

	if (arg->dicr_version != DOOR_ABI_VERSION || arg->dicr_reserved != 0 ||
	    arg->dicr_call_id == 0)
		return (EINVAL);
	if ((door->d_attributes & DOOR_NO_CRED) != 0)
		return (ENOTSUP);

	error = 0;
	mtx_lock(&door->d_lock);
	ds = door_server_find_locked(door, td);
	if (ds == NULL || (call = ds->ds_call) == NULL ||
	    call->dc_id != arg->dicr_call_id ||
	    call->dc_type == DOOR_CALL_UNREF)
		error = EINVAL;
	else {
		door_export_cred(call, &arg->dicr_cred);
		arg->dicr_padding = 0;
	}
	mtx_unlock(&door->d_lock);
	return (error);
}

int
door_server_cred_bound(struct thread *td, struct door_ioc_cred *arg)
{
	struct door_server_binding *ds;

	ds = td->td_door_server;
	if (ds == NULL || ds->ds_td != td || ds->ds_door == NULL)
		return (EINVAL);
	return (door_server_cred(ds->ds_door, td, arg));
}

/* Caller-supplied IDs remain reserved through descriptor collection. */
static int
door_call_check_id_locked(struct door *door, uint64_t id)
{
	struct door_call *iter;

	mtx_assert(&door->d_lock, MA_OWNED);
	LIST_FOREACH(iter, &door->d_call_ids[door_call_id_bucket(id)],
	    dc_id_link) {
		if (iter->dc_id == id)
			return (EEXIST);
	}
	return (0);
}

static __inline int
door_call_assign_id_locked(struct door *door, struct door_call *call,
    uint64_t *idp, bool supplied)
{
 int error;
 if (supplied) {
  error = door_call_check_id_locked(door, *idp);
  if (error != 0)
   return (error);
  call->dc_id = *idp;
 } else {
  call->dc_id = door->d_next_call_id++;
  if (door->d_next_call_id == 0)
   door->d_next_call_id = 1;
  *idp = call->dc_id;
 }
 return (0);
}

/* Complete the original async ID under its own endpoint lock. The winner has
 * already detached dr_async_origin under dr_lock, which must not remain held
 * here. Keep dc_forward_detached as the root marker until final call release:
 * its completion is ordinary async, not another forwarded-child publication. */
static void
door_forward_async_complete_locked(struct door *source, struct door_call *origin,
    int status, uint8_t *data, size_t size, struct door_async_batch *batch)
{
	mtx_assert(&source->d_lock, MA_OWNED);
	KASSERT(origin->dc_async && origin->dc_forward_detached &&
	    origin->dc_state == DOOR_CALL_ACTIVE,
	    ("invalid async forward completion anchor"));
	TAILQ_REMOVE(&source->d_active, origin, dc_link);
	door_call_id_remove_locked(source, origin);
	source->d_active_count--;
	origin->dc_state = DOOR_CALL_DONE;
	origin->dc_error = status;
	door_async_schedule_locked(source, origin, status, data, size, batch);
	door_call_drop(origin); /* independent reply object's root ownership */
}

/* Cancel a call while d_lock is held. */
static int
door_cancel_call_locked(struct door *door, struct door_call *call, int error,
    struct door_async_batch *batch)
{
	struct door_forward_reply *reply;
	bool active;

	if (call->dc_forward_detached && call->dc_async) {
		reply = call->dc_forward_reply;
		mtx_lock(&reply->dr_lock);
		if (reply->dr_done) {
			mtx_unlock(&reply->dr_lock);
			return (EALREADY);
		}
		KASSERT(reply->dr_async_origin == call,
		    ("async forward cancellation anchor mismatch"));
		reply->dr_done = true;
		reply->dr_error = error;
		reply->dr_receiver_lost = true;
		(void)door_forward_reply_wake_locked(reply, false);
		reply->dr_async_origin = NULL;
		mtx_unlock(&reply->dr_lock);
		door_forward_async_complete_locked(door, call, error, NULL, 0, batch);
		return (0);
	}
	if (call->dc_forward_detached)
		return (door_forward_reply_cancel(call->dc_forward_reply, error));
	active = call->dc_state == DOOR_CALL_ACTIVE;
	switch (call->dc_state) {
	case DOOR_CALL_PENDING:
		TAILQ_REMOVE(&door->d_pending, call, dc_link);
		door_call_id_remove_locked(door, call);
		door->d_pending_count--;
		door_receiver_notify_locked(door);
		break;
	case DOOR_CALL_ACTIVE:
		break;
	case DOOR_CALL_DONE:
	case DOOR_CALL_CANCELLED:
	case DOOR_CALL_REVOKED:
		return (EALREADY);
	default:
		return (EINVAL);
	}
	call->dc_error = error;
	call->dc_state = DOOR_CALL_CANCELLED;
	if (call->dc_async)
		door_async_schedule_locked(door, call, error, NULL, 0, batch);
	if (active)
		cv_broadcast(&call->dc_cv);
	door_call_wake_client_locked(call, DOOR_SHUTTLE_F_REPLY);
	return (0);
}

int
door_cancel(struct door *door, struct door_ioc_cancel *arg, struct thread *td)
{
	struct door_async_batch batch;
	struct door_call *call;
	int error;

	if (arg->dican_version != DOOR_ABI_VERSION || arg->dican_call_id == 0)
		return (EINVAL);

	error = ESRCH;
	door_async_batch_init(&batch);
	mtx_lock(&door->d_lock);
	if ((door->d_attributes & DOOR_NO_CANCEL) != 0) {
		mtx_unlock(&door->d_lock);
		return (ENOTSUP);
	}
	TAILQ_FOREACH(call, &door->d_pending, dc_link)
	{
		if (call->dc_id == arg->dican_call_id &&
		    call->dc_client == td->td_proc) {
			error = door_cancel_call_locked(door, call, ECANCELED, &batch);
			goto out;
		}
	}
	TAILQ_FOREACH(call, &door->d_active, dc_link)
	{
		if (call->dc_id == arg->dican_call_id &&
		    call->dc_client == td->td_proc) {
			error = door_cancel_call_locked(door, call, ECANCELED, &batch);
			goto out;
		}
	}
out:
	mtx_unlock(&door->d_lock);
	door_async_batch_flush(&batch);
	return (error);
}

int
door_async_cancel(struct door *door, struct door *target, uint64_t id)
{
	struct door_async_batch batch;
	struct door_call *call, *drop;
	int error;

	if (id == 0)
		return (EINVAL);
	drop = NULL;
	error = ESRCH;
	door_async_batch_init(&batch);
	mtx_lock(&door->d_lock);
	if ((door->d_attributes & DOOR_NO_CANCEL) != 0) {
		mtx_unlock(&door->d_lock);
		return (ENOTSUP);
	}
	TAILQ_FOREACH(call, &door->d_pending, dc_link) {
		if (call->dc_async && call->dc_id == id &&
		    call->dc_async_target == target) {
			error = door_cancel_call_locked(door, call, ECANCELED, &batch);
			if (error == 0)
				drop = call; /* queue reference */
			goto out;
		}
	}
	TAILQ_FOREACH(call, &door->d_active, dc_link) {
		if (call->dc_async && call->dc_id == id &&
		    call->dc_async_target == target) {
			error = door_cancel_call_locked(door, call, ECANCELED, &batch);
			goto out;
		}
	}
out:
	mtx_unlock(&door->d_lock);
	door_async_batch_flush(&batch);
	if (drop != NULL)
		door_call_drop(drop);
	return (error);
}

static uint32_t
door_input_desc_count(uint32_t desc_count, int legacy_fd)
{
	return (desc_count != 0 ? desc_count : (legacy_fd >= 0 ? 1 : 0));
}

/* d_lock must be held.  This mirrors illumos door_check_limits(). */
static int
door_check_limits_locked(
    struct door *door, size_t data_size, uint32_t desc_count)
{
	if (data_size < door->d_data_min || data_size > door->d_data_max)
		return (ENOBUFS);
	if (desc_count != 0 && (door->d_attributes & DOOR_REFUSE_DESC) != 0)
		return (ENOTSUP);
	if (desc_count > door->d_desc_max)
		return (ENFILE);
	return (0);
}

/* Request-only graph admission. Retain reservations until the private
 * bundle is dropped, including active/detached retention. This deliberately
 * favors safe conservative rejection over inferring recipient FD reachability. */
static int
door_request_limits_locked(struct door *door, struct door_call *call,
    size_t size, uint32_t count)
{
    int error = door_check_limits_locked(door, size, count);
    if (error == 0)
        error = door_gc_bundle_prepare(door, call);
    if (error == 0)
        error = door_receive_guard_prepare(door, call->dc_request_fds.df_files,
            call->dc_request_fds.df_count,
            &call->dc_request_fds.df_receive_guard);
    return (error);
}

/* A registration owns a prepared request and one ordinary request-capacity
 * reservation. The registry never acquires endpoint locks: endpoint -> registry
 * is the sole nesting order. Tasks remove entries before acquiring endpoints. */
struct door_backup_delivery {
    LIST_ENTRY(door_backup_delivery) link;
    struct task task;
    struct door *target;
    struct door_receive_backup *backup; /* pinned by call's token file */
    struct door_call *call;
    bool scheduled, cancelled;
};
static LIST_HEAD(, door_backup_delivery) door_backup_deliveries =
    LIST_HEAD_INITIALIZER(door_backup_deliveries);
static struct mtx door_backup_delivery_lock;
MTX_SYSINIT(door_backup_delivery_registry, &door_backup_delivery_lock,
    "door backup deliveries", MTX_DEF);

static void
door_backup_delivery_schedule_locked(struct door_backup_delivery *delivery, bool cancel)
{
    mtx_assert(&door_backup_delivery_lock, MA_OWNED);
    delivery->cancelled |= cancel;
    if (!delivery->scheduled) {
        delivery->scheduled = true;
        taskqueue_enqueue(taskqueue_thread, &delivery->task);
    }
}

void
door_backup_queue_source_locked(struct door *source, bool ready)
{
    struct door_backup_delivery *delivery;
    mtx_assert(&source->d_lock, MA_OWNED);
    mtx_lock(&door_backup_delivery_lock);
    LIST_FOREACH(delivery, &door_backup_deliveries, link)
        if (delivery->backup->door == source)
            door_backup_delivery_schedule_locked(delivery, !ready);
    mtx_unlock(&door_backup_delivery_lock);
}

void
door_backup_queue_target_dead(struct door *target)
{
    struct door_backup_delivery *delivery;
    mtx_lock(&door_backup_delivery_lock);
    LIST_FOREACH(delivery, &door_backup_deliveries, link)
        if (delivery->target == target)
            door_backup_delivery_schedule_locked(delivery, true);
    mtx_unlock(&door_backup_delivery_lock);
}

static void
door_backup_delivery_task(void *context, int pending __unused)
{
    struct door_backup_delivery *delivery = context;
    struct door_receive_backup *backup = delivery->backup;
    struct door *source = backup->door, *target = delivery->target;
    struct door *first = (uintptr_t)source < (uintptr_t)target ? source : target;
    struct door *second = first == source ? target : source;
    struct door_call *call = delivery->call;
    bool cancel;

    mtx_lock(&door_backup_delivery_lock);
    cancel = delivery->cancelled;
    LIST_REMOVE(delivery, link);
    mtx_unlock(&door_backup_delivery_lock);
    mtx_lock_flags(&first->d_lock, MTX_DUPOK);
    mtx_lock_flags(&second->d_lock, MTX_DUPOK);
    KASSERT(target->d_async_reserved != 0, ("backup request reservation underflow"));
    target->d_async_reserved--;
    if (!cancel && !source->d_revoked && !source->d_orphaning &&
        backup->armed && backup->state == DOOR_RECEIVE_BACKUP_READY &&
        source->d_receive_backup == backup && source->d_receive_epoch == backup->epoch &&
        !target->d_revoked && !target->d_orphaning &&
        door_check_limits_locked(target, sizeof(struct door_backup_message), 1) == 0) {
        struct door_backup_message *message = (void *)call->dc_request.dx_buffer;
        message->dbm_endpoint = source->d_uniquifier;
        message->dbm_epoch = backup->epoch;
        do {
            call->dc_id = target->d_next_call_id++;
            if (target->d_next_call_id == 0)
                target->d_next_call_id = 1;
        } while (door_call_check_id_locked(target, call->dc_id) != 0);
        door_call_hold(call); /* queue reference, independent of task */
        KASSERT(target->d_receive_manual, ("backup target changed kind"));
        (void)door_call_dispatch_locked(target, call);
    }
    door_send_possible_notify_locked(target);
    mtx_unlock(&second->d_lock);
    mtx_unlock(&first->d_lock);
    /* No file close, final reference drop, VM or allocation under locks. */
    door_call_local_drop(call);
    door_drop(target);
    free(delivery, M_DOORFS);
    atomic_subtract_int(&door_backup_queue_live, 1);
}

int
door_backup_queue_cancel_fd(struct thread *td, int fd)
{
    static const cap_rights_t rights = CAP_RIGHTS_INITIALIZER(CAP_WRITE);
    struct door_backup_delivery *delivery;
    struct file *fp;
    int error = fget(td, fd, &rights, &fp);
    if (error != 0)
        return (error);
    if (!door_receive_backup_is_file(fp)) {
        fdrop(fp, td);
        return (EINVAL);
    }
    error = EALREADY;
    mtx_lock(&door_backup_delivery_lock);
    LIST_FOREACH(delivery, &door_backup_deliveries, link)
        if (delivery->backup == fp->f_data && !delivery->cancelled) {
            door_backup_delivery_schedule_locked(delivery, true);
            error = 0;
            break;
        }
    mtx_unlock(&door_backup_delivery_lock);
    fdrop(fp, td);
    return (error);
}

int
door_backup_queue_create_fd(struct thread *td, int source_fd, int target_fd,
    uint64_t cookie, bool callback, int *result)
{
    static const cap_rights_t call_rights = CAP_RIGHTS_INITIALIZER(CAP_DOOR_CALL);
    struct file *destination, *token = NULL;
    struct door_backup_delivery *delivery;
    struct door_call *call;
    struct door_receive_backup *backup;
    struct door *source, *target;
    int error, fd;

    error = fget(td, target_fd, &call_rights, &destination);
    if (error != 0)
        return (error);
    if (!door_file_is_door(destination) || destination->f_data == NULL) {
        fdrop(destination, td);
        return (EINVAL);
    }
    target = destination->f_data;
    error = door_backup_queue_token_create_fd(td, source_fd, callback, &fd, &token);
    if (error != 0) {
        fdrop(destination, td);
        return (error);
    }
    backup = token->f_data;
    source = backup->door;
    call = door_call_alloc_fixed();
    refcount_init(&call->dc_refs, 1);
    call->dc_state = DOOR_CALL_PENDING;
    call->dc_type = DOOR_CALL_RPC;
    call->dc_oneway = call->dc_send_once = true;
    call->dc_cred = crhold(td->td_ucred);
    call->dc_pid = td->td_proc->p_pid;
    call->dc_request.dx_mode = DOOR_XFER_BUFFER;
    call->dc_request.dx_size = sizeof(struct door_backup_message);
    call->dc_request.dx_buffer = malloc(call->dc_request.dx_size, M_DOORFS, M_WAITOK | M_ZERO);
    call->dc_request.dx_buffer_owned = true;
    struct door_backup_message *message = (void *)call->dc_request.dx_buffer;
    message->dbm_version = DOOR_BACKUP_MESSAGE_VERSION;
    message->dbm_flags = callback ? DOOR_BACKUP_MESSAGE_CALLBACK : 0;
    message->dbm_cookie = cookie;
    struct door_fd_bundle *bundle = &call->dc_request_fds;
    bundle->df_count = 1;
    bundle->df_files = malloc(sizeof(*bundle->df_files), M_DOORFS, M_WAITOK);
    bundle->df_files[0] = token; /* fget reference moves to prepared request */
    bundle->df_caps = malloc(sizeof(*bundle->df_caps), M_DOORFS, M_WAITOK);
    filecaps_init(&bundle->df_caps[0]);
    cap_rights_init(&bundle->df_caps[0].fc_rights, CAP_READ, CAP_WRITE, CAP_EVENT, CAP_FSTAT);
    bundle->df_caps[0].fc_nioctls = 0; /* CAP_IOCTL is absent */
    atomic_store_rel_int(&call->dc_request_ready, 1);
    delivery = malloc(sizeof(*delivery), M_DOORFS, M_WAITOK | M_ZERO);
    atomic_add_int(&door_backup_queue_live, 1);
    delivery->target = target;
    delivery->backup = backup;
    delivery->call = call;
    TASK_INIT(&delivery->task, 0, door_backup_delivery_task, delivery);
    error = door_backup_queue_owner_lock(td, source, target);
    if (error == 0) {
        if (!backup->armed || backup->state != DOOR_RECEIVE_BACKUP_WAITING ||
            source->d_receive_backup != backup || source->d_receive_epoch != backup->epoch)
            error = EALREADY;
        else
            error = door_request_limits_locked(target, call, call->dc_request.dx_size, 1);
        if (error == 0 && target->d_pending_count + target->d_async_reserved >= DOOR_ONEWAY_PENDING_MAX)
            error = EAGAIN;
        if (error == 0) {
            target->d_async_reserved++;
            door_hold(target);
            mtx_lock(&door_backup_delivery_lock);
            LIST_INSERT_HEAD(&door_backup_deliveries, delivery, link);
            mtx_unlock(&door_backup_delivery_lock);
        }
        door_backup_queue_owner_unlock(td, source, target);
        mtx_lock(&target->d_lock);
        door_send_possible_notify_locked(target);
        mtx_unlock(&target->d_lock);
    }
    if (error != 0) {
        fdclose(td, token, fd);
        door_call_local_drop(call);
        free(delivery, M_DOORFS);
        atomic_subtract_int(&door_backup_queue_live, 1);
    } else
        *result = fd;
    fdrop(destination, td);
    return (error);
}

/*
 * Default limits are immutable until the first successful SETPARAM:
 *
 *   DATA_MIN = 0
 *   DATA_MAX = SIZE_MAX
 *   DESC_MAX = INT_MAX (or zero with DOOR_REFUSE_DESC)
 *
 * This check therefore needs no d_lock.  Once SETPARAM succeeds,
 * DOOR_HOT_CUSTOM_LIMITS permanently disables this shortcut.
 */
static int
door_check_default_limits(struct door *door, uint32_t desc_count)
{
	if (desc_count != 0 && (door->d_attributes & DOOR_REFUSE_DESC) != 0)
		return (ENOTSUP);
	if (desc_count > INT_MAX)
		return (ENFILE);
	return (0);
}

int
door_getparam(struct door *door, struct door_ioc_param *arg)
{
	int error;

	if (arg->dip_version != DOOR_ABI_VERSION)
		return (EINVAL);

	error = 0;
	mtx_lock(&door->d_lock);
	if (door->d_revoked) {
		error = EBADF;
		goto out;
	}
	switch (arg->dip_type) {
	case DOOR_PARAM_DESC_MAX:
		arg->dip_value = door->d_desc_max;
		break;
	case DOOR_PARAM_DATA_MIN:
		arg->dip_value = door->d_data_min;
		break;
	case DOOR_PARAM_DATA_MAX:
		arg->dip_value = door->d_data_max;
		break;
	default:
		error = EINVAL;
		break;
	}
out:
	mtx_unlock(&door->d_lock);
	return (error);
}

int
door_setparam(struct door *door, struct door_ioc_param *arg, struct thread *td)
{
	size_t value;
	int error;

	if (arg->dip_version != DOOR_ABI_VERSION)
		return (EINVAL);
	if (arg->dip_value > SIZE_MAX)
		return (ERANGE);
	value = (size_t)arg->dip_value;
	error = door_owner_lock_any(door, td->td_proc);
	if (error != 0)
		return (error);
	if (door->d_revoked) {
		error = EBADF;
		goto out;
	}
	switch (arg->dip_type) {
	case DOOR_PARAM_DESC_MAX:
		if (value > INT_MAX)
			error = ERANGE;
		else if ((door->d_attributes & DOOR_REFUSE_DESC) != 0 &&
			 value != 0)
			error = ENOTSUP;
		else
			door->d_desc_max = (u_int)value;
		break;
	case DOOR_PARAM_DATA_MIN:
		if (value > door->d_data_max)
			error = EINVAL;
		else
			door->d_data_min = value;
		break;
	case DOOR_PARAM_DATA_MAX:
		if (value < door->d_data_min)
			error = EINVAL;
		else
			door->d_data_max = value;
		break;
	default:
		error = EINVAL;
		break;
	}
	if (error == 0)
		atomic_set_int(&door->d_hot_flags, DOOR_HOT_CUSTOM_LIMITS);
out:
	mtx_unlock(&door->d_lock);
	return (error);
}

/*
 * A completion is an ordinary ONEWAY request on the client's private Door.
 * Work is dispatched outside the request Door's lock: taking two Door locks
 * in either order would make reciprocal async calls deadlock.
 */
static void
door_async_task(void *context, int pending __unused)
{
	struct door_async_completion header;
	struct door_server_binding *ds;
	struct door_call *origin, *event;
	struct door *target;
	size_t size;

	origin = context;
	if (origin->dc_forward_detached && origin->dc_forward_reply != NULL)
		door_reply_watch_finish(origin->dc_forward_reply);
	if (origin->dc_forward_reply != NULL && !origin->dc_forward_detached) {
		door_forward_finish(origin);
		door_call_drop(origin); /* completion task */
#ifdef DOORFS_TEST
		door_test_async_end();
#endif
		return;
	}

	target = origin->dc_async_target;
	size = sizeof(header) + origin->dc_async_result_size;
	event = door_call_alloc_fixed();
	refcount_init(&event->dc_refs, 1);
	event->dc_state = DOOR_CALL_PENDING;
	event->dc_type = DOOR_CALL_RPC;
	event->dc_oneway = true;
	event->dc_client = NULL;
	event->dc_client_td = NULL;
	event->dc_cred = origin->dc_cred != NULL ?
	    crhold(origin->dc_cred) : NULL;
	event->dc_pid = origin->dc_pid;
	event->dc_request.dx_buffer = malloc(size, M_DOORFS, M_WAITOK);
	event->dc_request.dx_size = size;
	event->dc_request.dx_mode = DOOR_XFER_BUFFER;
	event->dc_request.dx_buffer_owned = true;
	bzero(&header, sizeof(header));
	header.dac_version = DOOR_ABI_VERSION;
	header.dac_call_id = origin->dc_id;
	header.dac_status = origin->dc_async_status;
	switch (header.dac_status) {
	case EBADF:
		header.dac_flags = DOOR_ASYNC_C_REVOKED;
		break;
	case ECONNRESET:
		header.dac_flags = DOOR_ASYNC_C_WORKER_EXIT;
		break;
	case ECANCELED:
		header.dac_flags = DOOR_ASYNC_C_CANCELLED;
		break;
	default:
		break;
	}
	if (origin->dc_async_source != NULL) {
		header.dac_flags |= DOOR_ASYNC_C_REPLY_DESC;
		event->dc_async_origin = origin;
		door_call_hold(origin);
	}
	header.dac_data_size = origin->dc_async_result_size;
	bcopy(&header, event->dc_request.dx_buffer, sizeof(header));
	if (origin->dc_async_result_size != 0)
		bcopy(origin->dc_async_result,
		    event->dc_request.dx_buffer + sizeof(header),
		    origin->dc_async_result_size);
	atomic_store_rel_int(&event->dc_request_ready, 1);

	mtx_lock(&target->d_lock);
	KASSERT(target->d_async_reserved != 0,
	    ("async completion reservation underflow"));
	/* Convert admission to delivery even if revoke now forces a discard. */
	target->d_async_reserved--;
	origin->dc_async_reserved = false;
	if (!target->d_revoked) {
		event->dc_id = target->d_next_call_id++;
		if (target->d_next_call_id == 0)
			target->d_next_call_id = 1;
		/* The queue or assigned server now owns this reference. */
		door_call_hold(event);
		ds = door_call_dispatch_locked(target, event);
		if (ds != NULL)
			door_server_wake_async_locked(ds);
	}
	door_send_possible_notify_locked(target);
	mtx_unlock(&target->d_lock);

	door_call_local_drop(event);
	door_call_drop(origin); /* task reference */
#ifdef DOORFS_TEST
	/* No publication or resource release remains after this notification. */
	door_test_async_end();
#endif
}

void
door_async_batch_init(struct door_async_batch *batch)
{
	batch->head = NULL;
	batch->tail = &batch->head;
}

void
door_async_batch_flush(struct door_async_batch *batch)
{
	struct door_call *call, *next;

	for (call = batch->head; call != NULL; call = next) {
		next = call->dc_async_enqueue_next;
		call->dc_async_enqueue_next = NULL;

		/* A departing worker must publish before its thread can disappear:
		 * the transferred continuation still names that worker as peer.
		 * Lifecycle publication is asynchronous (no successor reservation)
		 * and touches only the independent reply lock, never another Door. */
		if (call->dc_forward_reply != NULL && !call->dc_forward_detached) {
			door_forward_finish(call);
			door_call_drop(call);
#ifdef DOORFS_TEST
			door_test_async_end();
#endif
		} else
			taskqueue_enqueue(taskqueue_thread, &call->dc_async_task);
	}
	door_async_batch_init(batch);
}

/*
 * RETURN has released its endpoint mutex and detached the server assignment.
 * Complete the current reply capability in that thread, without a reverse
 * relay chain. Lifecycle paths publish asynchronously without a successor reservation.
 */
static void
door_async_batch_complete_forward(struct door_async_batch *batch)
{
	struct door_call *call;

	while ((call = batch->head) != NULL) {
		batch->head = call->dc_async_enqueue_next;
		if (batch->head == NULL)
			batch->tail = &batch->head;
		call->dc_async_enqueue_next = NULL;

		if (call->dc_forward_reply == NULL || call->dc_forward_detached) {
			taskqueue_enqueue(taskqueue_thread, &call->dc_async_task);
			continue;
		}

		if (door_forward_publish(call, true)) {
			/* Consume the exact successor immediately, with no endpoint
			 * or reply mutex held. Backend remains runnable. Signals,
			 * affinity changes or preemption may invalidate the reservation;
			 * the scheduler then selects normally without losing the client. */
			thread_lock(curthread);
			mi_switch_shuttle(SW_VOL | SWT_SHUTTLE);
		}
		door_call_drop(call); /* scheduled completion reference */
#ifdef DOORFS_TEST
		/* Includes post-unlock publication and all resource release. */
		door_test_async_end();
#endif
	}
}

void
door_async_schedule_locked(struct door *door, struct door_call *call,
    int status, uint8_t *result, size_t size, struct door_async_batch *batch)
{
	mtx_assert(&door->d_lock, MA_OWNED);
	KASSERT(call->dc_async, ("scheduling ordinary Door call"));
	KASSERT(batch != NULL, ("async completion without enqueue batch"));
	if (call->dc_async_scheduled) {
		if (result != NULL)
			free(result, M_DOORFS);
		return;
	}
	/* Reply, cancel and revoke race here; only the winner owns a completion. */
	/* This selects one terminal schedule, not guaranteed userspace delivery:
	 * the completion endpoint may be closed/revoked before receive. */
	call->dc_async_scheduled = true;
#ifdef DOORFS_TEST
	/* Count before post-unlock enqueue, so drain includes unpublished jobs. */
	door_test_async_begin();
#endif
	call->dc_async_status = status;
	call->dc_async_result = result;
	call->dc_async_result_size = size;

	door_call_hold(call); /* held until deferred or inline completion exits */
	call->dc_async_enqueue_next = NULL;
	*batch->tail = call;
	batch->tail = &call->dc_async_enqueue_next;
}

/* Consume the current holder's result without consulting intermediate relays. */
static bool
door_forward_publish(struct door_call *child, bool direct)
{
	struct door_async_batch batch;
	struct door_forward_reply *reply;
	struct door_call *origin;
	uint8_t *data;
	size_t size;
	int status;
	bool reserved;

	reply = child->dc_forward_reply;
	origin = NULL;
	data = NULL;
	status = child->dc_async_status;
	size = child->dc_async_result_size;
	reserved = false;
	mtx_lock(&reply->dr_lock);
	if (!reply->dr_done) {
		if (status == 0 && (size < reply->dr_min || size > reply->dr_max))
			status = ENOBUFS;
		reply->dr_done = true;
		reply->dr_error = status;
		if (reply->dr_async_origin != NULL) {
			/* Claim once, then leave dr_lock before touching the source.
			 * Cancellation uses source -> reply; never invert that order. */
			origin = reply->dr_async_origin;
			reply->dr_async_origin = NULL;
			if (status == 0) {
				data = child->dc_async_result;
				child->dc_async_result = NULL;
			}
		} else if (status == 0) {
			reply->dr_data = child->dc_async_result;
			reply->dr_size = size;
			child->dc_async_result = NULL;
		}
		reserved = door_forward_reply_wake_locked(reply, direct);
	}
	mtx_unlock(&reply->dr_lock);
	/* A reserved sync successor must be consumed without another lock.
	 * Only async roots can have a completion-target watcher. */
	if (!reserved)
		door_reply_watch_finish(reply);
	if (origin != NULL) {
		door_async_batch_init(&batch);
		mtx_lock(&reply->dr_async_source->d_lock);
		door_forward_async_complete_locked(reply->dr_async_source, origin,
		    status, data, status == 0 ? size : 0, &batch);
		mtx_unlock(&reply->dr_async_source->d_lock);
		door_async_batch_flush(&batch);
	}
	return (reserved);
}

static void
door_forward_finish(struct door_call *child)
{
	(void)door_forward_publish(child, false);
}

/* Pin each exact file and its restricted filecaps once. Type validation is
 * against that pinned file, never a second fd lookup. MOVE is committed later. */
static int
door_forward_resources_pin(struct thread *td,
    const struct door_forward_resource *resources, uint32_t count,
    struct door_fd_bundle *bundle)
{
	uint32_t i;
	bool move_seen = false;
	int error;

	bzero(bundle, sizeof(*bundle));
	if (count == 0)
		return (0);
	bundle->df_files = mallocarray(count, sizeof(*bundle->df_files), M_DOORFS,
	    M_WAITOK | M_ZERO);
	bundle->df_caps = mallocarray(count, sizeof(*bundle->df_caps), M_DOORFS,
	    M_WAITOK | M_ZERO);
	bundle->df_source_fds = mallocarray(count, sizeof(*bundle->df_source_fds),
	    M_DOORFS, M_WAITOK | M_ZERO);
	bundle->df_flags = mallocarray(count, sizeof(*bundle->df_flags), M_DOORFS,
	    M_WAITOK | M_ZERO);
	bundle->df_count = count;
	for (i = 0; i < count; i++)
		filecaps_init(&bundle->df_caps[i]);
	for (i = 0; i < count; i++) {
		if (resources[i].dfr_fd < 0 ||
		    (resources[i].dfr_flags & ~(DOOR_FORWARD_RESOURCE_OOL |
		    DOOR_FORWARD_RESOURCE_MOVE | DOOR_FORWARD_RESOURCE_CAP_ARRAY)) != 0 ||
            (resources[i].dfr_flags & (DOOR_FORWARD_RESOURCE_OOL |
            DOOR_FORWARD_RESOURCE_CAP_ARRAY)) == (DOOR_FORWARD_RESOURCE_OOL |
            DOOR_FORWARD_RESOURCE_CAP_ARRAY)) {
			error = EINVAL;
			goto fail;
		}
        /* Repeating COPY is useful; an ambiguous repeated source slot with
         * any MOVE is rejected before commit. Distinct dup aliases are fine. */
        if (move_seen || (resources[i].dfr_flags & DOOR_FORWARD_RESOURCE_MOVE) != 0) {
            for (uint32_t j = 0; j < i; j++) {
                if (resources[j].dfr_fd == resources[i].dfr_fd &&
                    ((resources[j].dfr_flags | resources[i].dfr_flags) &
                    DOOR_FORWARD_RESOURCE_MOVE) != 0) {
                    error = EINVAL;
                    goto fail;
                }
            }
        }
        move_seen |= (resources[i].dfr_flags & DOOR_FORWARD_RESOURCE_MOVE) != 0;
        bundle->df_flags[i] = (resources[i].dfr_flags & DOOR_FORWARD_RESOURCE_MOVE) != 0 ?
            DOOR_DESC_F_MOVE : 0;
		bundle->df_source_fds[i] = resources[i].dfr_fd;
		error = door_capture_fd(td, resources[i].dfr_fd,
		    &bundle->df_files[i], &bundle->df_caps[i]);
		if (error == 0 &&
		    (resources[i].dfr_flags & DOOR_FORWARD_RESOURCE_OOL) != 0 &&
		    !door_ool_is_file(bundle->df_files[i]))
			error = EINVAL;
        if (error == 0 &&
            (resources[i].dfr_flags & DOOR_FORWARD_RESOURCE_CAP_ARRAY) != 0 &&
            !door_cap_array_is_file(bundle->df_files[i]))
            error = EINVAL;
		if (error != 0)
			goto fail;
	}
	return (0);
fail:
	door_fd_bundle_drop(bundle, td);
	return (error);
}

static int
door_forward_ool_capture(struct thread *td, int fd, struct door_fd_bundle *bundle)
{
	struct door_forward_resource resource = { fd, DOOR_FORWARD_RESOURCE_OOL };

	return (door_forward_resources_pin(td, &resource, 1, bundle));
}

static int
door_forward_resources_capture(struct thread *td, uint64_t ptr, uint32_t count,
    struct door_fd_bundle *bundle)
{
	struct door_forward_resource *resources;
	int error;

	bzero(bundle, sizeof(*bundle));
	if (count > DOOR_MAX_DESC)
		return (E2BIG);
	if (count == 0)
		return (ptr == 0 ? 0 : EINVAL);
	if (ptr == 0)
		return (EINVAL);
	resources = mallocarray(count, sizeof(*resources), M_DOORFS, M_WAITOK);
	error = copyin((const void *)(uintptr_t)ptr, resources,
	    count * sizeof(*resources));
	if (error == 0)
		error = door_forward_resources_pin(td, resources, count, bundle);
	free(resources, M_DOORFS);
	return (error);
}

/* Source and reply locks are held. Capture original reply policy at admission. */
static void
door_forward_reply_policy_locked(struct door *source, struct door_call *parent,
    struct door_forward_reply *reply)
{
    door_reply_resource_bind_locked(reply, source, parent);
	reply->dr_accept_desc = (source->d_attributes & DOOR_REFUSE_DESC) == 0 &&
	    (!parent->dc_async || parent->dc_async_reply_desc);
	reply->dr_desc_max = source->d_desc_max;
	reply->dr_min = source->d_data_min;
	reply->dr_max = MIN(source->d_data_max, DOOR_FORWARD_DATA_MAX);
}

/* Source -> reply locks are held; all fallible preparation is complete. */
static void
door_forward_detach_locked(struct door *source, struct door_server_binding *ds,
    struct door_call *parent, struct door_forward_reply *reply)
{
	if (parent->dc_forward_reply == NULL) {
		/* Revoke skips this original ID/completion anchor. */
		refcount_acquire(&reply->dr_refs);
		parent->dc_forward_reply = reply;
		parent->dc_forward_detached = true;
		if (parent->dc_async) {
			/* Preserve its ID, reserved completion slot and reply mode.
			 * No submitter thread or intermediate relay is retained. */
			door_call_hold(parent);
			reply->dr_async_origin = parent;
			reply->dr_async_source = source;
			door_hold(source);
		} else {
			reply->dr_client = parent->dc_client_td;
			reply->dr_peer = parent->dc_server_td;
			reply->dr_wchan = &parent->dc_cv;
			reply->dr_legacy_cv = &parent->dc_cv;
		}
	} else {
		/* The old holder leaves its service before the new one enters.
		 * No intermediate call or endpoint is retained for the reply. */
		TAILQ_REMOVE(&source->d_active, parent, dc_link);
		door_call_id_remove_locked(source, parent);
		source->d_active_count--;
		parent->dc_state = DOOR_CALL_DONE;
	}
	parent->dc_server_delivered = true;
	parent->dc_server_td = NULL;
	ds->ds_call = NULL;
	door_server_set_waiting_locked(source, ds, false);
}

/*
 * Commit ownership changes under address-ordered endpoint locks, then the
 * independent reply lock. The first call remains only as the client's ID
 * anchor; intermediate calls leave their service queues on successful transfer.
 * A reply publisher never takes an endpoint lock while holding dr_lock.
 */
int
door_forward_bound(struct door *target, struct thread *td,
    const struct door_ioc_forward *arg,
    const struct door_ioc_forward_resources *resources)
{
	struct door_server_binding *ds, *next;
	struct door_forward_reply *reply;
	struct door_call *parent, *child;
	struct door *source, *first, *second;
	size_t size;
	bool ool, descriptors, move;
	int error;

	descriptors = resources != NULL;
	ool = (arg->dif_flags & DOOR_FORWARD_F_OOL) != 0;
	if (arg->dif_version != DOOR_ABI_VERSION ||
	    (arg->dif_flags & ~DOOR_FORWARD_F_OOL) != 0 ||
	    (!ool && arg->dif_reserved != 0) ||
	    (ool && arg->dif_reserved > INT_MAX) || arg->dif_call_id == 0)
		return (EINVAL);
	if (resources != NULL && (arg->dif_flags != 0 ||
	    resources->difr_reserved != 0 ||
	    (resources->difr_count == 0 && resources->difr_resources_ptr != 0) ||
	    (resources->difr_count != 0 && resources->difr_resources_ptr == 0)))
		return (EINVAL);
	if (resources != NULL && resources->difr_count > DOOR_MAX_DESC)
		return (E2BIG);
	descriptors |= ool;
	if (arg->dif_request_size > DOOR_FORWARD_DATA_MAX)
		return (EMSGSIZE);
	if (arg->dif_request_size != 0 && arg->dif_request_ptr == 0)
		return (EFAULT);

	ds = td->td_door_server;
	if (ds == NULL || ds->ds_td != td || ds->ds_door == NULL)
		return (EPERM);
	source = ds->ds_door;
	if (source == target)
		return (ELOOP);

	mtx_lock(&source->d_lock);
	parent = ds->ds_call;
	if (parent == NULL || parent->dc_id != arg->dif_call_id ||
	    parent->dc_state != DOOR_CALL_ACTIVE) {
		mtx_unlock(&source->d_lock);
		return (ECANCELED);
	}
	/* Pin the invocation and its immutable credentials across snapshot copyin. */
	door_call_hold(parent);
	door_hold(source);
	reply = parent->dc_forward_reply;
	if (reply != NULL)
		refcount_acquire(&reply->dr_refs);
	mtx_unlock(&source->d_lock);
	if (reply == NULL)
		reply = door_forward_reply_alloc();

	child = door_call_alloc_fixed();
	refcount_init(&child->dc_refs, 1);
	child->dc_forward_reply = reply;
	child->dc_forward_depth = parent->dc_forward_depth + 1;
	child->dc_state = DOOR_CALL_PENDING;
	child->dc_type = DOOR_CALL_RPC;
	child->dc_oneway = true; /* internal queue/server reference protocol */
	child->dc_async = true;
	child->dc_cred = parent->dc_cred != NULL ? crhold(parent->dc_cred) : NULL;
	child->dc_pid = parent->dc_pid;
	TASK_INIT(&child->dc_async_task, 0, door_async_task, child);

	/* The target FD and CAP_DOOR_CALL authorize this delegation, just as
	 * they authorize a nested CALL. Prison policy was checked when the
	 * capability was opened. Retain the original identity for door_cred(),
	 * but do not require it to independently open the destination service. */
	error = child->dc_cred == NULL ? ENOTSUP : 0;
	if (error != 0)
		goto fail;

	size = (size_t)arg->dif_request_size;
	if (size != 0) {
		child->dc_request.dx_buffer = malloc(size, M_DOORFS, M_WAITOK);
		child->dc_request.dx_size = size;
		child->dc_request.dx_mode = DOOR_XFER_BUFFER;
		child->dc_request.dx_buffer_owned = true;
		error = copyin((const void *)(uintptr_t)arg->dif_request_ptr,
		    child->dc_request.dx_buffer, size);
		if (error != 0)
			goto fail;
	}
	if (ool) {
		error = door_forward_ool_capture(td, (int)arg->dif_reserved,
		    &child->dc_request_fds);
		if (error != 0)
			goto fail;
	}
	if (resources != NULL) {
		error = door_forward_resources_capture(td, resources->difr_resources_ptr,
		    resources->difr_count, &child->dc_request_fds);
		if (error != 0)
			goto fail;
	}
    move = door_fd_bundle_has_move(&child->dc_request_fds);
    child->dc_early_dispatch = move;
    atomic_store_rel_int(&child->dc_request_ready, !move);

	first = (uintptr_t)source < (uintptr_t)target ? source : target;
	second = first == source ? target : source;
	mtx_lock(&first->d_lock);
	mtx_lock_flags(&second->d_lock, MTX_DUPOK);
	/* Endpoint -> reply is the only nested reply-lock order. Publication
	 * and client waiting never acquire an endpoint while holding dr_lock. */
	mtx_lock(&reply->dr_lock);
	if (reply->dr_done)
		error = ECANCELED;
	else if (source->d_revoked || target->d_revoked || target->d_orphaning)
		error = EBADF;
	else if (ds->ds_call != parent || parent->dc_state != DOOR_CALL_ACTIVE)
		error = ECANCELED;
	else if ((source->d_attributes & DOOR_ALLOW_FORWARD) == 0 ||
	    (target->d_attributes & DOOR_ALLOW_FORWARD) == 0)
		error = EPERM;
	else if (parent->dc_type != DOOR_CALL_RPC ||
	    (parent->dc_oneway && !parent->dc_async) ||
	    (parent->dc_async && parent->dc_forward_reply == NULL &&
	    (!parent->dc_async_reserved || parent->dc_async_target == NULL)) ||
	    parent->dc_shm_region != NULL ||
	    (parent->dc_early_dispatch &&
	    (!descriptors || atomic_load_acq_int(&parent->dc_request_ready) == 0)) ||
	    (!descriptors && parent->dc_request_fds.df_count != 0) ||
	    target->d_completion_manual || (target->d_attributes & DOOR_ONEWAY) != 0)
		error = ENOTSUP;
	else if (child->dc_forward_depth > DOOR_FORWARD_MAX_DEPTH)
		error = ELOOP;
	else if (target->d_pending_count + target->d_async_reserved >= DOOR_ONEWAY_PENDING_MAX)
		error = EAGAIN;
	else
		error = door_request_limits_locked(target, child, size,
		    child->dc_request_fds.df_count);

	if (error == 0) {
		do {
			child->dc_id = target->d_next_call_id++;
			if (target->d_next_call_id == 0)
				target->d_next_call_id = 1;
		} while (door_call_check_id_locked(target, child->dc_id) != 0);

        if (parent->dc_forward_reply == NULL)
            door_forward_reply_policy_locked(source, parent, reply);
        door_forward_detach_locked(source, ds, parent, reply);
	}
	mtx_unlock(&reply->dr_lock);
	if (error == 0) {
		/* Ownership has committed. The client/server references and the
		 * temporary pin keep parent alive; revoke now skips its detached
		 * client anchor. No later operation needs the source interlock.
		 * In particular, do not hold it across target dispatch or scheduler
		 * locks: otherwise every client of the source spins behind them. */
		mtx_unlock(&source->d_lock);
		door_call_hold(child); /* pending or server ownership */
		next = door_call_dispatch_locked(target, child);
		if (next != NULL) {
			/* Activation retargets directly from the previous holder to
			 * this worker. The target lock pins its thread through wake;
			 * a binding reference alone would not prevent thread exit. */
			door_server_wake_async_locked(next);
		} else {
			/* A queued child has no worker yet. Clear the old peer
			 * before the forwarding thread may return or exit. */
			mtx_lock(&reply->dr_lock);
			door_forward_reply_retarget_locked(reply, NULL);
			mtx_unlock(&reply->dr_lock);
		}
        mtx_unlock(&target->d_lock);
        /* The child remains private to receivers until all MOVE closes finish.
         * Its local pin survives even if cancel/revoke removes queue ownership.
         * No endpoint/reply lock may be held across a final source-file close. */
        if (move) {
            door_fd_bundle_move_sources(td, target, child, &child->dc_request_fds);
            mtx_lock(&target->d_lock);
            atomic_store_rel_int(&child->dc_request_ready, 1);
            cv_broadcast(&child->dc_cv);
            door_receiver_notify_locked(target);
            mtx_unlock(&target->d_lock);
        }
		door_call_drop(parent); /* old relay server ownership */
	} else {
		mtx_unlock(&second->d_lock);
		mtx_unlock(&first->d_lock);
	}
fail:
	door_call_drop(child); /* snapshot/local */
	door_call_drop(parent); /* temporary pin across snapshot */
	door_drop(source);
	return (error);
}

static void door_fd_bundle_prepend_ool(struct door_fd_bundle *);

/* Atomic MAKE/MOVE construction and native delegation share one commit. */
int
door_forward_cap_array_bound(struct door *target, struct thread *td,
    const struct door_ioc_forward_cap_array *extended)
{
    const struct door_ioc_forward *arg = &extended->difca_forward;
    struct door_cap_array_txn *txn = NULL;
    struct door_server_binding *ds, *next;
    struct door_forward_reply *reply;
    struct door_call *parent, *child;
    struct door *source, *completion;
    size_t size;
    int error;

    if (arg->dif_version != DOOR_ABI_VERSION || arg->dif_flags != 0 ||
        arg->dif_reserved != 0 || arg->dif_call_id == 0 ||
        extended->difca_reserved != 0 ||
        (extended->difca_count == 0) != (extended->difca_entries == 0))
        return (EINVAL);
    if (extended->difca_count > DOOR_CAP_ARRAY_MAX)
        return (E2BIG);
    if (arg->dif_request_size > DOOR_FORWARD_DATA_MAX)
        return (EMSGSIZE);
    if (arg->dif_request_size != 0 && arg->dif_request_ptr == 0)
        return (EFAULT);

    ds = td->td_door_server;
    if (ds == NULL || ds->ds_td != td || !ds->ds_linked ||
        !ds->ds_door_ref || ds->ds_door == NULL)
        return (EPERM);
    source = ds->ds_door;
    if (source == target)
        return (ELOOP);

    mtx_lock(&source->d_lock);
    parent = ds->ds_call;
    if (parent == NULL || parent->dc_id != arg->dif_call_id ||
        parent->dc_state != DOOR_CALL_ACTIVE) {
        mtx_unlock(&source->d_lock);
        return (ECANCELED);
    }
    /* Pin the invocation and its immutable credentials across snapshot copyin. */
    door_call_hold(parent);
    door_hold(source);
    reply = parent->dc_forward_reply;
    if (reply != NULL)
        refcount_acquire(&reply->dr_refs);
    mtx_unlock(&source->d_lock);
    completion = reply == NULL && parent->dc_async ? parent->dc_async_target : NULL;
    if (reply == NULL)
        reply = door_forward_reply_alloc();

    child = door_call_alloc_fixed();
    refcount_init(&child->dc_refs, 1);
    child->dc_forward_reply = reply;
    child->dc_forward_depth = parent->dc_forward_depth + 1;
    child->dc_state = DOOR_CALL_PENDING;
    child->dc_type = DOOR_CALL_RPC;
    child->dc_oneway = true; /* internal queue/server reference protocol */
    child->dc_async = true;
    child->dc_cred = parent->dc_cred != NULL ? crhold(parent->dc_cred) : NULL;
    child->dc_pid = parent->dc_pid;
    TASK_INIT(&child->dc_async_task, 0, door_async_task, child);

    /* The target FD and CAP_DOOR_CALL authorize this delegation, just as
     * they authorize a nested CALL. Prison policy was checked when the
     * capability was opened. Retain the original identity for door_cred(),
     * but do not require it to independently open the destination service. */
    error = child->dc_cred == NULL ? ENOTSUP : 0;
    if (error != 0)
        goto fail;

    size = (size_t)arg->dif_request_size;
    if (size != 0) {
        child->dc_request.dx_buffer = malloc(size, M_DOORFS, M_WAITOK);
        child->dc_request.dx_size = size;
        child->dc_request.dx_mode = DOOR_XFER_BUFFER;
        child->dc_request.dx_buffer_owned = true;
        error = copyin((const void *)(uintptr_t)arg->dif_request_ptr,
            child->dc_request.dx_buffer, size);
        if (error != 0)
            goto fail;
    }
    /* A closed root completion can leave the already delivered callback
     * active. It must not authorize a fresh MAKE/MOVE admission. The parent
     * pin keeps this original caller's completion alive; ownership is foreign. */
    if (completion != NULL) {
        mtx_lock(&completion->d_lock);
        error = completion->d_revoked || completion->d_orphaning ? ECANCELED : 0;
        mtx_unlock(&completion->d_lock);
        if (error != 0)
            goto fail;
    }
    error = door_cap_array_prepare(td, extended->difca_entries,
        extended->difca_count, target, &txn);
    if (error != 0)
        goto fail;
    error = door_cap_array_txn_add_endpoint(txn, source);
    if (error != 0)
        goto fail;
    if (completion != NULL) {
        error = door_cap_array_txn_add_endpoint(txn, completion);
        if (error != 0)
            goto fail;
    }
    door_fd_bundle_prepend_ool(&child->dc_request_fds);
    child->dc_request_fds.df_files[0] = door_cap_array_txn_file(txn);
    error = door_cap_array_guard_prepare(txn, target,
        &child->dc_request_fds.df_receive_guard);
    if (error != 0)
        goto fail;
    child->dc_early_dispatch = true;
    atomic_store_rel_int(&child->dc_request_ready, 0);
    error = door_cap_array_txn_lock(td, txn);
    if (error != 0)
        goto fail;
    /* Endpoint -> reply is the only nested reply-lock order. Publication
     * and client waiting never acquire an endpoint while holding dr_lock. */
    mtx_lock(&reply->dr_lock);
    if (reply->dr_done)
        error = ECANCELED;
    else if (reply->dr_ool_busy)
        error = EBUSY;
    else if (source->d_revoked || source->d_orphaning || target->d_revoked || target->d_orphaning)
        error = EBADF;
    else if (ds->ds_call != parent || parent->dc_state != DOOR_CALL_ACTIVE)
        error = ECANCELED;
    else if ((source->d_attributes & DOOR_ALLOW_FORWARD) == 0 ||
        (target->d_attributes & DOOR_ALLOW_FORWARD) == 0)
        error = EPERM;
    else if (parent->dc_type != DOOR_CALL_RPC ||
        (parent->dc_oneway && (!parent->dc_async || !parent->dc_server_delivered)) ||
        (parent->dc_async && parent->dc_forward_reply == NULL &&
        (!parent->dc_async_reserved || parent->dc_async_target == NULL)) ||
        parent->dc_shm_region != NULL ||
        parent->dc_forward_detached ||
        atomic_load_acq_int(&parent->dc_request_ready) == 0 ||
        target->d_completion_manual || (target->d_attributes & DOOR_ONEWAY) != 0)
        error = ENOTSUP;
    else if (child->dc_forward_depth > DOOR_FORWARD_MAX_DEPTH)
        error = ELOOP;
    else if (target->d_pending_count + target->d_async_reserved >= DOOR_ONEWAY_PENDING_MAX)
        error = EAGAIN;
    else
        error = door_request_limits_locked(target, child, size,
            child->dc_request_fds.df_count);

    if (error == 0) {
        do {
            child->dc_id = target->d_next_call_id++;
            if (target->d_next_call_id == 0)
                target->d_next_call_id = 1;
        } while (door_call_check_id_locked(target, child->dc_id) != 0);

        if (parent->dc_forward_reply == NULL)
            door_forward_reply_policy_locked(source, parent, reply);
        door_cap_array_commit_locked(txn);
        door_forward_detach_locked(source, ds, parent, reply);
    }
    mtx_unlock(&reply->dr_lock);
    if (error == 0) {
        /* Ownership has committed. The client/server references and the
         * temporary pin keep parent alive; revoke now skips its detached
         * client anchor. No later operation needs the source interlock.
         * In particular, do not hold it across target dispatch or scheduler
         * locks: otherwise every client of the source spins behind them. */
        door_cap_array_txn_unlock_except(txn, target);
        door_call_hold(child); /* pending or server ownership */
        next = door_call_dispatch_locked(target, child);
        if (next != NULL) {
            /* Activation retargets directly from the previous holder to
             * this worker. The target lock pins its thread through wake;
             * a binding reference alone would not prevent thread exit. */
            door_server_wake_async_locked(next);
        } else {
            /* A queued child has no worker yet. Clear the old peer
             * before the forwarding thread may return or exit. */
            mtx_lock(&reply->dr_lock);
            door_forward_reply_retarget_locked(reply, NULL);
            mtx_unlock(&reply->dr_lock);
        }
        mtx_unlock(&target->d_lock);
        /* The child remains private to receivers until all MOVE closes finish.
         * Its local pin survives even if cancel/revoke removes queue ownership.
         * No endpoint/reply lock may be held across a final source-file close. */
        door_cap_array_finish(td, txn);
        mtx_lock(&target->d_lock);
        atomic_store_rel_int(&child->dc_request_ready, 1);
        cv_broadcast(&child->dc_cv);
        door_receiver_notify_locked(target);
        mtx_unlock(&target->d_lock);
        door_call_drop(parent); /* old relay server ownership */
    } else {
        door_cap_array_txn_unlock(txn);
    }
fail:
    door_call_drop(child); /* snapshot/local */
    door_call_drop(parent); /* temporary pin across snapshot */
    door_drop(source);
    door_cap_array_txn_drop(td, txn);
    return (error);
}

/* A provisional ID/capacity reservation is private to admission, never queued.
 * VM consume and source closes run without endpoint/reply locks. After consume
 * only dispatch or terminal discard remains; no returned failure may hide it. */
static int
door_forward_ool_consume_impl(struct door *target, struct thread *td,
    const struct door_ioc_forward_ool *extended, const struct door_ool_batch *sources)
{
    const struct door_ioc_forward_resources *vector = &extended->difo_forward;
    const struct door_ioc_forward *arg = &vector->difr_forward;
    struct door_server_binding *ds, *next;
    struct door_forward_reply *reply;
    struct door_async_batch batch;
    struct door_call *parent, *child;
    struct door *source, *first, *second;
    uint32_t ool_count = sources != NULL ? sources->count : 1;
    bool transfer, detached;
    size_t size;
    int error;

    if (arg->dif_version != DOOR_ABI_VERSION || arg->dif_flags != 0 ||
        arg->dif_reserved != 0 || arg->dif_call_id == 0 ||
        vector->difr_reserved != 0 ||
        (vector->difr_count == 0 && vector->difr_resources_ptr != 0) ||
        (vector->difr_count != 0 && vector->difr_resources_ptr == 0))
        return (EINVAL);
    if (ool_count > DOOR_OOL_CONSUMEV_MAX || vector->difr_count > DOOR_MAX_DESC - ool_count)
        return (E2BIG);
    if (arg->dif_request_size > DOOR_FORWARD_DATA_MAX ||
        extended->difo_size > DOOR_OOL_DATA_MAX)
        return (EMSGSIZE);
    if (arg->dif_request_size != 0 && arg->dif_request_ptr == 0)
        return (EFAULT);
    ds = td->td_door_server;
    if (ds == NULL || ds->ds_td != td || !ds->ds_linked ||
        !ds->ds_door_ref || ds->ds_door == NULL)
        return (EPERM);
    source = ds->ds_door;
    if (source == target)
        return (ELOOP);
    mtx_lock(&source->d_lock);
    parent = ds->ds_call;
    if (parent == NULL || parent->dc_id != arg->dif_call_id ||
        parent->dc_state != DOOR_CALL_ACTIVE) {
        mtx_unlock(&source->d_lock);
        return (ECANCELED);
    }
    door_call_hold(parent);
    door_hold(source);
    reply = parent->dc_forward_reply;
    if (reply != NULL)
        refcount_acquire(&reply->dr_refs);
    mtx_unlock(&source->d_lock);
    if (reply == NULL)
        reply = door_forward_reply_alloc();
    child = door_call_alloc_fixed();
    refcount_init(&child->dc_refs, 1);
    child->dc_forward_reply = reply;
    child->dc_forward_depth = parent->dc_forward_depth + 1;
    child->dc_state = DOOR_CALL_PENDING;
    child->dc_type = DOOR_CALL_RPC;
    child->dc_oneway = child->dc_async = true;
    child->dc_cred = parent->dc_cred != NULL ? crhold(parent->dc_cred) : NULL;
    child->dc_pid = parent->dc_pid;
    TASK_INIT(&child->dc_async_task, 0, door_async_task, child);
    error = child->dc_cred == NULL ? ENOTSUP : 0;
    if (error != 0)
        goto out;
    size = (size_t)arg->dif_request_size;
    if (size != 0) {
        child->dc_request.dx_buffer = malloc(size, M_DOORFS, M_WAITOK);
        child->dc_request.dx_size = size;
        child->dc_request.dx_mode = DOOR_XFER_BUFFER;
        child->dc_request.dx_buffer_owned = true;
        error = copyin((const void *)(uintptr_t)arg->dif_request_ptr,
            child->dc_request.dx_buffer, size);
        if (error != 0)
            goto out;
    }
    error = door_forward_resources_capture(td, vector->difr_resources_ptr,
        vector->difr_count, &child->dc_request_fds);
    if (error != 0)
        goto out;
    for (uint32_t i = 0; i < ool_count; i++)
        door_fd_bundle_prepend_ool(&child->dc_request_fds);
    atomic_store_rel_int(&child->dc_request_ready, 0);
    first = (uintptr_t)source < (uintptr_t)target ? source : target;
    second = first == source ? target : source;
    mtx_lock(&first->d_lock);
    mtx_lock_flags(&second->d_lock, MTX_DUPOK);
    mtx_lock(&reply->dr_lock);
    if (reply->dr_done || ds->ds_call != parent ||
        parent->dc_state != DOOR_CALL_ACTIVE)
        error = ECANCELED;
    else if (reply->dr_ool_busy)
        error = EBUSY;
    else if (source->d_revoked || source->d_orphaning ||
        target->d_revoked || target->d_orphaning)
        error = EBADF;
    else if ((source->d_attributes & DOOR_ALLOW_FORWARD) == 0 ||
        (target->d_attributes & DOOR_ALLOW_FORWARD) == 0)
        error = EPERM;
    else if (parent->dc_type != DOOR_CALL_RPC || parent->dc_forward_detached ||
        atomic_load_acq_int(&parent->dc_request_ready) == 0 ||
        (parent->dc_oneway && (!parent->dc_async || !parent->dc_server_delivered)) ||
        (parent->dc_async && parent->dc_forward_reply == NULL &&
        (!parent->dc_async_reserved || parent->dc_async_target == NULL)) ||
        parent->dc_shm_region != NULL || target->d_completion_manual ||
        (target->d_attributes & DOOR_ONEWAY) != 0)
        error = ENOTSUP;
    else if (child->dc_forward_depth > DOOR_FORWARD_MAX_DEPTH)
        error = ELOOP;
    else if (target->d_pending_count + target->d_async_reserved >= DOOR_ONEWAY_PENDING_MAX)
        error = EAGAIN;
    else
        error = door_request_limits_locked(target, child, size,
            child->dc_request_fds.df_count);
    if (error == 0) {
        do {
            child->dc_id = target->d_next_call_id++;
            if (target->d_next_call_id == 0)
                target->d_next_call_id = 1;
        } while (door_call_check_id_locked(target, child->dc_id) != 0);
        door_call_id_insert_locked(target, child);
        target->d_async_reserved++;
        reply->dr_ool_busy = true;
        if (parent->dc_forward_reply == NULL)
            door_forward_reply_policy_locked(source, parent, reply);
    }
    mtx_unlock(&reply->dr_lock);
    mtx_unlock(&second->d_lock);
    mtx_unlock(&first->d_lock);
    if (error != 0)
        goto out;
    if (sources != NULL)
        error = door_ool_consumev_files(td, sources->ranges, sources->count, child->dc_request_fds.df_files);
    else
        error = door_ool_consume_file(td, extended->difo_source, extended->difo_size,
            &child->dc_request_fds.df_files[0]);
    if (error != 0) {
        mtx_lock(&target->d_lock);
        target->d_async_reserved--;
        door_call_id_remove_locked(target, child);
        door_send_possible_notify_locked(target);
        mtx_unlock(&target->d_lock);
        mtx_lock(&reply->dr_lock);
        reply->dr_ool_busy = false;
        mtx_unlock(&reply->dr_lock);
        goto out;
    }
    /* Success is final even if fdclose recursively revokes either service. */
    door_fd_bundle_move_sources(td, NULL, NULL, &child->dc_request_fds);
    for (uint32_t n = 0; n < child->dc_request_fds.df_count; n++)
        child->dc_request_fds.df_flags[n] &= ~DOOR_DESC_F_MOVE;
    atomic_store_rel_int(&child->dc_request_ready, 1);
    door_async_batch_init(&batch);
    detached = false;
    mtx_lock(&first->d_lock);
    mtx_lock_flags(&second->d_lock, MTX_DUPOK);
    mtx_lock(&reply->dr_lock);
    target->d_async_reserved--;
    door_call_id_remove_locked(target, child);
    reply->dr_ool_busy = false;
    transfer = ds->ds_call == parent && parent->dc_state == DOOR_CALL_ACTIVE &&
        !reply->dr_done && !source->d_revoked && !source->d_orphaning &&
        !target->d_revoked && !target->d_orphaning;
    if (transfer) {
        door_forward_detach_locked(source, ds, parent, reply);
        detached = true;
    }
    mtx_unlock(&reply->dr_lock);
    if (transfer) {
        mtx_unlock(&source->d_lock);
        door_call_hold(child);
        next = door_call_dispatch_locked(target, child);
        if (next != NULL)
            door_server_wake_async_locked(next);
        else {
            mtx_lock(&reply->dr_lock);
            door_forward_reply_retarget_locked(reply, NULL);
            mtx_unlock(&reply->dr_lock);
        }
        door_send_possible_notify_locked(target);
        mtx_unlock(&target->d_lock);
    } else {
        if (ds->ds_call == parent) {
            if (parent->dc_state == DOOR_CALL_ACTIVE)
                (void)door_cancel_call_locked(source, parent,
                    target->d_revoked || source->d_revoked ? EBADF : ECANCELED, &batch);
            if (parent->dc_state == DOOR_CALL_ACTIVE ||
                parent->dc_state == DOOR_CALL_CANCELLED) {
                TAILQ_REMOVE(&source->d_active, parent, dc_link);
                door_call_id_remove_locked(source, parent);
                source->d_active_count--;
            }
            ds->ds_call = NULL;
            parent->dc_server_td = NULL;
            door_server_set_waiting_locked(source, ds, false);
            detached = true;
        }
        door_send_possible_notify_locked(target);
        mtx_unlock(&second->d_lock);
        mtx_unlock(&first->d_lock);
    }
    door_async_batch_flush(&batch);
    if (detached)
        door_call_drop(parent); /* former SERVER ownership */
    error = 0;
out:
    door_call_drop(child); /* private snapshot/local pin */
    door_call_drop(parent); /* pin across allocation/VM/commit */
    door_drop(source);
    return (error);
}

int
door_forward_ool_consume_bound(struct door *target, struct thread *td,
    const struct door_ioc_forward_ool *arg)
{
    return (door_forward_ool_consume_impl(target, td, arg, NULL));
}

int
door_forward_ool_consumev_bound(struct door *target, struct thread *td,
    const struct door_ioc_forward_oolv *arg, const struct door_ool_batch *sources)
{
    struct door_ioc_forward_ool legacy = { .difo_forward = arg->difov_forward };

    return (door_forward_ool_consume_impl(target, td, &legacy, sources));
}

/* A passable file owns one shared, one-shot completion capability. dup/fork and
 * descriptor COPY create aliases, not additional successful reply rights. */
struct door_reply_cap {
	struct door_forward_reply *reply;
	struct door *source_pin;
	bool armed; /* protected by reply->dr_lock */
};

static const struct fileops door_reply_cap_fileops;

/* The file reference pins its immutable anchors. Distinct source_pin may
 * retain the exporting relay as well as the original service/completion. */
uint32_t
door_reply_cap_targets(const struct file *fp, struct door **targets)
{
    const struct door_reply_cap *cap;
    uint32_t count = 0;

    if (fp == NULL || fp->f_ops != &door_reply_cap_fileops)
        return (0);
    cap = fp->f_data;
    if (cap->source_pin != NULL)
        targets[count++] = cap->source_pin;
    if (cap->reply->dr_resource_source != NULL)
        targets[count++] = cap->reply->dr_resource_source;
    if (cap->reply->dr_resource_target != NULL)
        targets[count++] = cap->reply->dr_resource_target;
    return (count); /* Guard deduplicates equal endpoint identities. */
}

/* No endpoint lock may be held here. Validation failure preserves the right. */
static int
door_reply_cap_publish(struct door_reply_cap *cap, int status, uint8_t **storage,
    size_t size)
{
	struct door_async_batch batch;
	struct door_forward_reply *reply;
	struct door_call *origin;
	uint8_t *data;
	int error;

	reply = cap->reply;
	origin = NULL;
	data = NULL;
	mtx_lock(&reply->dr_lock);
	if (!cap->armed)
		error = EAGAIN;
	else if (reply->dr_done)
		error = EALREADY;
	else if (reply->dr_ool_busy)
		error = EBUSY;
	else if (status == 0 && (size < reply->dr_min || size > reply->dr_max))
		error = EMSGSIZE;
	else {
		error = 0;
		reply->dr_done = true;
		reply->dr_error = status;
		origin = reply->dr_async_origin;
		reply->dr_async_origin = NULL;
		if (status == 0) {
			data = *storage;
			*storage = NULL;
			if (origin == NULL) {
				reply->dr_data = data;
				reply->dr_size = size;
			}
		}
		(void)door_forward_reply_wake_locked(reply, false);
	}
	mtx_unlock(&reply->dr_lock);
	door_reply_watch_finish(reply);
	if (origin != NULL) {
		door_async_batch_init(&batch);
		mtx_lock(&reply->dr_async_source->d_lock);
		door_forward_async_complete_locked(reply->dr_async_source, origin,
		    status, data, status == 0 ? size : 0, &batch);
		mtx_unlock(&reply->dr_async_source->d_lock);
		door_async_batch_flush(&batch);
	}
	return (error);
}

static int
door_reply_cap_close(struct file *fp, struct thread *td __unused)
{
	struct door_reply_cap *cap;
	uint8_t *data;

	cap = fp->f_data;
	fp->f_data = NULL;
	data = NULL;
	(void)door_reply_cap_publish(cap, ECONNRESET, &data, 0);
	door_forward_reply_drop(cap->reply);
	door_drop(cap->source_pin);
	free(cap, M_DOORFS);
	return (0);
}

static int
door_reply_cap_stat(struct file *fp, struct stat *sb,
    struct ucred *cred __unused)
{
	bzero(sb, sizeof(*sb));
	sb->st_mode = S_IFCHR | 0600;
	sb->st_uid = fp->f_cred->cr_uid;
	sb->st_gid = fp->f_cred->cr_gid;
	return (0);
}

static int
door_reply_cap_fill_kinfo(struct file *fp __unused, struct kinfo_file *kif,
    struct filedesc *fdp __unused)
{
	kif->kf_type = KF_TYPE_DOOR;
	strlcpy(kif->kf_path, "door-reply:[one-shot]", sizeof(kif->kf_path));
	return (0);
}


static void
door_reply_cap_detach(struct knote *kn)
{
    struct door_forward_reply *reply = kn->kn_hook;
    knlist_remove(&reply->dr_knlist, kn, 0);
    door_forward_reply_drop(reply);
}
static int
door_reply_cap_ready(struct knote *kn, long hint __unused)
{
    struct door_forward_reply *reply = kn->kn_hook;
    mtx_assert(&reply->dr_lock, MA_OWNED);
    kn->kn_data = reply->dr_done && !reply->dr_publishing;
    if (kn->kn_data != 0 && reply->dr_receiver_lost)
        kn->kn_flags |= EV_EOF;
    return (kn->kn_data != 0);
}
static struct filterops door_reply_filter = {
    .f_isfd = 1,
    .f_detach = door_reply_cap_detach,
    .f_event = door_reply_cap_ready,
};
static int
door_reply_cap_kqfilter(struct file *fp, struct knote *kn)
{
    struct door_reply_cap *cap = fp->f_data;
    struct door_forward_reply *reply = cap->reply;
    if (kn->kn_filter != EVFILT_READ)
        return (EINVAL);
    mtx_lock(&reply->dr_lock);
    if (!cap->armed) {
        mtx_unlock(&reply->dr_lock);
        return (EAGAIN);
    }
    mtx_unlock(&reply->dr_lock);
    door_reply_watch_register(reply);
    mtx_lock(&reply->dr_lock);
    refcount_acquire(&reply->dr_refs);
    kn->kn_hook = reply;
    kn->kn_fop = &door_reply_filter;
    knlist_add(&reply->dr_knlist, kn, 1);
    mtx_unlock(&reply->dr_lock);
    return (0);
}
static int
door_reply_cap_poll(struct file *fp, int events,
    struct ucred *cred __unused, struct thread *td)
{
    struct door_reply_cap *cap = fp->f_data;
    struct door_forward_reply *reply = cap->reply;
    int ready;
    mtx_lock(&reply->dr_lock);
    if (!cap->armed) {
        mtx_unlock(&reply->dr_lock);
        return (POLLERR);
    }
    mtx_unlock(&reply->dr_lock);
    door_reply_watch_register(reply);
    mtx_lock(&reply->dr_lock);
    ready = reply->dr_done && !reply->dr_publishing ?
        events & (POLLIN | POLLRDNORM) : 0;
    if (reply->dr_done && !reply->dr_publishing && reply->dr_receiver_lost)
        ready |= POLLHUP;
    if (ready == 0)
        selrecord(td, &reply->dr_sel);
    mtx_unlock(&reply->dr_lock);
    return (ready);
}
/* Distinct fileops: door_file_is_door() rejects this as a service endpoint. */
static const struct fileops door_reply_cap_fileops = {
	.fo_read = invfo_rdwr,
	.fo_write = invfo_rdwr,
	.fo_truncate = invfo_truncate,
	.fo_ioctl = invfo_ioctl,
	.fo_poll = door_reply_cap_poll,
	.fo_kqfilter = door_reply_cap_kqfilter,
	.fo_stat = door_reply_cap_stat,
	.fo_close = door_reply_cap_close,
	.fo_chmod = invfo_chmod,
	.fo_chown = invfo_chown,
	.fo_sendfile = invfo_sendfile,
	.fo_fill_kinfo = door_reply_cap_fill_kinfo,
	.fo_flags = DFLAG_PASSABLE,
};

int
door_reply_export_bound(struct thread *td,
    const struct door_ioc_reply_export *arg, int *fdp)
{
	struct door_server_binding *ds;
	struct door_forward_reply *reply;
	struct door_reply_cap *cap;
	struct door_call *parent;
	struct door *source;
	struct file *fp;
	int error, fd;

	if (arg->dire_version != DOOR_ABI_VERSION || arg->dire_flags != 0 ||
	    arg->dire_call_id == 0)
		return (EINVAL);
	ds = td->td_door_server;
	if (ds == NULL || ds->ds_td != td || !ds->ds_linked ||
	    !ds->ds_door_ref || ds->ds_door == NULL)
		return (EPERM);

	source = ds->ds_door;
	mtx_lock(&source->d_lock);
	parent = ds->ds_call;
	if (parent == NULL || parent->dc_id != arg->dire_call_id ||
	    parent->dc_state != DOOR_CALL_ACTIVE) {
		mtx_unlock(&source->d_lock);
		return (ECANCELED);
	}
	door_call_hold(parent);
	door_hold(source);
	reply = parent->dc_forward_reply;
	if (reply != NULL)
		refcount_acquire(&reply->dr_refs);
	mtx_unlock(&source->d_lock);
	if (reply == NULL)
		reply = door_forward_reply_alloc();

	mtx_lock(&reply->dr_lock);
	door_reply_resource_bind_locked(reply, source, parent);
	mtx_unlock(&reply->dr_lock);
	cap = malloc(sizeof(*cap), M_DOORFS, M_WAITOK | M_ZERO);
	cap->reply = reply;
	cap->source_pin = source; /* transferred to the file even on rollback */
	error = falloc_noinstall(td, &fp);
	if (error != 0) {
		door_forward_reply_drop(reply);
		door_drop(source);
		free(cap, M_DOORFS);
		goto out;
	}
	finit(fp, FWRITE, DTYPE_DOOR, cap, &door_reply_cap_fileops);
	/* Install before detaching: EMFILE must preserve the live callback.
	 * Until commit, aliases can only observe EAGAIN; our fp reference stops
	 * last-close from running before validation and ownership transfer. */
	error = finstall(td, fp, &fd, O_CLOEXEC, NULL);
	if (error != 0) {
		fdrop(fp, td);
		goto out;
	}

	mtx_lock(&source->d_lock);
	mtx_lock(&reply->dr_lock);
	if (reply->dr_done || ds->ds_call != parent ||
	    parent->dc_state != DOOR_CALL_ACTIVE)
		error = ECANCELED;
	else if (source->d_revoked || source->d_orphaning)
		error = EBADF;
	else if ((source->d_attributes & DOOR_ALLOW_DEFER) == 0)
		error = EPERM;
	else if (parent->dc_type != DOOR_CALL_RPC ||
	    (parent->dc_oneway && !parent->dc_async) ||
	    (parent->dc_async && parent->dc_forward_reply == NULL &&
	    (!parent->dc_async_reserved || parent->dc_async_target == NULL)) ||
	    parent->dc_shm_region != NULL || parent->dc_early_dispatch ||
	    parent->dc_request_fds.df_count != 0)
		error = ENOTSUP;
	else {
		error = 0;
		if (parent->dc_forward_reply == NULL) {
			refcount_acquire(&reply->dr_refs);
			parent->dc_forward_reply = reply;
			parent->dc_forward_detached = true;
			if (parent->dc_async) {
				door_call_hold(parent);
				reply->dr_async_origin = parent;
				reply->dr_async_source = source;
				door_hold(source);
			} else {
				reply->dr_client = parent->dc_client_td;
				reply->dr_peer = parent->dc_server_td;
				reply->dr_wchan = &parent->dc_cv;
				reply->dr_legacy_cv = &parent->dc_cv;
			}
			reply->dr_accept_desc = (source->d_attributes & DOOR_REFUSE_DESC) == 0 &&
			    (!parent->dc_async || parent->dc_async_reply_desc);
			reply->dr_desc_max = source->d_desc_max;
			reply->dr_min = source->d_data_min;
			reply->dr_max = MIN(source->d_data_max, DOOR_FORWARD_DATA_MAX);
		} else {
			TAILQ_REMOVE(&source->d_active, parent, dc_link);
			door_call_id_remove_locked(source, parent);
			source->d_active_count--;
			parent->dc_state = DOOR_CALL_DONE;
		}
		door_forward_reply_retarget_locked(reply, NULL);
		parent->dc_server_delivered = true;
		parent->dc_server_td = NULL;
		ds->ds_call = NULL;
		door_server_set_waiting_locked(source, ds, false);
		cap->armed = true;
	}
	mtx_unlock(&reply->dr_lock);
	mtx_unlock(&source->d_lock);
	if (error == 0) {
		door_call_drop(parent); /* old server ownership */
		*fdp = fd;
	} else {
		fdclose(td, fp, fd);
	}
	fdrop(fp, td);
out:
	door_call_drop(parent); /* pin across allocation and installation */
	return (error);
}

int
door_reply_send_fd(struct thread *td, int fd,
    const struct door_ioc_reply_send *arg)
{
	cap_rights_t rights;
	struct door_reply_cap *cap;
	struct file *fp;
	uint8_t *data;
	size_t size;
	int error;

	if (arg->dirs_version != DOOR_ABI_VERSION || arg->dirs_flags != 0 ||
	    arg->dirs_reserved != 0 || arg->dirs_status < 0 ||
	    (arg->dirs_status != 0 && arg->dirs_size != 0))
		return (EINVAL);
	if (arg->dirs_size > DOOR_FORWARD_DATA_MAX)
		return (EMSGSIZE);
	if (arg->dirs_size != 0 && arg->dirs_ptr == 0)
		return (EFAULT);
	error = fget(td, fd, cap_rights_init_one(&rights, CAP_WRITE), &fp);
	if (error != 0)
		return (error);
	if (fp->f_ops != &door_reply_cap_fileops) {
		fdrop(fp, td);
		return (EINVAL);
	}
	cap = fp->f_data;
	size = (size_t)arg->dirs_size;
	data = NULL;
	if (size != 0) {
		data = malloc(size, M_DOORFS, M_WAITOK);
		error = copyin((const void *)(uintptr_t)arg->dirs_ptr, data, size);
	} else {
		error = 0;
	}
	if (error == 0)
		error = door_reply_cap_publish(cap, arg->dirs_status, &data, size);
	if (data != NULL)
		free(data, M_DOORFS);
	fdrop(fp, td);
	return (error);
}

/* Descriptor reply admission never waits for receiver execution. Capture may
 * fail without consuming the right. Once dr_done wins, MOVE is irrevocable;
 * dr_publishing prevents sync clients observing FDs before source close. */
/* Shared descriptor publication for detached reply FDs and native-forward
 * RETURN. Caller retains inputs on failure; success consumes the captured
 * bundle/data. MOVE closes in the sender thread before receiver visibility. */
static void
door_reply_finish_fds(struct door_forward_reply *reply, struct thread *td,
    struct door_call *origin, int status, uint8_t **datap, size_t size,
    struct door_fd_bundle *fdsp, bool move_committed)
{
    struct door_async_batch batch;
    struct door *source = reply->dr_async_source;
    struct door_fd_bundle fds = *fdsp;
    uint8_t *data = *datap;

    door_reply_watch_finish(reply);
    /* No endpoint/reply locks across close: close may recursively revoke. */
    if (!move_committed)
        door_fd_bundle_move_sources(td, NULL, NULL, &fds);
    if (origin != NULL) {
        door_async_batch_init(&batch);
        mtx_lock(&source->d_lock);
        if (fds.df_count != 0) {
            origin->dc_reply_fds = fds;
            door_gc_bundle_publish(origin->dc_reply_fds.df_gc);
            bzero(&fds, sizeof(fds));
            origin->dc_reply_admitted = true;
            origin->dc_reply_move_done = true;
            origin->dc_async_source = source;
            door_hold(origin->dc_async_source);
        }
        /* Complete removes the active ID, then its task owns a reference. */
        door_call_hold(origin);
        door_forward_async_complete_locked(source, origin,
            status, data, size, &batch);
        data = NULL;
        if (origin->dc_reply_admitted) {
            TAILQ_INSERT_TAIL(&source->d_async_replies, origin,
                dc_async_reply_link);
            door_call_id_insert_locked(source, origin);
        }
        mtx_unlock(&source->d_lock);
        mtx_lock(&reply->dr_lock);
        reply->dr_publishing = false;
        (void)door_forward_reply_wake_locked(reply, false);
        mtx_unlock(&reply->dr_lock);
        door_async_batch_flush(&batch);
        door_call_drop(origin);
    } else {
        mtx_lock(&reply->dr_lock);
        reply->dr_data = data;
        reply->dr_size = size;
        reply->dr_fds = fds;
        data = NULL;
        bzero(&fds, sizeof(fds));
        reply->dr_publishing = false;
        (void)door_forward_reply_wake_locked(reply, false);
        mtx_unlock(&reply->dr_lock);
    }
    *datap = data;
    *fdsp = fds;
}

static int
door_reply_publish_fds(struct door_forward_reply *reply, struct thread *td,
    struct door_reply_cap *cap, int status, uint8_t **datap, size_t size,
    struct door_fd_bundle *fdsp)
{
    struct door_call *origin = NULL;
    struct door_fd_bundle fds = *fdsp;
    uint8_t *data = *datap;
    int error = 0;

    mtx_lock(&reply->dr_lock);
    if (cap != NULL && !cap->armed)
        error = EAGAIN;
    else if (reply->dr_done)
        error = EALREADY;
    else if (reply->dr_ool_busy)
        error = EBUSY;
    else if (fds.df_count != 0 && !reply->dr_accept_desc)
        error = ENOTSUP;
    else if (fds.df_count > reply->dr_desc_max ||
        (status == 0 && (size < reply->dr_min || size > reply->dr_max)))
        error = EMSGSIZE;
    else
        error = door_reply_resource_guard_locked(reply, &fds, NULL);
    if (error == 0) {
        reply->dr_done = true;
        reply->dr_publishing = true;
        reply->dr_error = status;
        origin = reply->dr_async_origin;
        reply->dr_async_origin = NULL;
    }
    mtx_unlock(&reply->dr_lock);
    if (error != 0)
        goto out;

    door_reply_finish_fds(reply, td, origin, status, &data, size, &fds, false);
out:
    *datap = data;
    *fdsp = fds;
    return (error);
}

int
door_reply_send_desc_fd(struct thread *td, int fd,
    const struct door_ioc_reply_send_desc *arg)
{
    const struct door_ioc_reply_send *send;
    struct door_forward_reply *reply;
    struct door_reply_cap *cap;
    struct door_fd_bundle fds;
    struct file *fp;
    cap_rights_t rights;
    uint8_t *data;
    size_t size;
    int error;

    send = &arg->dirsd_reply;
    if (send->dirs_version != DOOR_ABI_VERSION || send->dirs_flags != 0 ||
        send->dirs_reserved != 0 || arg->dirsd_reserved != 0 ||
        send->dirs_status < 0 ||
        (send->dirs_status != 0 && (send->dirs_size != 0 || arg->dirsd_count != 0)))
        return (EINVAL);
    if (arg->dirsd_count > DOOR_MAX_DESC)
        return (E2BIG);
    if (send->dirs_size > DOOR_FORWARD_DATA_MAX)
        return (EMSGSIZE);
    if (send->dirs_size != 0 && send->dirs_ptr == 0)
        return (EFAULT);
    error = fget(td, fd, cap_rights_init_one(&rights, CAP_WRITE), &fp);
    if (error != 0)
        return (error);
    if (fp->f_ops != &door_reply_cap_fileops) {
        fdrop(fp, td);
        return (EINVAL);
    }
    cap = fp->f_data;
    reply = cap->reply;
    bzero(&fds, sizeof(fds));
    data = NULL;
    size = (size_t)send->dirs_size;
    error = door_fd_bundle_capture(td, arg->dirsd_desc_ptr, arg->dirsd_count,
        -1, &fds);
    if (error == 0 && size != 0) {
        data = malloc(size, M_DOORFS, M_WAITOK);
        error = copyin((const void *)(uintptr_t)send->dirs_ptr, data, size);
    }
    if (error != 0)
        goto out;
    error = door_reply_publish_fds(reply, td, cap, send->dirs_status,
        &data, size, &fds);
out:
    door_fd_bundle_drop(&fds, td);
    if (data != NULL)
        free(data, M_DOORFS);
    fdrop(fp, td);
    return (error);
}

static void door_fd_bundle_prepend_ool(struct door_fd_bundle *);

/* MAKE source endpoint locks precede dr_lock, as in native forwarding.
 * No parent endpoint liveness check: a detached reply survives service revoke. */
int
door_reply_cap_array_fd(struct thread *td, int fd,
    const struct door_ioc_reply_cap_array *arg)
{
    struct door_cap_array_txn *txn = NULL;
    struct door_forward_reply *reply;
    struct door_reply_cap *cap;
    struct door_call *origin = NULL;
    struct door_fd_bundle fds;
    struct file *fp;
    cap_rights_t rights;
    uint8_t *data = NULL;
    size_t size;
    int error;

    if (arg->dirca_version != DOOR_ABI_VERSION || arg->dirca_flags != 0 ||
        arg->dirca_reserved != 0 || (arg->dirca_count == 0) != (arg->dirca_entries == 0) ||
        (arg->dirca_size != 0 && arg->dirca_data == 0))
        return (EINVAL);
    if (arg->dirca_count > DOOR_CAP_ARRAY_MAX)
        return (E2BIG);
    if (arg->dirca_size > DOOR_FORWARD_DATA_MAX)
        return (EMSGSIZE);
    error = fget(td, fd, cap_rights_init_one(&rights, CAP_WRITE), &fp);
    if (error != 0)
        return (error);
    if (fp->f_ops != &door_reply_cap_fileops) {
        fdrop(fp, td);
        return (EINVAL);
    }
    cap = fp->f_data;
    reply = cap->reply;
    bzero(&fds, sizeof(fds));
    mtx_lock(&reply->dr_lock);
    error = cap->armed ? 0 : EAGAIN;
    mtx_unlock(&reply->dr_lock);
    if (error != 0)
        goto out;
    door_reply_watch_register(reply);
    size = (size_t)arg->dirca_size;
    if (size != 0) {
        data = malloc(size, M_DOORFS, M_WAITOK);
        error = copyin((const void *)(uintptr_t)arg->dirca_data, data, size);
        if (error != 0)
            goto out;
    }
    error = door_cap_array_prepare(td, arg->dirca_entries, arg->dirca_count, NULL, &txn);
    if (error != 0)
        goto out;
    door_fd_bundle_prepend_ool(&fds);
    fds.df_files[0] = door_cap_array_txn_file(txn);
    error = door_cap_array_txn_lock(td, txn);
    if (error != 0)
        goto out;
    mtx_lock(&reply->dr_lock);
    if (!cap->armed)
        error = EAGAIN;
    else if (reply->dr_done)
        error = EALREADY;
    else if (reply->dr_ool_busy)
        error = EBUSY;
    else if (!reply->dr_accept_desc)
        error = ENOTSUP;
    else if (reply->dr_desc_max == 0 || size < reply->dr_min || size > reply->dr_max)
        error = EMSGSIZE;
    else
        error = door_reply_resource_guard_locked(reply, &fds, txn);
    if (error == 0) {
        door_cap_array_commit_locked(txn);
        reply->dr_done = true;
        reply->dr_publishing = true;
        reply->dr_error = 0;
        origin = reply->dr_async_origin;
        reply->dr_async_origin = NULL;
    }
    mtx_unlock(&reply->dr_lock);
    door_cap_array_txn_unlock(txn);
    if (error != 0)
        goto out;
    /* No failure after joint acceptance; publishing hides all sources' closes. */
    door_cap_array_finish(td, txn);
    door_reply_finish_fds(reply, td, origin, 0, &data, size, &fds, true);
out:
    door_fd_bundle_drop(&fds, td);
    free(data, M_DOORFS);
    door_cap_array_txn_drop(td, txn);
    fdrop(fp, td);
    return (error);
}

/* Reservation excludes competing publishers, not receiver cancellation. A
 * cancellation after acceptance may discard a successfully consumed reply,
 * but cannot turn it into an error that would falsely promise source ownership. */
static int
door_reply_publish_ool(struct door_forward_reply *reply, struct thread *td,
    struct door_reply_cap *cap, uint8_t **datap, size_t size,
    struct door_fd_bundle *fds, uint64_t source, uint64_t source_size,
    const struct door_ool_batch *batch)
{
    struct door_call *origin;
    int error;

    mtx_lock(&reply->dr_lock);
    if (!cap->armed) {
        mtx_unlock(&reply->dr_lock);
        return (EAGAIN);
    }
    mtx_unlock(&reply->dr_lock);
    door_reply_watch_register(reply);
    mtx_lock(&reply->dr_lock);
    if (!cap->armed)
        error = EAGAIN;
    else if (reply->dr_done)
        error = EALREADY;
    else if (reply->dr_ool_busy)
        error = EBUSY;
    else if (!reply->dr_accept_desc && fds->df_count != 0)
        error = ENOTSUP;
    else if (fds->df_count > reply->dr_desc_max ||
        size < reply->dr_min || size > reply->dr_max)
        error = EMSGSIZE;
    else
        error = door_reply_resource_guard_locked(reply, fds, NULL);
    if (error == 0)
        reply->dr_ool_busy = true;
    mtx_unlock(&reply->dr_lock);
    if (error != 0)
        return (error);

    if (batch != NULL)
        error = door_ool_consumev_files(td, batch->ranges, batch->count, fds->df_files);
    else
        error = door_ool_consume_file(td, source, source_size, &fds->df_files[0]);
    if (error != 0) {
        mtx_lock(&reply->dr_lock);
        reply->dr_ool_busy = false;
        mtx_unlock(&reply->dr_lock);
        door_reply_watch_finish(reply);
        return (error);
    }
    /* No reply or endpoint lock across source closes. After consume, success
     * is final even if cancellation or target loss already won the reply. */
    door_fd_bundle_move_sources(td, NULL, NULL, fds);
    for (uint32_t n = 0; n < fds->df_count; n++)
        fds->df_flags[n] &= ~DOOR_DESC_F_MOVE;
    mtx_lock(&reply->dr_lock);
    reply->dr_ool_busy = false;
    if (reply->dr_done) {
        mtx_unlock(&reply->dr_lock);
        door_reply_watch_finish(reply);
        return (0); /* Caller discards its now-consumed local bundle. */
    }
    reply->dr_done = true;
    reply->dr_publishing = true;
    reply->dr_error = 0;
    origin = reply->dr_async_origin;
    reply->dr_async_origin = NULL;
    mtx_unlock(&reply->dr_lock);
    door_reply_finish_fds(reply, td, origin, 0, datap, size, fds, true);
    return (0);
}

static int
door_reply_ool_consume_impl(struct thread *td, int fd,
    const struct door_ioc_reply_ool *arg, const struct door_ool_batch *batch)
{
    const struct door_ioc_reply_send_desc *desc = &arg->diroo_reply;
    const struct door_ioc_reply_send *send = &desc->dirsd_reply;
    struct door_reply_cap *cap;
    struct door_fd_bundle fds;
    struct file *fp;
    cap_rights_t rights;
    uint8_t *data = NULL;
    uint32_t ool_count = batch != NULL ? batch->count : 1;
    int error;

    if (send->dirs_version != DOOR_ABI_VERSION || send->dirs_flags != 0 ||
        send->dirs_reserved != 0 || send->dirs_status != 0 ||
        desc->dirsd_reserved != 0)
        return (EINVAL);
    if (ool_count > DOOR_OOL_CONSUMEV_MAX || desc->dirsd_count > DOOR_MAX_DESC - ool_count)
        return (E2BIG);
    if (send->dirs_size > DOOR_FORWARD_DATA_MAX || arg->diroo_size > DOOR_OOL_DATA_MAX)
        return (EMSGSIZE);
    error = fget(td, fd, cap_rights_init_one(&rights, CAP_WRITE), &fp);
    if (error != 0)
        return (error);
    if (fp->f_ops != &door_reply_cap_fileops) {
        fdrop(fp, td);
        return (EINVAL);
    }
    cap = fp->f_data;
    bzero(&fds, sizeof(fds));
    error = door_fd_bundle_capture(td, desc->dirsd_desc_ptr, desc->dirsd_count,
        -1, &fds);
    if (error == 0 && send->dirs_size != 0) {
        data = malloc(send->dirs_size, M_DOORFS, M_WAITOK);
        error = copyin((const void *)(uintptr_t)send->dirs_ptr, data, send->dirs_size);
    }
    if (error == 0) {
        for (uint32_t i = 0; i < ool_count; i++)
            door_fd_bundle_prepend_ool(&fds);
        error = door_reply_publish_ool(cap->reply, td, cap, &data, send->dirs_size,
            &fds, arg->diroo_source, arg->diroo_size, batch);
    }
    door_fd_bundle_drop(&fds, td);
    free(data, M_DOORFS);
    fdrop(fp, td);
    return (error);
}

int
door_reply_ool_consume_fd(struct thread *td, int fd,
    const struct door_ioc_reply_ool *arg)
{
    return (door_reply_ool_consume_impl(td, fd, arg, NULL));
}

int
door_reply_ool_consumev_fd(struct thread *td, int fd,
    const struct door_ioc_reply_oolv *arg, const struct door_ool_batch *batch)
{
    struct door_ioc_reply_ool legacy = { .diroo_reply = arg->dirov_reply };

    return (door_reply_ool_consume_impl(td, fd, &legacy, batch));
}


/* Acceptance-only bound RETURN. All ownership/state checks precede joint
 * array/continuation commit; request buffers and binding survive every refusal. */
int
door_return_cap_array_bound(struct thread *td,
    const struct door_ioc_return_cap_array *arg)
{
    const struct door_ioc_reply_cap_array *send = &arg->dirtca_reply;
    struct door_cap_array_txn *txn = NULL;
    struct door_server_binding *ds;
    struct door_forward_reply *reply;
    struct door_fd_bundle fds;
    struct door_call *call, *origin = NULL;
    struct door *source;
    uint8_t *data = NULL;
    bool root;
    size_t size;
    int error;

    if (send->dirca_version != DOOR_ABI_VERSION || send->dirca_flags != 0 ||
        send->dirca_reserved != 0 || arg->dirtca_call_id == 0 ||
        (send->dirca_count == 0) != (send->dirca_entries == 0) ||
        (send->dirca_size != 0 && send->dirca_data == 0))
        return (EINVAL);
    if (send->dirca_count > DOOR_CAP_ARRAY_MAX)
        return (E2BIG);
    if (send->dirca_size > DOOR_FORWARD_DATA_MAX)
        return (EMSGSIZE);
    ds = td->td_door_server;
    if (ds == NULL || ds->ds_td != td || !ds->ds_linked ||
        !ds->ds_door_ref || ds->ds_door == NULL)
        return (EPERM);
    source = ds->ds_door;
    mtx_lock(&source->d_lock);
    call = ds->ds_call;
    if (call == NULL || call->dc_id != arg->dirtca_call_id) {
        mtx_unlock(&source->d_lock);
        return (EINVAL);
    }
    door_call_hold(call);
    reply = call->dc_forward_reply;
    root = reply == NULL;
    if (reply != NULL)
        refcount_acquire(&reply->dr_refs);
    mtx_unlock(&source->d_lock);
    if (root)
        reply = door_forward_reply_alloc();
    mtx_lock(&reply->dr_lock);
    door_reply_resource_bind_locked(reply, source, call);
    mtx_unlock(&reply->dr_lock);
    bzero(&fds, sizeof(fds));
    size = (size_t)send->dirca_size;
    if (size != 0) {
        data = malloc(size, M_DOORFS, M_WAITOK);
        error = copyin((const void *)(uintptr_t)send->dirca_data, data, size);
        if (error != 0)
            goto out;
    }
    if (root && call->dc_async && call->dc_async_target != NULL) {
        mtx_lock(&call->dc_async_target->d_lock);
        error = call->dc_async_target->d_revoked ? ECANCELED : 0;
        mtx_unlock(&call->dc_async_target->d_lock);
        if (error != 0)
            goto out;
    }
    error = door_cap_array_prepare(td, send->dirca_entries, send->dirca_count,
        source, &txn);
    if (error != 0)
        goto out;
    if (root && call->dc_async && call->dc_async_target != NULL) {
        /* The completion belongs to the original client, not the server. */
        error = door_cap_array_txn_add_endpoint(txn, call->dc_async_target);
        if (error != 0)
            goto out;
    }
    door_fd_bundle_prepend_ool(&fds);
    fds.df_files[0] = door_cap_array_txn_file(txn);
    error = door_cap_array_txn_lock(td, txn);
    if (error != 0)
        goto out;
    mtx_lock(&reply->dr_lock);
    if (ds->ds_call != call || call->dc_state != DOOR_CALL_ACTIVE || reply->dr_done)
        error = ECANCELED;
    else if (call->dc_type != DOOR_CALL_RPC ||
        atomic_load_acq_int(&call->dc_request_ready) == 0 ||
        (call->dc_oneway && (!call->dc_async || !call->dc_server_delivered)) ||
        call->dc_forward_detached || call->dc_shm_region != NULL ||
        (root && call->dc_async && (!call->dc_async_reply_desc ||
        !call->dc_async_reserved || call->dc_async_target == NULL)))
        error = ENOTSUP;
    else if (reply->dr_ool_busy)
        error = EBUSY;
    else
        error = door_check_limits_locked(source, size, 1);
    if (error == 0 && root) {
        reply->dr_accept_desc = (source->d_attributes & DOOR_REFUSE_DESC) == 0;
        reply->dr_desc_max = source->d_desc_max;
        reply->dr_min = source->d_data_min;
        reply->dr_max = MIN(source->d_data_max, DOOR_FORWARD_DATA_MAX);
    }
    if (error == 0 && !reply->dr_accept_desc)
        error = ENOTSUP;
    if (error == 0 && (reply->dr_desc_max == 0 || size < reply->dr_min || size > reply->dr_max))
        error = EMSGSIZE;
    if (error == 0)
        error = door_reply_resource_guard_locked(reply, &fds, txn);
    if (error == 0) {
        door_cap_array_commit_locked(txn);
        if (root) {
            refcount_acquire(&reply->dr_refs);
            call->dc_forward_reply = reply;
            call->dc_forward_detached = true;
            if (call->dc_async) {
                door_call_hold(call);
                reply->dr_async_origin = call;
                reply->dr_async_source = source;
                door_hold(source);
            } else {
                reply->dr_client = call->dc_client_td;
                reply->dr_peer = call->dc_server_td;
                reply->dr_wchan = &call->dc_cv;
                reply->dr_legacy_cv = &call->dc_cv;
            }
        } else {
            TAILQ_REMOVE(&source->d_active, call, dc_link);
            door_call_id_remove_locked(source, call);
            source->d_active_count--;
            call->dc_state = DOOR_CALL_DONE;
        }
        ds->ds_call = NULL;
        call->dc_server_td = NULL;
        door_server_set_waiting_locked(source, ds, false);
        reply->dr_done = true;
        reply->dr_publishing = true;
        reply->dr_error = 0;
        origin = reply->dr_async_origin;
        reply->dr_async_origin = NULL;
    }
    mtx_unlock(&reply->dr_lock);
    door_cap_array_txn_unlock(txn);
    if (error != 0)
        goto out;
    /* Nothing fallible follows acceptance. Sources close without queue locks. */
    door_cap_array_finish(td, txn);
    door_reply_finish_fds(reply, td, origin, 0, &data, size, &fds, true);
    door_call_drop(call); /* former SERVER ownership */
out:
    door_fd_bundle_drop(&fds, td);
    free(data, M_DOORFS);
    door_cap_array_txn_drop(td, txn);
    door_forward_reply_drop(reply);
    door_call_drop(call); /* local pin */
    return (error);
}

/* Bound consume returns acceptance only, never the next request. Until VM
 * commit the assignment is unchanged, so capture failures can retry RETURN.
 * The current thread owns its binding; delivered calls retain SERVER through
 * revoke/cancel. A local call pin also covers completion/receiver teardown. */
static int
door_return_ool_consume_impl(struct thread *td,
    const struct door_ioc_return_ool *arg, const struct door_ool_batch *batch)
{
    const struct door_ioc_reply_ool *ool = &arg->dirt_reply;
    const struct door_ioc_reply_send_desc *desc = &ool->diroo_reply;
    const struct door_ioc_reply_send *send = &desc->dirsd_reply;
    struct door_server_binding *ds;
    struct door_forward_reply *reply;
    struct door_fd_bundle fds;
    struct door_call *call, *origin;
    struct door *source;
    uint8_t *data;
    uint32_t ool_count = batch != NULL ? batch->count : 1;
    bool root, publish, detached;
    int error;

    if (send->dirs_version != DOOR_ABI_VERSION || send->dirs_flags != 0 ||
        send->dirs_reserved != 0 || send->dirs_status != 0 ||
        desc->dirsd_reserved != 0 || arg->dirt_call_id == 0)
        return (EINVAL);
    if (ool_count > DOOR_OOL_CONSUMEV_MAX || desc->dirsd_count > DOOR_MAX_DESC - ool_count)
        return (E2BIG);
    if (send->dirs_size > DOOR_FORWARD_DATA_MAX || ool->diroo_size > DOOR_OOL_DATA_MAX)
        return (EMSGSIZE);
    ds = td->td_door_server;
    if (ds == NULL || ds->ds_td != td || !ds->ds_linked ||
        !ds->ds_door_ref || ds->ds_door == NULL)
        return (EPERM);
    source = ds->ds_door;
    mtx_lock(&source->d_lock);
    call = ds->ds_call;
    if (call == NULL || call->dc_id != arg->dirt_call_id) {
        mtx_unlock(&source->d_lock);
        return (EINVAL);
    }
    door_call_hold(call);
    reply = call->dc_forward_reply;
    root = reply == NULL;
    if (reply != NULL)
        refcount_acquire(&reply->dr_refs);
    mtx_unlock(&source->d_lock);
    if (root)
        reply = door_forward_reply_alloc();
    mtx_lock(&reply->dr_lock);
    door_reply_resource_bind_locked(reply, source, call);
    mtx_unlock(&reply->dr_lock);
    data = NULL;
    bzero(&fds, sizeof(fds));
    error = door_fd_bundle_capture(td, desc->dirsd_desc_ptr,
        desc->dirsd_count, -1, &fds);
    if (error == 0 && send->dirs_size != 0) {
        data = malloc(send->dirs_size, M_DOORFS, M_WAITOK);
        error = copyin((const void *)(uintptr_t)send->dirs_ptr, data, send->dirs_size);
    }
    if (error != 0)
        goto out;
    for (uint32_t i = 0; i < ool_count; i++)
        door_fd_bundle_prepend_ool(&fds);
    if (root && call->dc_async && call->dc_async_target != NULL) {
        mtx_lock(&call->dc_async_target->d_lock);
        error = call->dc_async_target->d_revoked ? ECANCELED : 0;
        mtx_unlock(&call->dc_async_target->d_lock);
        if (error != 0)
            goto out;
    }

    mtx_lock(&source->d_lock);
    mtx_lock(&reply->dr_lock);
    if (ds->ds_call != call || call->dc_state != DOOR_CALL_ACTIVE || reply->dr_done)
        error = ECANCELED;
    else if (source->d_revoked || source->d_orphaning)
        error = EBADF;
    else if (call->dc_type != DOOR_CALL_RPC ||
        atomic_load_acq_int(&call->dc_request_ready) == 0 ||
        (call->dc_oneway && (!call->dc_async || !call->dc_server_delivered)) ||
        call->dc_forward_detached ||
        call->dc_shm_region != NULL ||
        (root && call->dc_async && ((!call->dc_async_reply_desc && fds.df_count != 0) ||
        !call->dc_async_reserved || call->dc_async_target == NULL)))
        error = ENOTSUP;
    else if (reply->dr_ool_busy)
        error = EBUSY;
    else
        error = door_check_limits_locked(source, send->dirs_size, fds.df_count);
    if (error == 0 && root) {
        reply->dr_accept_desc = (source->d_attributes & DOOR_REFUSE_DESC) == 0;
        reply->dr_desc_max = source->d_desc_max;
        reply->dr_min = source->d_data_min;
        reply->dr_max = MIN(source->d_data_max, DOOR_FORWARD_DATA_MAX);
    }
    if (error == 0 && !reply->dr_accept_desc && fds.df_count != 0)
        error = ENOTSUP;
    if (error == 0 && (fds.df_count > reply->dr_desc_max ||
        send->dirs_size < reply->dr_min || send->dirs_size > reply->dr_max))
        error = EMSGSIZE;
    if (error == 0)
        error = door_reply_resource_guard_locked(reply, &fds, NULL);
    if (error == 0)
        reply->dr_ool_busy = true;
    mtx_unlock(&reply->dr_lock);
    mtx_unlock(&source->d_lock);
    if (error != 0)
        goto out;

    if (batch != NULL)
        error = door_ool_consumev_files(td, batch->ranges, batch->count, fds.df_files);
    else
        error = door_ool_consume_file(td, ool->diroo_source, ool->diroo_size,
            &fds.df_files[0]);
    if (error != 0) {
        mtx_lock(&reply->dr_lock);
        reply->dr_ool_busy = false;
        mtx_unlock(&reply->dr_lock);
        goto out;
    }
    /* From this point no error may be returned: even a canceled reply has
     * accepted source ownership. Source closes never run under either lock. */
    door_fd_bundle_move_sources(td, NULL, NULL, &fds);
    for (uint32_t n = 0; n < fds.df_count; n++)
        fds.df_flags[n] &= ~DOOR_DESC_F_MOVE;
    origin = NULL;
    detached = false;
    mtx_lock(&source->d_lock);
    mtx_lock(&reply->dr_lock);
    reply->dr_ool_busy = false;
    publish = ds->ds_call == call && call->dc_state == DOOR_CALL_ACTIVE &&
        !reply->dr_done;
    if (publish && root) {
        /* Link only after VM success. Failed preparation never changes the
         * continuation, cancellation path or request-resource ownership. */
        refcount_acquire(&reply->dr_refs);
        call->dc_forward_reply = reply;
        call->dc_forward_detached = true;
        if (call->dc_async) {
            door_call_hold(call);
            reply->dr_async_origin = call;
            reply->dr_async_source = source;
            door_hold(source);
        } else {
            reply->dr_client = call->dc_client_td;
            reply->dr_peer = call->dc_server_td;
            reply->dr_wchan = &call->dc_cv;
            reply->dr_legacy_cv = &call->dc_cv;
        }
    }
    if (ds->ds_call == call) {
        /* Successful roots retain their ID/active anchor for original CALL
         * collection. Children and already canceled calls leave this service. */
        if (!(publish && root) && (call->dc_state == DOOR_CALL_ACTIVE ||
            call->dc_state == DOOR_CALL_CANCELLED)) {
            TAILQ_REMOVE(&source->d_active, call, dc_link);
            door_call_id_remove_locked(source, call);
            source->d_active_count--;
            if (call->dc_state == DOOR_CALL_ACTIVE)
                call->dc_state = DOOR_CALL_DONE;
        }
        ds->ds_call = NULL;
        call->dc_server_td = NULL;
        door_server_set_waiting_locked(source, ds, false);
        detached = true;
    }
    if (publish) {
        reply->dr_done = true;
        reply->dr_publishing = true;
        reply->dr_error = 0;
        origin = reply->dr_async_origin;
        reply->dr_async_origin = NULL;
    }
    mtx_unlock(&reply->dr_lock);
    mtx_unlock(&source->d_lock);
    if (publish)
        door_reply_finish_fds(reply, td, origin, 0, &data, send->dirs_size,
            &fds, true);
    if (detached)
        door_call_drop(call); /* former SERVER ownership */
    error = 0;
out:
    door_fd_bundle_drop(&fds, td);
    free(data, M_DOORFS);
    door_forward_reply_drop(reply);
    door_call_drop(call); /* local pin */
    return (error);
}

int
door_return_ool_consume_bound(struct thread *td,
    const struct door_ioc_return_ool *arg)
{
    return (door_return_ool_consume_impl(td, arg, NULL));
}

int
door_return_ool_consumev_bound(struct thread *td,
    const struct door_ioc_return_oolv *arg, const struct door_ool_batch *batch)
{
    struct door_ioc_return_ool legacy = {
        .dirt_reply = { .diroo_reply = arg->dirtv_reply.dirov_reply },
        .dirt_call_id = arg->dirtv_call_id
    };

    return (door_return_ool_consume_impl(td, &legacy, batch));
}

/* An armed reply loses its receiver independently of service revoke. */
static void
door_reply_receiver_lost(struct door_forward_reply *reply, int reason)
{
    struct door_async_batch batch;
    struct door_call *origin;
    origin = NULL;
    mtx_lock(&reply->dr_lock);
    if (!reply->dr_done) {
        reply->dr_done = true;
        reply->dr_receiver_lost = true;
        reply->dr_error = reason;
        origin = reply->dr_async_origin;
        reply->dr_async_origin = NULL;
        (void)door_forward_reply_wake_locked(reply, false);
    }
    mtx_unlock(&reply->dr_lock);
    door_reply_watch_finish(reply);
    if (origin != NULL) {
        door_async_batch_init(&batch);
        mtx_lock(&reply->dr_async_source->d_lock);
        door_forward_async_complete_locked(reply->dr_async_source, origin,
            reason, NULL, 0, &batch);
        mtx_unlock(&reply->dr_async_source->d_lock);
        door_async_batch_flush(&batch);
    }
}

int
door_reply_watch_fd(struct thread *td, int fd, struct door_ioc_reply_watch *arg)
{
    struct door_reply_cap *cap;
    struct door_forward_reply *reply;
    cap_rights_t rights;
    struct file *fp;
    int error;
    error = fget(td, fd, cap_rights_init_one(&rights, CAP_EVENT), &fp);
    if (error != 0)
        return (error);
    if (fp->f_ops != &door_reply_cap_fileops) {
        fdrop(fp, td);
        return (EINVAL);
    }
    cap = fp->f_data;
    reply = cap->reply;
    mtx_lock(&reply->dr_lock);
    if (!cap->armed) {
        mtx_unlock(&reply->dr_lock);
        fdrop(fp, td);
        return (EAGAIN);
    }
    mtx_unlock(&reply->dr_lock);
    door_reply_watch_register(reply);
    mtx_lock(&reply->dr_lock);
    error = cap->armed ? 0 : EAGAIN;
    arg->dirw_state = !reply->dr_done || reply->dr_publishing ?
        DOOR_REPLY_PENDING : reply->dr_receiver_lost ?
        DOOR_REPLY_CLIENT_GONE : DOOR_REPLY_COMPLETED;
    arg->dirw_error = arg->dirw_state == DOOR_REPLY_PENDING ? 0 : reply->dr_error;
    mtx_unlock(&reply->dr_lock);
    fdrop(fp, td);
    return (error);
}

/* Queue state is the predicate; notifications are only hints. */
void
door_receiver_notify_locked(struct door *door)
{
	door_send_possible_notify_locked(door);
	if (!door->d_receive_manual)
		return;
	mtx_assert(&door->d_lock, MA_OWNED);
	cv_broadcast(&door->d_receive_cv);
	selwakeup(&door->d_receive_sel);
	KNOTE_LOCKED(&door->d_completion_knlist, 0);
	door_receive_set_notify_locked(door);
}

static void
door_receive_trailer_fill_locked(struct door *door, struct door_call *call,
    struct door_receive_trailer *trailer)
{
    mtx_assert(&door->d_lock, MA_OWNED);
    bzero(trailer, sizeof(*trailer));
    trailer->drt_version = DOOR_RECEIVE_TRAILER_VERSION;
    trailer->drt_size = sizeof(*trailer);
    trailer->drt_endpoint = door->d_uniquifier;
    trailer->drt_receive_epoch = door->d_receive_epoch;
    trailer->drt_call_id = call->dc_id;
    trailer->drt_fd_count = call->dc_request_fds.df_count;
    trailer->drt_forward_depth = call->dc_forward_depth;
    if (call->dc_send_once)
        trailer->drt_flags |= DOOR_RECEIVE_TRAILER_NO_REPLY;
    if (call->dc_async)
        trailer->drt_flags |= DOOR_RECEIVE_TRAILER_ASYNC_TRANSPORT;
    if (call->dc_forward_depth != 0)
        trailer->drt_flags |= DOOR_RECEIVE_TRAILER_FORWARDED;
    for (uint32_t i = 0; i < call->dc_request_fds.df_count; i++) {
        if (door_ool_is_file(call->dc_request_fds.df_files[i]))
            trailer->drt_ool_count++;
        else if (door_cap_array_is_file(call->dc_request_fds.df_files[i]))
            trailer->drt_cap_array_count++;
    }
    if (trailer->drt_ool_count != 0)
        trailer->drt_flags |= DOOR_RECEIVE_TRAILER_HAS_OOL;
    if (trailer->drt_cap_array_count != 0)
        trailer->drt_flags |= DOOR_RECEIVE_TRAILER_HAS_CAP_ARRAY;
}

/* No callback/binding exists. Pin one queue head across faultable operations,
 * then atomically detach it into the same reply object used by forwarding.
 * FD installation and both copyouts precede commit; rollback leaves a live
 * request queued unless cancel/revoke independently removed it. */
int
door_receive_request_full(struct door *door, struct thread *td,
    struct door_ioc_receive *arg, void *user_arg, int *fdp,
    struct door_ioc_receive_desc *descriptors, size_t extended_size, uint64_t expected_epoch)
{
    struct door_forward_reply *reply;
    struct door_reply_cap *cap;
    struct door_call *call;
    struct file *fp;
    struct door_kdesc *installed;
    struct door_receive_trailer *trailer = NULL;
    struct door_receive_ool_ctl *ool = NULL;
    struct door_receive_ool *maps = NULL;
    struct door_receive_claim_txn *claims = NULL;
    uint32_t map_count = 0, nmapped = 0;
    size_t record_size;
    uint64_t epoch;
    uint32_t count, capacity, ninstalled;
    bool drop_queue = false, message, claim_locked = false;
    int error, fd;

    if (arg->direc_version != DOOR_ABI_VERSION ||
        (arg->direc_flags & ~(DOOR_RECEIVE_NONBLOCK | DOOR_RECEIVE_WITH_TRAILER | DOOR_RECEIVE_MAP_OOL | DOOR_RECEIVE_CLAIM_RIGHTS)) != 0 ||
        arg->direc_reserved != 0)
        return (EINVAL);
    if ((arg->direc_flags & DOOR_RECEIVE_CLAIM_RIGHTS) != 0 && descriptors == NULL)
        return (EINVAL);
    record_size = descriptors != NULL ? sizeof(*descriptors) : sizeof(*arg);
    if ((arg->direc_flags & DOOR_RECEIVE_MAP_OOL) != 0) {
        if (descriptors == NULL ||
            (arg->direc_flags & DOOR_RECEIVE_WITH_TRAILER) == 0 ||
            (extended_size != sizeof(struct door_ioc_receive_desc_ool) &&
            extended_size != sizeof(struct door_ioc_receive_set_ool) &&
            extended_size != sizeof(struct door_ioc_receive_set_wait_ool)))
            return (EINVAL);
        ool = (void *)((char *)arg + extended_size - sizeof(*ool));
        if (ool->droc_capacity > DOOR_MAX_DESC)
            return (E2BIG);
        if (ool->droc_count != 0 || (ool->droc_capacity != 0 && ool->droc_ptr == 0))
            return (EINVAL);
    }
    if ((arg->direc_flags & DOOR_RECEIVE_WITH_TRAILER) != 0) {
        if (descriptors == NULL ||
            (ool == NULL && extended_size != sizeof(struct door_ioc_receive_desc_trailer) &&
            extended_size != sizeof(struct door_ioc_receive_set_trailer) &&
            extended_size != sizeof(struct door_ioc_receive_set_wait_trailer)))
            return (EINVAL);
        trailer = (void *)((char *)arg +
            extended_size - sizeof(*trailer) - (ool != NULL ? sizeof(*ool) : 0));
        bzero(trailer, sizeof(*trailer));
    } else if (extended_size > sizeof(struct door_ioc_receive_set))
        return (EINVAL);
    if (extended_size != 0) {
        if (extended_size < record_size)
            return (EINVAL);
        record_size = extended_size;
    }
    capacity = descriptors != NULL ? descriptors->dird_capacity : 0;
    if (capacity > DOOR_MAX_DESC)
        return (E2BIG);
    if (capacity != 0 && descriptors->dird_desc_ptr == 0)
        return (EINVAL);
    if (descriptors != NULL)
        descriptors->dird_count = 0;
    installed = NULL;
    ninstalled = 0;
    arg->direc_id = 0;
    arg->direc_size = 0;
    bzero(&arg->direc_cred, sizeof(arg->direc_cred));
    error = door_owner_lock(door, td->td_proc);
    if (error != 0)
        return (error);
    if (!door->d_receive_manual) {
        door_send_possible_notify_locked(door);
        mtx_unlock(&door->d_lock);
        return (EOPNOTSUPP);
    }
    epoch = door->d_receive_epoch;
    if (expected_epoch != 0 && epoch != expected_epoch) {
        error = EPERM;
        goto unlock;
    }
    for (;;) {
        if (door->d_receive_epoch != epoch) {
            error = EPERM;
            goto unlock;
        }
        if (door->d_revoked || door->d_orphaning) {
            error = EBADF;
            goto unlock;
        }
        if (!door->d_receive_busy && !TAILQ_EMPTY(&door->d_pending) &&
            atomic_load_acq_int(&TAILQ_FIRST(&door->d_pending)->dc_request_ready) != 0)
            break;
        if ((arg->direc_flags & DOOR_RECEIVE_NONBLOCK) != 0) {
            error = EAGAIN;
            goto unlock;
        }
        error = cv_wait_sig(&door->d_receive_cv, &door->d_lock);
        if (error != 0)
            goto unlock;
    }
    call = TAILQ_FIRST(&door->d_pending);
    arg->direc_size = call->dc_request.dx_size;
    count = call->dc_request_fds.df_count;
    if (descriptors != NULL)
        descriptors->dird_count = count;
    if (ool != NULL) {
        for (uint32_t i = 0; i < count; i++)
            if (door_ool_is_file(call->dc_request_fds.df_files[i]))
                map_count++;
        ool->droc_count = map_count;
    }
    if (arg->direc_capacity < arg->direc_size || capacity < count ||
        (ool != NULL && ool->droc_capacity < map_count)) {
        door_receiver_notify_locked(door);
        door_send_possible_notify_locked(door);
        mtx_unlock(&door->d_lock);
        error = copyout(arg, user_arg, record_size);
        return (error == 0 ? EMSGSIZE : error);
    }
    KASSERT(call->dc_type == DOOR_CALL_RPC && call->dc_cred != NULL &&
        call->dc_shm_region == NULL,
        ("unsupported request in manual receive queue"));
    door->d_receive_busy = true;
    door_call_hold(call);
    message = call->dc_send_once;
    reply = call->dc_forward_reply;
    if (reply != NULL)
        refcount_acquire(&reply->dr_refs);
    arg->direc_id = call->dc_id;
    door_export_cred(call, &arg->direc_cred);
    if (trailer != NULL) {
        door_receive_trailer_fill_locked(door, call, trailer);
    }
    door_send_possible_notify_locked(door);
    mtx_unlock(&door->d_lock);
    fp = NULL;
    cap = NULL;
    fd = -1;
    if (message) {
        arg->direc_flags |= DOOR_RECEIVE_NO_REPLY;
    } else {
        if (reply == NULL)
            reply = door_forward_reply_alloc();
        cap = malloc(sizeof(*cap), M_DOORFS, M_WAITOK | M_ZERO);
        cap->reply = reply;
        mtx_lock(&reply->dr_lock);
        door_reply_resource_bind_locked(reply, door, call);
        mtx_unlock(&reply->dr_lock);
        cap->source_pin = door;
        door_hold(door);
        error = falloc_noinstall(td, &fp);
        if (error != 0) {
            door_forward_reply_drop(reply);
            door_drop(door);
            free(cap, M_DOORFS);
            goto release;
        }
        finit(fp, FWRITE, DTYPE_DOOR, cap, &door_reply_cap_fileops);
        error = finstall(td, fp, &fd, O_CLOEXEC, NULL);
        if (error != 0) {
            fdrop(fp, td);
            goto release;
        }
    }
    error = 0;
    if ((arg->direc_flags & DOOR_RECEIVE_CLAIM_RIGHTS) != 0) {
        error = door_receive_claim_prepare(td, door, &call->dc_request_fds, &claims);
        if (error != 0)
            goto rollback;
    }
    if (count != 0) {
        installed = mallocarray(count, sizeof(*installed), M_DOORFS,
            M_WAITOK | M_ZERO);
        for (; ninstalled < count; ninstalled++) {
            struct filecaps caps;
            const struct filecaps *policy = &call->dc_request_fds.df_caps[ninstalled];
            struct file *import = door_receive_claim_import(claims,
                call->dc_request_fds.df_files[ninstalled], &policy);

            /* finstall consumes caps. Keep the immutable captured policy
             * intact so a failed receive can retry with identical rights.
             * The pinned call owns this stable snapshot, including ioctls. */
            filecaps_init(&caps);
            (void)filecaps_copy(policy, &caps, true);
            error = finstall(td, import,
                &installed[ninstalled].dd_fd, O_CLOEXEC, &caps);
            filecaps_free(&caps);
            if (error != 0)
                break;
        }
    }
    if (error == 0 && map_count != 0) {
        maps = mallocarray(map_count, sizeof(*maps), M_DOORFS, M_WAITOK | M_ZERO);
        for (uint32_t i = 0; i < count; i++) {
            if (!door_ool_is_file(call->dc_request_fds.df_files[i]))
                continue;
            maps[nmapped].dro_index = i;
            error = door_ool_receive_map(td, call->dc_request_fds.df_files[i],
                &call->dc_request_fds.df_caps[i], &maps[nmapped]);
            if (error != 0)
                break;
            nmapped++;
        }
    }
    if (error == 0 && map_count != 0)
        error = copyout(maps, (void *)(uintptr_t)ool->droc_ptr,
            map_count * sizeof(*maps));
    if (error == 0 && arg->direc_size != 0)
        error = door_xfer_copyout(&call->dc_request, td, arg->direc_ptr);
    if (error == 0 && count != 0)
        error = copyout(installed,
            (void *)(uintptr_t)descriptors->dird_desc_ptr,
            count * sizeof(*installed));
    if (error == 0)
        error = copyout(arg, user_arg, record_size);
    drop_queue = false;
    if (error == 0 && claims != NULL) {
        error = door_receive_claim_lock(td, claims);
        if (error != 0)
            goto rollback;
        claim_locked = true;
    } else {
        /* Failed copyout/install never needs source ownership locks. */
        mtx_lock(&door->d_lock);
    }
    if (error == 0 && door->d_receive_epoch != epoch)
        error = EPERM;
    if (error == 0 && (door->d_revoked || door->d_orphaning))
        error = EBADF;
    if (error == 0 && (call->dc_state != DOOR_CALL_PENDING ||
        TAILQ_FIRST(&door->d_pending) != call))
        error = ECANCELED;
    if (error == 0 && claims != NULL)
        door_receive_claim_commit(td, claims);
    if (error == 0 && message) {
        TAILQ_REMOVE(&door->d_pending, call, dc_link);
        door_call_id_remove_locked(door, call);
        door->d_pending_count--;
        call->dc_state = DOOR_CALL_DONE;
        call->dc_server_delivered = true;
        drop_queue = true;
    } else if (error == 0) {
        mtx_lock(&reply->dr_lock);
        TAILQ_REMOVE(&door->d_pending, call, dc_link);
        door_call_id_remove_locked(door, call);
        door->d_pending_count--;
        if (call->dc_forward_reply == NULL) {
            refcount_acquire(&reply->dr_refs);
            call->dc_forward_reply = reply;
            call->dc_forward_detached = true;
            call->dc_state = DOOR_CALL_ACTIVE;
            TAILQ_INSERT_TAIL(&door->d_active, call, dc_link);
            door_call_id_insert_locked(door, call);
            door->d_active_count++;
            if (call->dc_async) {
                door_call_hold(call);
                reply->dr_async_origin = call;
                reply->dr_async_source = door;
                door_hold(door);
            } else {
                reply->dr_client = call->dc_client_td;
                reply->dr_peer = NULL;
                reply->dr_wchan = &call->dc_cv;
                reply->dr_legacy_cv = &call->dc_cv;
            }
            reply->dr_accept_desc = (door->d_attributes & DOOR_REFUSE_DESC) == 0 &&
                (!call->dc_async || call->dc_async_reply_desc);
            reply->dr_desc_max = door->d_desc_max;
            reply->dr_min = door->d_data_min;
            reply->dr_max = MIN(door->d_data_max, DOOR_FORWARD_DATA_MAX);
        } else {
            /* Already forwarded work may outlive original cancellation.
             * Its delivered reply FD then correctly rejects with EALREADY. */
            call->dc_state = DOOR_CALL_DONE;
        }
        door_forward_reply_retarget_locked(reply, NULL);
        call->dc_server_delivered = true;
        call->dc_server_td = NULL;
        cap->armed = true;
        drop_queue = call->dc_oneway;
        mtx_unlock(&reply->dr_lock);
    }
    if (claim_locked)
        door_receive_claim_unlock(td, claims);
    door_send_possible_notify_locked(door);
    mtx_unlock(&door->d_lock);
rollback:
    if (error != 0) {
        while (nmapped != 0)
            door_ool_receive_unmap(td, &maps[--nmapped]);
        while (ninstalled != 0) {
            ninstalled--;
            fdclose(td, door_receive_claim_import(claims,
                call->dc_request_fds.df_files[ninstalled], NULL),
                installed[ninstalled].dd_fd);
        }
        if (fp != NULL)
            fdclose(td, fp, fd);
    } else
        *fdp = message ? 0 : fd;
    if (fp != NULL)
        fdrop(fp, td);
    door_receive_claim_drop(td, claims);
    free(maps, M_DOORFS);
    free(installed, M_DOORFS);
    if (drop_queue)
        door_call_drop(call);
release:
    mtx_lock(&door->d_lock);
    door->d_receive_busy = false;
    door_receiver_notify_locked(door);
    door_send_possible_notify_locked(door);
    mtx_unlock(&door->d_lock);
    door_call_drop(call);
    return (error);
unlock:
    door_send_possible_notify_locked(door);
    mtx_unlock(&door->d_lock);
    return (error);
}

int
door_receive_request(struct door *door, struct thread *td,
    struct door_ioc_receive *arg, void *user_arg, int *fdp,
    struct door_ioc_receive_desc *descriptors)
{
    return (door_receive_request_full(door, td, arg, user_arg, fdp, descriptors, 0, 0));
}

int
door_async_call(struct door *door, struct door *target,
    const struct door_ioc_async_call *arg, struct thread *td,
    uint64_t desc_ptr, uint32_t desc_count)
{
	struct door_server_binding *ds;
	struct door_call *call;
	uint8_t *storage;
	size_t capacity, size;
	int error;
	bool move;

	if (arg->diac_version != DOOR_ABI_VERSION ||
	    (arg->diac_flags & ~DOOR_ASYNC_F_MASK) != 0 ||
	    arg->diac_reserved != 0 || arg->diac_call_id == 0 ||
	    arg->diac_request_size > SIZE_MAX ||
	    (arg->diac_request_size != 0 && arg->diac_request_ptr == 0)) {
		return (EINVAL);
	}
	if ((door->d_attributes & DOOR_ONEWAY) != 0 ||
	    (target->d_attributes & DOOR_ONEWAY) == 0) {
		return (EINVAL);
	}
	if (desc_count > DOOR_ASYNC_DESC_MAX)
		return (E2BIG);
	if (desc_count != 0 && desc_ptr == 0)
		return (EINVAL);
	size = (size_t)arg->diac_request_size;
	if (size > DOOR_ASYNC_REQUEST_MAX ||
	    (door->d_receive_manual && size > DOOR_FORWARD_DATA_MAX)) {
		return (EMSGSIZE);
	}

	/* Reserve a queue slot before the request becomes visible. */

	mtx_lock(&target->d_lock);

	if (target->d_revoked)
		error = EBADF;
	else if (target->d_async_reserved >= DOOR_ASYNC_OUTSTANDING_MAX)
		error = EAGAIN;
	else if (target->d_pending_count + target->d_async_reserved >=
	    DOOR_ONEWAY_PENDING_MAX)
		error = EAGAIN;
	else {
		target->d_async_reserved++;
		error = 0;
	}
	door_send_possible_notify_locked(target);
	mtx_unlock(&target->d_lock);

	if (error != 0) {
		return (error);
	}


#ifdef DOORFS_TEST
	door_test_gate(DOOR_TEST_ASYNC_RESERVED);
#endif
	storage = NULL;
	capacity = 0;
	if (size != 0 && size < DOOR_REQUEST_PAGE_THRESHOLD)
		call = door_call_alloc_inline(size, &storage, &capacity);
	else
		call = door_call_alloc_fixed();
	refcount_init(&call->dc_refs, 1);
	call->dc_state = DOOR_CALL_PENDING;
	call->dc_type = DOOR_CALL_RPC;
	call->dc_oneway = true; /* independent of the submitting thread */
	call->dc_async = true;
	call->dc_async_reply_desc =
	    (arg->diac_flags & DOOR_ASYNC_F_REPLY_DESC) != 0;

	call->dc_async_reserved = true;
	call->dc_async_target = target;
	door_hold(target);
	TASK_INIT(&call->dc_async_task, 0, door_async_task, call);
	/* The private completion Door may request credentials independently. */
	call->dc_cred = crhold(td->td_ucred);
	call->dc_pid = td->td_proc->p_pid;

	if (size == 0)
		error = 0;
	else if (size >= DOOR_REQUEST_PAGE_THRESHOLD)
		error = door_xfer_capture_request_snapshot(
		    &call->dc_request, td, arg->diac_request_ptr, size);
	else
		error = door_xfer_capture_request_prealloc(&call->dc_request,
		    td, arg->diac_request_ptr, size, storage, capacity);

	if (error != 0)
		goto fail;
	error = door_fd_bundle_capture(td, desc_ptr, desc_count, -1,
	    &call->dc_request_fds);
	if (error != 0)
		goto fail;
	move = door_fd_bundle_has_move(&call->dc_request_fds);
	call->dc_early_dispatch = move;
	/* A receiver must not export the request until source MOVE completes. */
	atomic_store_rel_int(&call->dc_request_ready, !move);


	mtx_lock(&door->d_lock);

	if (door->d_revoked)
		error = EBADF;
	else
		error = door_request_limits_locked(door, call, size, desc_count);
	if (error == 0 && door->d_pending_count + door->d_async_reserved >=
	    DOOR_ONEWAY_PENDING_MAX)
		error = EAGAIN;


	if (error == 0)
		error = door_call_check_id_locked(door, arg->diac_call_id);

	if (error == 0) {
		call->dc_id = arg->diac_call_id;
		door_call_hold(call); /* pending or server ownership */
		ds = door_call_dispatch_locked(door, call);

		if (ds != NULL) {
			door_server_wake_async_locked(ds);
		}
	}
	mtx_unlock(&door->d_lock);

	if (error != 0)
		goto fail;

	/* Admission committed: even a concurrent cancel/revoke cannot turn
	 * this submit into failure or restore sender ownership. The local ref
	 * pins captured files until all identity-checked source closes finish.
	 * fdclose may sleep, so it must run without the endpoint mutex. */
	if (move) {
		door_fd_bundle_move_sources(td, door, call, &call->dc_request_fds);
		mtx_lock(&door->d_lock);
		atomic_store_rel_int(&call->dc_request_ready, 1);
		cv_broadcast(&call->dc_cv);
		door_receiver_notify_locked(door);
		mtx_unlock(&door->d_lock);
	}
	door_call_local_drop(call);

	return (0);

fail:

	mtx_lock(&target->d_lock);
	target->d_async_reserved--;
	door_send_possible_notify_locked(target);
	mtx_unlock(&target->d_lock);
	call->dc_async_reserved = false;
	door_call_local_drop(call);

	return (error);
}

/*
 * Install in the receiver, then let the original server commit MOVE.  A
 * notification alone never commits ownership. No two Door locks are nested.
 */
int
door_async_recv_desc(struct door *door, struct door *target,
    const struct door_ioc_async_recv_desc *arg, struct thread *td,
    uint32_t *count)
{
	struct door_call *call;
	int error;

	*count = 0;
	mtx_lock(&door->d_lock);
	TAILQ_FOREACH(call, &door->d_async_replies, dc_async_reply_link) {
		if (call->dc_id == arg->diard_call_id &&
		    call->dc_async_target == target)
			break;
	}
	if (call == NULL) {
		mtx_unlock(&door->d_lock);
		return (ESRCH);
	}
	if (call->dc_async_receiving || call->dc_reply_install_done) {
		mtx_unlock(&door->d_lock);
		return (EALREADY);
	}
	call->dc_async_receiving = true;
	door_call_hold(call);
	mtx_unlock(&door->d_lock);

	error = door_fd_bundle_install_flags(td, &call->dc_reply_fds,
	    arg->diard_desc_ptr, arg->diard_capacity, NULL,
	    call->dc_reply_admitted ? O_CLOEXEC : 0);

    mtx_lock(&door->d_lock);
    if (call->dc_reply_admitted) {
        call->dc_async_receiving = false;
        if (error == 0) {
            call->dc_reply_install_done = true;
            *count = call->dc_reply_fds.df_count;
        }
        if ((error == 0 || call->dc_reply_notification_gone) &&
            call->dc_id_owner == door) {
            TAILQ_REMOVE(&door->d_async_replies, call, dc_async_reply_link);
            door_call_id_remove_locked(door, call);
        }
        mtx_unlock(&door->d_lock);
        door_call_drop(call);
        return (error);
    }
	call->dc_reply_install_error = error;
	call->dc_reply_install_done = true;
	cv_broadcast(&call->dc_cv);
	if (error == 0) {
		/* Publication of receiver fds commits MOVE, even across revoke. */
		while (!call->dc_reply_move_done)
			cv_wait(&call->dc_cv, &door->d_lock);
		*count = call->dc_reply_fds.df_count;
	}
	mtx_unlock(&door->d_lock);
	door_call_drop(call);
	return (error);
}

/* Admission and consumption share the endpoint lock. A rejected attempt never
 * spends the right or commits MOVE; an admitted message has no reply waiter. */
int
door_send_once_submit(struct door_send_once *cap, struct thread *td,
    const struct door_ioc_send_once_send *arg)
{
    struct door *door = cap->door;
    struct door_call *call;
    struct door_server_binding *ds;
    uint8_t *storage = NULL;
    size_t capacity = 0, size;
    bool move;
    int error;

    if (arg->disos_version != DOOR_ABI_VERSION || arg->disos_flags != 0 ||
        arg->disos_reserved != 0 || arg->disos_data_size > SIZE_MAX ||
        (arg->disos_data_size != 0 && arg->disos_data_ptr == 0) ||
        (arg->disos_desc_count != 0 && arg->disos_desc_ptr == 0))
        return (EINVAL);
    if (arg->disos_desc_count > DOOR_MAX_DESC)
        return (E2BIG);
    if (arg->disos_data_size > DOOR_FORWARD_DATA_MAX)
        return (EMSGSIZE);
    size = (size_t)arg->disos_data_size;
    mtx_lock(&door->d_lock);
    if (cap->spent)
        error = EALREADY;
    else if (door->d_revoked || door->d_orphaning)
        error = EBADF;
    else if (cap->busy)
        error = EBUSY;
    else {
        cap->busy = true;
        error = 0;
    }
    mtx_unlock(&door->d_lock);
    if (error != 0)
        return (error);

    if (size != 0 && size < DOOR_REQUEST_PAGE_THRESHOLD)
        call = door_call_alloc_inline(size, &storage, &capacity);
    else
        call = door_call_alloc_fixed();
    refcount_init(&call->dc_refs, 1);
    call->dc_state = DOOR_CALL_PENDING;
    call->dc_type = DOOR_CALL_RPC;
    call->dc_oneway = true;
    call->dc_send_once = true;
    /* Native RECEIVE always exports credentials, including NO_CRED endpoints. */
    call->dc_cred = crhold(td->td_ucred);
    call->dc_pid = td->td_proc->p_pid;
    if (size == 0)
        error = 0;
    else if (size >= DOOR_REQUEST_PAGE_THRESHOLD)
        error = door_xfer_capture_request_snapshot(&call->dc_request, td,
            arg->disos_data_ptr, size);
    else
        error = door_xfer_capture_request_prealloc(&call->dc_request, td,
            arg->disos_data_ptr, size, storage, capacity);
    if (error == 0)
        error = door_fd_bundle_capture(td, arg->disos_desc_ptr,
            arg->disos_desc_count, -1, &call->dc_request_fds);
    if (error != 0)
        goto fail;
    move = door_fd_bundle_has_move(&call->dc_request_fds);
    call->dc_early_dispatch = move;
    atomic_store_rel_int(&call->dc_request_ready, !move);
    mtx_lock(&door->d_lock);
    if (door->d_revoked || door->d_orphaning)
        error = EBADF;
    else
        error = door_request_limits_locked(door, call, size, arg->disos_desc_count);
    if (error == 0 && door->d_pending_count + door->d_async_reserved >= DOOR_ONEWAY_PENDING_MAX)
        error = EAGAIN;
    if (error == 0) {
        do {
            call->dc_id = door->d_next_call_id++;
            if (door->d_next_call_id == 0) door->d_next_call_id = 1;
        } while (door_call_check_id_locked(door, call->dc_id) != 0);
        cap->spent = true; /* one irrevocable commit for every alias */
        cap->busy = false;
        door_send_once_notify_locked(cap);
        door_call_hold(call); /* queue/server ownership */
        ds = door_call_dispatch_locked(door, call);
        if (ds != NULL) door_server_wake_async_locked(ds);
    }
    mtx_unlock(&door->d_lock);
    if (error != 0)
        goto fail;
    /* Only successful admission commits MOVE, even if revoke races now. */
    if (move) {
        door_fd_bundle_move_sources(td, door, call, &call->dc_request_fds);
        mtx_lock(&door->d_lock);
        atomic_store_rel_int(&call->dc_request_ready, 1);
        cv_broadcast(&call->dc_cv);
        door_receiver_notify_locked(door);
        mtx_unlock(&door->d_lock);
    }
    door_call_local_drop(call);
    return (0);
fail:
    mtx_lock(&door->d_lock);
    cap->busy = false;
    door_send_once_notify_locked(cap);
    mtx_unlock(&door->d_lock);
    door_call_local_drop(call);
    return (error);
}

/* Reserve the new OOL resource before any source-range mutation. Existing
 * file/caps references transfer to new arrays; no rights are recaptured. */
static void
door_fd_bundle_prepend_ool(struct door_fd_bundle *bundle)
{
	struct door_fd_bundle old = *bundle;
	uint32_t count = old.df_count + 1;
	bzero(bundle, sizeof(*bundle));
	bundle->df_receive_guard = old.df_receive_guard;
	bundle->df_gc = old.df_gc;
	bundle->df_count = count;
	bundle->df_files = mallocarray(count, sizeof(*bundle->df_files), M_DOORFS, M_WAITOK | M_ZERO);
	bundle->df_caps = mallocarray(count, sizeof(*bundle->df_caps), M_DOORFS, M_WAITOK | M_ZERO);
	bundle->df_flags = mallocarray(count, sizeof(*bundle->df_flags), M_DOORFS, M_WAITOK | M_ZERO);
	bundle->df_source_fds = mallocarray(count, sizeof(*bundle->df_source_fds), M_DOORFS, M_WAITOK | M_ZERO);
	filecaps_fill(&bundle->df_caps[0]);
	bundle->df_source_fds[0] = -1;
	for (uint32_t n = 0; n < old.df_count; n++) {
		bundle->df_files[n + 1] = old.df_files[n];
		filecaps_move(&old.df_caps[n], &bundle->df_caps[n + 1]);
		bundle->df_flags[n + 1] = old.df_flags[n];
		bundle->df_source_fds[n + 1] = old.df_source_fds[n];
	}
	free(old.df_files, M_DOORFS);
	free(old.df_caps, M_DOORFS);
	free(old.df_flags, M_DOORFS);
	free(old.df_source_fds, M_DOORFS);
}

/* New array and message admission share one irreversible commit. Unlike the
 * standalone constructor, this path installs no sender-side array descriptor. */
int
door_send_once_cap_array_submit(struct door_send_once *cap, struct thread *td,
    const struct door_ioc_cap_array_send *arg)
{
    struct door *door = cap->door;
    struct door_cap_array_txn *txn = NULL;
    struct door_server_binding *ds;
    struct door_call *call;
    uint8_t *storage = NULL;
    size_t capacity = 0, size;
    int error;

    if (arg->dicas_version != DOOR_ABI_VERSION || arg->dicas_flags != 0 ||
        arg->dicas_reserved != 0 || (arg->dicas_count == 0) != (arg->dicas_entries == 0) ||
        (arg->dicas_size != 0 && arg->dicas_data == 0))
        return (EINVAL);
    if (arg->dicas_count > DOOR_CAP_ARRAY_MAX)
        return (E2BIG);
    if (arg->dicas_size > DOOR_FORWARD_DATA_MAX)
        return (EMSGSIZE);
    size = (size_t)arg->dicas_size;
    mtx_lock(&door->d_lock);
    if (cap->spent)
        error = EALREADY;
    else if (door->d_revoked || door->d_orphaning)
        error = EBADF;
    else if (cap->busy)
        error = EBUSY;
    else {
        cap->busy = true;
        error = 0;
    }
    mtx_unlock(&door->d_lock);
    if (error != 0)
        return (error);
    if (size != 0 && size < DOOR_REQUEST_PAGE_THRESHOLD)
        call = door_call_alloc_inline(size, &storage, &capacity);
    else
        call = door_call_alloc_fixed();
    refcount_init(&call->dc_refs, 1);
    call->dc_state = DOOR_CALL_PENDING;
    call->dc_type = DOOR_CALL_RPC;
    call->dc_oneway = call->dc_send_once = true;
    call->dc_cred = crhold(td->td_ucred);
    call->dc_pid = td->td_proc->p_pid;
    if (size == 0)
        error = 0;
    else if (size >= DOOR_REQUEST_PAGE_THRESHOLD)
        error = door_xfer_capture_request_snapshot(&call->dc_request, td, arg->dicas_data, size);
    else
        error = door_xfer_capture_request_prealloc(&call->dc_request, td,
            arg->dicas_data, size, storage, capacity);
    if (error != 0)
        goto fail;
    error = door_cap_array_prepare(td, arg->dicas_entries, arg->dicas_count, door, &txn);
    if (error != 0)
        goto fail;
    door_fd_bundle_prepend_ool(&call->dc_request_fds);
    call->dc_request_fds.df_files[0] = door_cap_array_txn_file(txn);
    error = door_cap_array_guard_prepare(txn, door,
        &call->dc_request_fds.df_receive_guard);
    if (error != 0)
        goto fail;
    call->dc_early_dispatch = true;
    atomic_store_rel_int(&call->dc_request_ready, 0);
    error = door_cap_array_txn_lock(td, txn);
    if (error != 0)
        goto fail;
    error = door_request_limits_locked(door, call, size, 1);
    if (error == 0 && door->d_pending_count + door->d_async_reserved >= DOOR_ONEWAY_PENDING_MAX)
        error = EAGAIN;
    if (error != 0) {
        door_cap_array_txn_unlock(txn);
        goto fail;
    }
    do {
        call->dc_id = door->d_next_call_id++;
        if (door->d_next_call_id == 0)
            door->d_next_call_id = 1;
    } while (door_call_check_id_locked(door, call->dc_id) != 0);
    door_cap_array_commit_locked(txn);
    cap->spent = true;
    cap->busy = false;
    door_send_once_notify_locked(cap);
    door_call_hold(call);
    ds = door_call_dispatch_locked(door, call);
    if (ds != NULL)
        door_server_wake_async_locked(ds);
    door_cap_array_txn_unlock(txn);
    /* Admission won. Later revoke can discard delivery, not ownership. */
    door_cap_array_finish(td, txn);
    mtx_lock(&door->d_lock);
    atomic_store_rel_int(&call->dc_request_ready, 1);
    cv_broadcast(&call->dc_cv);
    door_receiver_notify_locked(door);
    mtx_unlock(&door->d_lock);
    door_cap_array_txn_drop(td, txn);
    door_call_local_drop(call);
    return (0);
fail:
    mtx_lock(&door->d_lock);
    cap->busy = false;
    door_send_once_notify_locked(cap);
    mtx_unlock(&door->d_lock);
    door_call_local_drop(call);
    door_cap_array_txn_drop(td, txn);
    return (error);
}

/* No provisional issuance, index entry or completion reservation escapes on
 * failure. Both queue capacities and completion ownership join the MAKE locks. */
int
door_async_call_cap_array(struct door *door, struct door *target,
    const struct door_ioc_async_call_cap_array *extended, struct thread *td)
{
    const struct door_ioc_async_call *arg = &extended->diaca_call;
    struct door_cap_array_txn *txn = NULL;
    struct door_server_binding *ds;
    struct door_call *call;
    uint8_t *storage = NULL;
    size_t capacity = 0, size;
    int error;

    if (arg->diac_version != DOOR_ABI_VERSION ||
        (arg->diac_flags & ~DOOR_ASYNC_F_MASK) != 0 || arg->diac_reserved != 0 ||
        arg->diac_call_id == 0 || extended->diaca_reserved != 0 ||
        (extended->diaca_count == 0) != (extended->diaca_entries == 0) ||
        (arg->diac_request_size != 0 && arg->diac_request_ptr == 0))
        return (EINVAL);
    if (extended->diaca_count > DOOR_CAP_ARRAY_MAX)
        return (E2BIG);
    if (arg->diac_request_size > DOOR_FORWARD_DATA_MAX)
        return (EMSGSIZE);
    if ((door->d_attributes & DOOR_ONEWAY) != 0 ||
        (target->d_attributes & DOOR_ONEWAY) == 0 || target == door)
        return (EINVAL);
    size = (size_t)arg->diac_request_size;
    call = size != 0 && size < DOOR_REQUEST_PAGE_THRESHOLD ?
        door_call_alloc_inline(size, &storage, &capacity) : door_call_alloc_fixed();
    refcount_init(&call->dc_refs, 1);
    call->dc_state = DOOR_CALL_PENDING;
    call->dc_type = DOOR_CALL_RPC;
    call->dc_oneway = call->dc_async = true;
    call->dc_async_reply_desc = (arg->diac_flags & DOOR_ASYNC_F_REPLY_DESC) != 0;
    call->dc_async_target = target;
    door_hold(target);
    TASK_INIT(&call->dc_async_task, 0, door_async_task, call);
    call->dc_cred = crhold(td->td_ucred);
    call->dc_pid = td->td_proc->p_pid;
    if (size == 0)
        error = 0;
    else if (size >= DOOR_REQUEST_PAGE_THRESHOLD)
        error = door_xfer_capture_request_snapshot(&call->dc_request, td,
            arg->diac_request_ptr, size);
    else
        error = door_xfer_capture_request_prealloc(&call->dc_request, td,
            arg->diac_request_ptr, size, storage, capacity);
    if (error != 0)
        goto fail;
    error = door_cap_array_prepare(td, extended->diaca_entries,
        extended->diaca_count, door, &txn);
    if (error != 0)
        goto fail;
    error = door_cap_array_txn_add_completion(txn, target);
    if (error != 0)
        goto fail;
    door_fd_bundle_prepend_ool(&call->dc_request_fds);
    call->dc_request_fds.df_files[0] = door_cap_array_txn_file(txn);
    error = door_cap_array_guard_prepare(txn, door,
        &call->dc_request_fds.df_receive_guard);
    if (error != 0)
        goto fail;
    call->dc_early_dispatch = true;
    atomic_store_rel_int(&call->dc_request_ready, 0);
    error = door_cap_array_txn_lock(td, txn);
    if (error != 0)
        goto fail;
    error = door_request_limits_locked(door, call, size, 1);
    if (error == 0 && (door->d_pending_count + door->d_async_reserved >=
        DOOR_ONEWAY_PENDING_MAX || target->d_async_reserved >= DOOR_ASYNC_OUTSTANDING_MAX ||
        target->d_pending_count + target->d_async_reserved >= DOOR_ONEWAY_PENDING_MAX))
        error = EAGAIN;
    if (error == 0)
        error = door_call_check_id_locked(door, arg->diac_call_id);
    if (error == 0) {
        door_cap_array_commit_locked(txn);
        target->d_async_reserved++;
        call->dc_async_reserved = true;
        call->dc_id = arg->diac_call_id;
        door_call_hold(call);
        ds = door_call_dispatch_locked(door, call);
        if (ds != NULL)
            door_server_wake_async_locked(ds);
    }
    door_cap_array_txn_unlock(txn);
    if (error != 0)
        goto fail;
    /* Accepted ownership survives cancel/revoke/completion loss during finish. */
    door_cap_array_finish(td, txn);
    mtx_lock(&door->d_lock);
    atomic_store_rel_int(&call->dc_request_ready, 1);
    cv_broadcast(&call->dc_cv);
    door_receiver_notify_locked(door);
    mtx_unlock(&door->d_lock);
    door_cap_array_txn_drop(td, txn);
    door_call_local_drop(call);
    return (0);
fail:
    door_call_local_drop(call);
    door_cap_array_txn_drop(td, txn);
    return (error);
}

/* Admission reservation precedes VM consume, and pins capacity through source
 * closes. No endpoint lock is held during VM, allocation, copyin or fdclose.
 * Failed capture releases the reservation/right with the mapping intact.
 * Successful consume cannot be rolled back by subsequent endpoint death. */
int
door_send_once_ool_submit_impl(struct door_send_once *cap, struct thread *td,
    const struct door_ioc_send_once_ool *extended, const struct door_ool_batch *batch)
{
    const struct door_ioc_send_once_send *arg = &extended->disoo_message;
    struct door *door = cap->door;
    struct door_call *call;
    struct door_server_binding *ds;
    uint8_t *storage = NULL;
    size_t capacity = 0, size;
    bool reserved = false;
    uint32_t ool_count = batch != NULL ? batch->count : 1;
    int error;

    if (arg->disos_version != DOOR_ABI_VERSION || arg->disos_flags != 0 ||
        arg->disos_reserved != 0 || arg->disos_data_size > SIZE_MAX ||
        (arg->disos_data_size != 0 && arg->disos_data_ptr == 0) ||
        (arg->disos_desc_count != 0 && arg->disos_desc_ptr == 0) ||
        (extended->disoo_size != 0 && extended->disoo_source == 0) ||
        extended->disoo_source > UINTPTR_MAX - extended->disoo_size)
        return (EINVAL);
    if (ool_count > DOOR_OOL_CONSUMEV_MAX || arg->disos_desc_count > DOOR_MAX_DESC - ool_count)
        return (E2BIG);
    if (arg->disos_data_size > DOOR_FORWARD_DATA_MAX || extended->disoo_size > DOOR_OOL_DATA_MAX)
        return (EMSGSIZE);
    size = (size_t)arg->disos_data_size;
    mtx_lock(&door->d_lock);
    if (cap->spent) error = EALREADY;
    else if (door->d_revoked || door->d_orphaning) error = EBADF;
    else if (cap->busy) error = EBUSY;
    else { cap->busy = true; error = 0; }
    door_send_possible_notify_locked(door);
    mtx_unlock(&door->d_lock);
    if (error != 0) return (error);

    if (size != 0 && size < DOOR_REQUEST_PAGE_THRESHOLD)
        call = door_call_alloc_inline(size, &storage, &capacity);
    else call = door_call_alloc_fixed();
    refcount_init(&call->dc_refs, 1);
    call->dc_state = DOOR_CALL_PENDING;
    call->dc_type = DOOR_CALL_RPC;
    call->dc_oneway = call->dc_send_once = true;
    call->dc_cred = crhold(td->td_ucred);
    call->dc_pid = td->td_proc->p_pid;
    if (size == 0) error = 0;
    else if (size >= DOOR_REQUEST_PAGE_THRESHOLD)
        error = door_xfer_capture_request_snapshot(&call->dc_request, td, arg->disos_data_ptr, size);
    else error = door_xfer_capture_request_prealloc(&call->dc_request, td,
        arg->disos_data_ptr, size, storage, capacity);
    if (error == 0) error = door_fd_bundle_capture(td, arg->disos_desc_ptr,
        arg->disos_desc_count, -1, &call->dc_request_fds);
    if (error != 0) goto fail;
    for (uint32_t i = 0; i < ool_count; i++)
        door_fd_bundle_prepend_ool(&call->dc_request_fds);

    mtx_lock(&door->d_lock);
    if (door->d_revoked || door->d_orphaning) error = EBADF;
    else error = door_request_limits_locked(door, call, size, call->dc_request_fds.df_count);
    if (error == 0 && door->d_pending_count + door->d_async_reserved >= DOOR_ONEWAY_PENDING_MAX)
        error = EAGAIN;
    if (error == 0) {
        door->d_async_reserved++;
        reserved = true;
    }
    door_send_possible_notify_locked(door);
    mtx_unlock(&door->d_lock);
    if (error != 0) goto fail;

    if (batch != NULL)
        error = door_ool_consumev_files(td, batch->ranges, batch->count,
            call->dc_request_fds.df_files);
    else
        error = door_ool_consume_file(td, extended->disoo_source, extended->disoo_size,
            &call->dc_request_fds.df_files[0]);
    if (error != 0) goto fail;
    /* Source is gone. From here no operation may return failure. A revoke
     * following the accepted reservation discards delivery, not ownership. */
    mtx_lock(&door->d_lock);
    cap->spent = true;
    cap->busy = false;
    door_send_once_notify_locked(cap);
    door_send_possible_notify_locked(door);
    mtx_unlock(&door->d_lock);
    door_fd_bundle_move_sources(td, door, call, &call->dc_request_fds);
    atomic_store_rel_int(&call->dc_request_ready, 1);
    mtx_lock(&door->d_lock);
    KASSERT(door->d_async_reserved != 0, ("OOL send reservation underflow"));
    door->d_async_reserved--;
    if (!door->d_revoked && !door->d_orphaning) {
        do {
            call->dc_id = door->d_next_call_id++;
            if (door->d_next_call_id == 0) door->d_next_call_id = 1;
        } while (door_call_check_id_locked(door, call->dc_id) != 0);
        door_call_hold(call);
        ds = door_call_dispatch_locked(door, call);
        if (ds != NULL) door_server_wake_async_locked(ds);
    }
    door_send_possible_notify_locked(door);
    mtx_unlock(&door->d_lock);
    door_call_local_drop(call);
    return (0);
fail:
    mtx_lock(&door->d_lock);
    if (reserved) door->d_async_reserved--;
    cap->busy = false;
    door_send_once_notify_locked(cap);
    door_send_possible_notify_locked(door);
    mtx_unlock(&door->d_lock);
    door_call_local_drop(call);
    return (error);
}

int
door_send_once_ool_submit(struct door_send_once *cap, struct thread *td,
    const struct door_ioc_send_once_ool *extended)
{
    return (door_send_once_ool_submit_impl(cap, td, extended, NULL));
}

/* The submit return reports admission only. Reserve completion delivery and
 * request capacity/ID before VM mutation; after consume, only publish or schedule
 * a terminal completion. Provisional ID membership is not receiver-visible. */
static int
door_async_call_ool_consume_impl(struct door *door, struct door *target,
    const struct door_ioc_async_call_ool *extended,
    const struct door_ool_batch *ool_batch, struct thread *td)
{
	const struct door_ioc_async_call *arg = &extended->diaco_message.diacd_call;
	struct door_async_batch batch;
	struct door_server_binding *ds;
	struct door_call *call;
	uint8_t *storage = NULL;
	size_t capacity = 0, size;
	uint32_t count = extended->diaco_message.diacd_count;
	uint32_t ool_count = ool_batch != NULL ? ool_batch->count : 1;
	bool request_reserved = false;
	int error;

	if (arg->diac_version != DOOR_ABI_VERSION ||
	    (arg->diac_flags & ~DOOR_ASYNC_F_MASK) != 0 ||
	    arg->diac_reserved != 0 || extended->diaco_message.diacd_reserved != 0 ||
	    arg->diac_call_id == 0 ||
	    (arg->diac_request_size != 0 && arg->diac_request_ptr == 0) ||
	    (count != 0 && extended->diaco_message.diacd_desc_ptr == 0))
		return (EINVAL);
	if (arg->diac_request_size > DOOR_FORWARD_DATA_MAX ||
	    extended->diaco_size > DOOR_OOL_DATA_MAX)
		return (EMSGSIZE);
	if (ool_count > DOOR_OOL_CONSUMEV_MAX || count > DOOR_ASYNC_DESC_MAX - ool_count)
		return (E2BIG);
	if ((door->d_attributes & DOOR_ONEWAY) != 0 ||
	    (target->d_attributes & DOOR_ONEWAY) == 0 || target == door)
		return (EINVAL);
	size = (size_t)arg->diac_request_size;
	mtx_lock(&target->d_lock);
	if (target->d_revoked || target->d_orphaning)
		error = EBADF;
	else if (target->d_async_reserved >= DOOR_ASYNC_OUTSTANDING_MAX ||
	    target->d_pending_count + target->d_async_reserved >= DOOR_ONEWAY_PENDING_MAX)
		error = EAGAIN;
	else {
		target->d_async_reserved++;
		error = 0;
	}
	door_send_possible_notify_locked(target);
	mtx_unlock(&target->d_lock);
	if (error != 0)
		return (error);

	call = size != 0 && size < DOOR_REQUEST_PAGE_THRESHOLD ?
	    door_call_alloc_inline(size, &storage, &capacity) : door_call_alloc_fixed();
	refcount_init(&call->dc_refs, 1);
	call->dc_state = DOOR_CALL_PENDING;
	call->dc_type = DOOR_CALL_RPC;
	call->dc_oneway = call->dc_async = true;
	call->dc_async_reply_desc = (arg->diac_flags & DOOR_ASYNC_F_REPLY_DESC) != 0;
	call->dc_async_reserved = true;
	call->dc_async_target = target;
	door_hold(target);
	TASK_INIT(&call->dc_async_task, 0, door_async_task, call);
	call->dc_cred = crhold(td->td_ucred);
	call->dc_pid = td->td_proc->p_pid;
	if (size == 0)
		error = 0;
	else if (size >= DOOR_REQUEST_PAGE_THRESHOLD)
		error = door_xfer_capture_request_snapshot(&call->dc_request, td,
		    arg->diac_request_ptr, size);
	else
		error = door_xfer_capture_request_prealloc(&call->dc_request, td,
		    arg->diac_request_ptr, size, storage, capacity);
	if (error == 0)
		error = door_fd_bundle_capture(td, extended->diaco_message.diacd_desc_ptr,
		    count, -1, &call->dc_request_fds);
	if (error != 0)
		goto fail;
	for (uint32_t i = 0; i < ool_count; i++)
		door_fd_bundle_prepend_ool(&call->dc_request_fds);
	mtx_lock(&door->d_lock);
	if (door->d_revoked || door->d_orphaning)
		error = EBADF;
	else
		error = door_request_limits_locked(door, call, size, call->dc_request_fds.df_count);
	if (error == 0 && door->d_pending_count + door->d_async_reserved >=
	    DOOR_ONEWAY_PENDING_MAX)
		error = EAGAIN;
	if (error == 0)
		error = door_call_check_id_locked(door, arg->diac_call_id);
	if (error == 0) {
		door->d_async_reserved++;
		request_reserved = true;
		call->dc_id = arg->diac_call_id;
		door_call_id_insert_locked(door, call);
	}
	door_send_possible_notify_locked(door);
	mtx_unlock(&door->d_lock);
	if (error != 0)
		goto fail;

	if (ool_batch != NULL)
		error = door_ool_consumev_files(td, ool_batch->ranges,
		    ool_count, call->dc_request_fds.df_files);
	else
		error = door_ool_consume_file(td, extended->diaco_source, extended->diaco_size,
		    &call->dc_request_fds.df_files[0]);
	if (error != 0)
		goto fail;
	/* Irrevocable admission. No failure or user copyout may follow. */
	door_fd_bundle_move_sources(td, door, call, &call->dc_request_fds);
	for (uint32_t n = 0; n < call->dc_request_fds.df_count; n++)
		call->dc_request_fds.df_flags[n] &= ~DOOR_DESC_F_MOVE;
	atomic_store_rel_int(&call->dc_request_ready, 1);
	door_async_batch_init(&batch);
	mtx_lock(&door->d_lock);
	door->d_async_reserved--;
	door_call_id_remove_locked(door, call);
	if (door->d_revoked || door->d_orphaning) {
		call->dc_state = DOOR_CALL_REVOKED;
		call->dc_error = EBADF;
		door_async_schedule_locked(door, call, EBADF, NULL, 0, &batch);
	} else {
		door_call_hold(call);
		ds = door_call_dispatch_locked(door, call);
		if (ds != NULL)
			door_server_wake_async_locked(ds);
	}
	door_send_possible_notify_locked(door);
	mtx_unlock(&door->d_lock);
	door_async_batch_flush(&batch);
	door_call_local_drop(call);
	return (0);
fail:
	if (request_reserved) {
		mtx_lock(&door->d_lock);
		door->d_async_reserved--;
		door_call_id_remove_locked(door, call);
		door_send_possible_notify_locked(door);
		mtx_unlock(&door->d_lock);
	}
	mtx_lock(&target->d_lock);
	target->d_async_reserved--;
	door_send_possible_notify_locked(target);
	mtx_unlock(&target->d_lock);
	call->dc_async_reserved = false;
	door_call_local_drop(call);
	return (error);
}

int
door_async_call_ool_consume(struct door *door, struct door *target,
    const struct door_ioc_async_call_ool *arg, struct thread *td)
{
    return (door_async_call_ool_consume_impl(door, target, arg, NULL, td));
}

int
door_async_call_ool_consumev(struct door *door, struct door *target,
    const struct door_ioc_async_call_oolv *arg, const struct door_ool_batch *batch,
    struct thread *td)
{
    struct door_ioc_async_call_ool legacy = { .diaco_message = arg->diacov_message };

    return (door_async_call_ool_consume_impl(door, target, &legacy, batch, td));
}

/*
 * Compact data-only ONEWAY submit path.
 *
 * The public DOOR_ONEWAY policy already implies DOOR_REFUSE_DESC at create
 * time.  This entry therefore needs no reply state, descriptor bundles,
 * call-id copyout, cancellation waiter, or client shuttle setup.
 */
int
door_oneway_submit(
    struct door *door, struct thread *td, uint64_t uptr, size_t size)
{
	struct door_server_binding *dispatch_ds;
	struct door_call *call;
	uint8_t *request_storage;
	size_t request_storage_capacity;
	u_int hot_flags;
	int error;

	if (door->d_completion_manual)
		return (EOPNOTSUPP);

	if (size != 0 && uptr == 0)
		return (EINVAL);

	if (__predict_false((door->d_attributes & DOOR_ONEWAY) == 0))
		return (EINVAL);

	hot_flags = atomic_load_acq_int(&door->d_hot_flags);
	if (__predict_false((hot_flags & DOOR_HOT_REVOKED) != 0))
		return (EBADF);

	if (__predict_false((hot_flags & DOOR_HOT_CUSTOM_LIMITS) != 0)) {
		mtx_lock(&door->d_lock);
		if (door->d_revoked)
			error = EBADF;
		else
			error = door_check_limits_locked(door, size, 0);
		mtx_unlock(&door->d_lock);
		if (error != 0)
			return (error);
	}

	request_storage = NULL;
	request_storage_capacity = 0;
	if (size != 0 && size < DOOR_REQUEST_PAGE_THRESHOLD) {
		call = door_call_alloc_inline(
		    size, &request_storage, &request_storage_capacity);
	} else {
		call = door_call_alloc_fixed();
	}

	refcount_init(&call->dc_refs, 1);
	call->dc_state = DOOR_CALL_PENDING;
	call->dc_type = DOOR_CALL_RPC;
	if ((door->d_attributes & DOOR_NO_CRED) == 0) {
		call->dc_cred = crhold(td->td_ucred);
		call->dc_pid = td->td_proc->p_pid;
	}
	call->dc_client = NULL;
	call->dc_client_td = NULL;
	call->dc_early_dispatch = false;
	call->dc_oneway = true;
	atomic_store_rel_int(&call->dc_request_ready, 0);

	/*
	 * ONEWAY must be completely detached from caller userspace before this
	 * syscall returns.  Small requests use inline copy storage; large
	 * requests use the existing snapshot path rather than held pages.
	 */
	if (size == 0)
		error = 0;
	else if (size >= DOOR_REQUEST_PAGE_THRESHOLD)
		error = door_xfer_capture_request_snapshot(
		    &call->dc_request, td, uptr, size);
	else
		error = door_xfer_capture_request_prealloc(&call->dc_request,
		    td, uptr, size, request_storage, request_storage_capacity);
	if (error != 0)
		goto drop_local;

	atomic_store_rel_int(&call->dc_request_ready, 1);

	mtx_lock(&door->d_lock);
	if (door->d_revoked) {
		error = EBADF;
		mtx_unlock(&door->d_lock);
		goto drop_local;
	}

	/*
	 * Always perform the authoritative limit check after capture so a racing
	 * SETPARAM has the same semantics as ordinary door_call().
	 */
	error = door_check_limits_locked(door, size, 0);
	if (error != 0) {
		mtx_unlock(&door->d_lock);
		goto drop_local;
	}
	if (door->d_pending_count + door->d_async_reserved >=
	    DOOR_ONEWAY_PENDING_MAX) {
		error = EAGAIN;
		mtx_unlock(&door->d_lock);
		goto drop_local;
	}

	call->dc_id = door->d_next_call_id++;
	if (door->d_next_call_id == 0)
		door->d_next_call_id = 1;

	door_call_hold(call); /* asynchronous ownership */
	dispatch_ds = door_call_dispatch_locked(door, call);
	if (dispatch_ds != NULL)
		door_server_wake_async_locked(dispatch_ds);
	mtx_unlock(&door->d_lock);

	door_call_local_drop(call); /* submitter ownership */
	return (0);

drop_local:
	door_call_local_drop(call);
	return (error);
}

/* Joint MAKE/MOVE and synchronous CALL admission. Return with target lock
 * held on success; never retain a dispatch binding across unlocked finish. */
static int
door_call_array_admit(struct door *door, struct door_call *call,
    struct thread *td, struct door_call_consume *context,
    struct door_server_binding **dispatch)
{
    struct door_cap_array_txn *txn;
    struct door_server_binding *ds;
    int error;

    error = door_cap_array_prepare(td, context->source, (uint32_t)context->size,
        door, &txn);
    if (error != 0)
        return (error);
    door_fd_bundle_prepend_ool(&call->dc_request_fds);
    call->dc_request_fds.df_files[0] = door_cap_array_txn_file(txn);
    error = door_cap_array_guard_prepare(txn, door,
        &call->dc_request_fds.df_receive_guard);
    if (error != 0) {
        door_cap_array_txn_drop(td, txn);
        return (error);
    }
    call->dc_early_dispatch = true;
    error = door_cap_array_txn_lock(td, txn);
    if (error == 0) {
        error = door_request_limits_locked(door, call, call->dc_request.dx_size, 1);
        if (error == 0 && door->d_pending_count + door->d_async_reserved >=
            DOOR_ONEWAY_PENDING_MAX)
            error = EAGAIN;
        if (error == 0) {
            do {
                call->dc_id = door->d_next_call_id++;
                if (door->d_next_call_id == 0)
                    door->d_next_call_id = 1;
            } while (door_call_check_id_locked(door, call->dc_id) != 0);
            door_cap_array_commit_locked(txn);
            context->consumed = true; /* Admission marker, also on reply error. */
            ds = door_call_dispatch_locked(door, call);
            if (ds != NULL)
                door_server_wake_async_locked(ds);
        }
        door_cap_array_txn_unlock(txn);
    }
    if (error != 0) {
        door_cap_array_txn_drop(td, txn);
        return (error);
    }
    door_cap_array_finish(td, txn);
    door_cap_array_txn_drop(td, txn);
    mtx_lock(&door->d_lock);
    atomic_store_rel_int(&call->dc_request_ready, 1);
    cv_broadcast(&call->dc_cv);
    door_receiver_notify_locked(door);
    *dispatch = NULL;
    return (0);
}

/* Return with d_lock held only on successful publication. Reservation accepts
 * policy/capacity, but VM failure still aborts with source and MOVE intact. */
static int
door_call_consume_admit(struct door *door, struct door_call *call,
    struct thread *td, struct door_call_consume *consume,
    struct door_server_binding **dispatch)
{
	uint32_t count;
	int error;

	if (consume->array_mode) {
		return (door_call_array_admit(door, call, td, consume, dispatch));
	}

	count = consume->batch != NULL ? consume->batch->count : 1;
	for (uint32_t i = 0; i < count; i++)
		door_fd_bundle_prepend_ool(&call->dc_request_fds);
	mtx_lock(&door->d_lock);
	if (door->d_revoked || door->d_orphaning)
		error = EBADF;
	else
		error = door_request_limits_locked(door, call, call->dc_request.dx_size,
		    call->dc_request_fds.df_count);
	if (error == 0 && door->d_pending_count + door->d_async_reserved >=
	    DOOR_ONEWAY_PENDING_MAX)
		error = EAGAIN;
	if (error == 0)
		door->d_async_reserved++;
	door_send_possible_notify_locked(door);
	mtx_unlock(&door->d_lock);
	if (error != 0)
		return (error);

	if (consume->batch != NULL)
		error = door_ool_consumev_files(td, consume->batch->ranges,
		    count, call->dc_request_fds.df_files);
	else
		error = door_ool_consume_file(td, consume->source, consume->size,
		    &call->dc_request_fds.df_files[0]);
	if (error == 0) {
		consume->consumed = true;
		door_fd_bundle_move_sources(td, door, call, &call->dc_request_fds);
		/* Commit exactly once, including when reply delivery later fails. */
		for (uint32_t n = 0; n < call->dc_request_fds.df_count; n++)
			call->dc_request_fds.df_flags[n] &= ~DOOR_DESC_F_MOVE;
		atomic_store_rel_int(&call->dc_request_ready, 1);
	}
	mtx_lock(&door->d_lock);
	KASSERT(door->d_async_reserved != 0, ("CALL OOL reservation underflow"));
	door->d_async_reserved--;
	if (error == 0 && (door->d_revoked || door->d_orphaning))
		error = EBADF;
	if (error != 0) {
		door_send_possible_notify_locked(door);
		mtx_unlock(&door->d_lock);
		return (error);
	}
	do {
		call->dc_id = door->d_next_call_id++;
		if (door->d_next_call_id == 0)
			door->d_next_call_id = 1;
	} while (door_call_check_id_locked(door, call->dc_id) != 0);
	*dispatch = door_call_dispatch_locked(door, call);
	return (0);
}

static int
door_call(struct door *door, struct door_ioc_call *arg, struct thread *td,
    const struct door_ioc_shm_ref *shm_ref, bool scalar_fast, bool auto_map,
    struct door_call_consume *consume)
{
	struct door_server_binding *dispatch_ds;
	struct door_call *call;
	uint8_t *request_storage;
	size_t capacity, request_storage_capacity;
	vm_size_t reply_map_size;
	uint64_t reply_map_addr;
	uint32_t desc_capacity;
	bool early_dispatch, oneway, reply_mapped, simple_reply;
	int error, wait_error, install_error;

	if (door->d_completion_manual ||
	    (consume != NULL && (door->d_attributes & DOOR_ONEWAY) != 0))
		return (EOPNOTSUPP);

	if (arg->dic_version != DOOR_ABI_VERSION ||
	    (arg->dic_request_size != 0 && arg->dic_request_ptr == 0) ||
	    (arg->dic_reply_size != 0 && arg->dic_reply_ptr == 0) ||
	    arg->dic_send_fd < -1)
		return (EINVAL);
	if (arg->dic_request_size > SIZE_MAX || arg->dic_reply_size > SIZE_MAX)
		return (EOVERFLOW);

	if (door->d_receive_manual) {
		if (shm_ref != NULL && shm_ref->disr_region != 0)
			return (ENOTSUP);
		if (arg->dic_request_size > DOOR_FORWARD_DATA_MAX)
			return (EMSGSIZE);
	}

	arg->dic_flags = 0;
	reply_mapped = false;
	reply_map_addr = 0;
	reply_map_size = 0;
	oneway = (door->d_attributes & DOOR_ONEWAY) != 0;
	if (shm_ref != NULL && shm_ref->disr_region != 0 &&
	    (arg->dic_send_desc_count != 0 || arg->dic_send_fd >= 0))
		return (ENOTSUP);

	/*
	 * Dispatch policy:
	 *
	 * Keep both buffer and page payloads on capture-before-dispatch ordering
	 * so page-transport fixed cost can be measured without early-wake effects.
	 * Only descriptor/fd capture uses early dispatch.
	 */
	early_dispatch =
	    consume == NULL && !oneway && !door->d_receive_manual &&
	    (arg->dic_send_desc_count != 0 || arg->dic_send_fd >= 0);

	dispatch_ds = NULL;
	{
		u_int hot_flags;
		uint32_t input_desc_count;

		input_desc_count = door_input_desc_count(
		    arg->dic_send_desc_count, arg->dic_send_fd);
		if (consume != NULL)
			input_desc_count += consume->batch != NULL ?
			    consume->batch->count : 1;
		hot_flags = atomic_load_acq_int(&door->d_hot_flags);

		if (__predict_false(oneway && input_desc_count != 0))
			return (ENOTSUP);
		if (__predict_false((hot_flags & DOOR_HOT_REVOKED) != 0))
			return (EBADF);

		if (__predict_false(
			(hot_flags & DOOR_HOT_CUSTOM_LIMITS) != 0)) {
			mtx_lock(&door->d_lock);
			if (door->d_revoked)
				error = EBADF;
			else
				error = door_check_limits_locked(door,
				    (size_t)arg->dic_request_size,
				    input_desc_count);
			mtx_unlock(&door->d_lock);
		} else {
			error =
			    door_check_default_limits(door, input_desc_count);
		}
	}
	if (error != 0)
		return (error);

	/*
	 * For BUFFER requests, struct door_call and request bytes share one
	 * allocation.  Only the fixed object is zeroed; copyin overwrites payload.
	 */
	request_storage = NULL;
	request_storage_capacity = 0;

	if (arg->dic_request_size != 0 &&
	    arg->dic_request_size < DOOR_REQUEST_PAGE_THRESHOLD) {
		call = door_call_alloc_inline((size_t)arg->dic_request_size,
		    &request_storage, &request_storage_capacity);
	} else {
		call = door_call_alloc_fixed();
	}

	refcount_init(&call->dc_refs, 1);
	call->dc_state = DOOR_CALL_PENDING;
	call->dc_type = DOOR_CALL_RPC;
	if ((door->d_attributes & DOOR_NO_CRED) == 0) {
		call->dc_cred = crhold(td->td_ucred);
		call->dc_pid = td->td_proc->p_pid;
	}
	call->dc_client = oneway ? NULL : td->td_proc;
	call->dc_client_td = oneway ? NULL : td;
	call->dc_early_dispatch = early_dispatch;
	call->dc_oneway = oneway;
	atomic_store_rel_int(&call->dc_request_ready, 0);
	arg->dic_recv_fd = -1;

	capacity = arg->dic_reply_size;
	desc_capacity = arg->dic_recv_desc_count;

	if (!early_dispatch) {
		/* Capture-before-dispatch path for small descriptor-free RPCs. */
		if (!scalar_fast &&
		    (arg->dic_send_desc_count != 0 || arg->dic_send_fd >= 0)) {
			error = door_fd_bundle_capture(td,
			    arg->dic_send_desc_ptr, arg->dic_send_desc_count,
			    arg->dic_send_fd, &call->dc_request_fds);
			if (error != 0)
				goto early_drop;
		}
		if (arg->dic_request_size == 0) {
			error = 0;
		} else if (__predict_false(
			       (consume != NULL || oneway || door->d_receive_manual) &&
			       arg->dic_request_size >= DOOR_REQUEST_PAGE_THRESHOLD))
			error = door_xfer_capture_request_snapshot(
			    &call->dc_request, td, arg->dic_request_ptr,
			    (size_t)arg->dic_request_size);
		else
			error = door_xfer_capture_request_prealloc(
			    &call->dc_request, td, arg->dic_request_ptr,
			    (size_t)arg->dic_request_size, request_storage,
			    request_storage_capacity);
		if (error != 0)
			goto early_drop;
		if (consume != NULL) {
			error = door_call_consume_admit(door, call, td, consume,
			    &dispatch_ds);
			if (error != 0)
				goto early_drop;
			arg->dic_call_id = call->dc_id;
			goto wait_reply;
		}
		atomic_store_rel_int(&call->dc_request_ready, 1);

		mtx_lock(&door->d_lock);
		if (door->d_revoked) {
			error = EBADF;
			goto unlock_drop;
		}
		error = door_request_limits_locked(door, call,
		    (size_t)arg->dic_request_size,
		    call->dc_request_fds.df_count);
		if (error != 0)
			goto unlock_drop;
		if ((oneway || door->d_receive_manual) &&
		    door->d_pending_count + door->d_async_reserved >=
		    DOOR_ONEWAY_PENDING_MAX) {
			error = EAGAIN;
			goto unlock_drop;
		}
		if (shm_ref != NULL) {
			error = door_shm_call_capture_locked(
			    door, td, shm_ref, call);
			if (error != 0)
				goto unlock_drop;
		}

		error = door_call_assign_id_locked(door, call,
		    &arg->dic_call_id, !scalar_fast && arg->dic_call_id != 0);
		if (error != 0)
			goto unlock_drop;

		if (__predict_false(oneway)) {
			door_call_hold(
			    call); /* async pending/server ownership */
		}
		dispatch_ds = door_call_dispatch_locked(door, call);

		if (__predict_false(oneway)) {
			/*
			 * Request capture is complete and lifetime is detached from the
			 * submitting thread.  Wake an assigned worker now; queued calls
			 * need no client sleeper at all.
			 */
			if (dispatch_ds != NULL)
				door_server_wake_async_locked(dispatch_ds);
			arg->dic_flags = DOOR_CALL_F_ONEWAY;
			arg->dic_reply_size = 0;
			arg->dic_recv_desc_count = 0;
			arg->dic_recv_fd = -1;
			mtx_unlock(&door->d_lock);
			door_call_local_drop(
			    call); /* submitting-thread local reference */
			return (0);
		}
	} else {
		/*
		 * Expensive path: assign/wake first, then capture without d_lock.
		 * If there is no idle server, the call remains pending and this is
		 * equivalent to an ordinary queued request except for publication.
		 */
		mtx_lock(&door->d_lock);
		if (door->d_revoked) {
			error = EBADF;
			goto unlock_drop;
		}
		error = door_call_assign_id_locked(door, call,
		    &arg->dic_call_id, arg->dic_call_id != 0);
		if (error != 0)
			goto unlock_drop;
		dispatch_ds = door_call_dispatch_locked(door, call);
		if (dispatch_ds != NULL)
			door_server_wake_locked(dispatch_ds);
		mtx_unlock(&door->d_lock);

		error = door_fd_bundle_capture(td, arg->dic_send_desc_ptr,
		    arg->dic_send_desc_count, arg->dic_send_fd,
		    &call->dc_request_fds);
		if (error == 0 && arg->dic_request_size != 0)
			error = door_xfer_capture_request_prealloc(
			    &call->dc_request, td, arg->dic_request_ptr,
			    (size_t)arg->dic_request_size, request_storage,
			    request_storage_capacity);

		mtx_lock(&door->d_lock);
		if (call->dc_state != DOOR_CALL_PENDING &&
		    call->dc_state != DOOR_CALL_ACTIVE) {
			cv_broadcast(&call->dc_cv);
			if (call->dc_state == DOOR_CALL_REVOKED)
				error = EBADF;
			else if (error == 0)
				error = call->dc_error != 0 ? call->dc_error
							    : ECANCELED;
			goto unlock_drop;
		}
		if (error == 0 && door->d_revoked)
			error = EBADF;
		if (error == 0)
			error = door_request_limits_locked(door, call,
			    (size_t)arg->dic_request_size,
			    call->dc_request_fds.df_count);
		if (error != 0) {
			(void)door_cancel_call_locked(door, call, error, NULL);
			cv_broadcast(&call->dc_cv);
			goto unlock_drop;
		}
		/* Assignment may already be ACTIVE. Publish captured state separately;
		 * the worker acquires ready before reading it. Failure/revoke wakes
		 * the state-checked wait instead of exporting partial capture. */
		atomic_store_rel_int(&call->dc_request_ready, 1);
		cv_broadcast(&call->dc_cv);
		dispatch_ds = NULL;
	}

wait_reply:

	for (;;) {
		if (call->dc_forward_detached) {
			door_forward_reply_wait_locked(door, call,
			    (door->d_attributes & DOOR_NO_CANCEL) == 0);
			break;
		}
		if (call->dc_state == DOOR_CALL_DONE ||
		    call->dc_state == DOOR_CALL_CANCELLED ||
		    call->dc_state == DOOR_CALL_REVOKED)
			break;
		wait_error = door_call_wait_client_locked(door, call, td,
		    (door->d_attributes & DOOR_NO_CANCEL) == 0, dispatch_ds);
		dispatch_ds = NULL;
		if (call->dc_forward_detached) {
			if (wait_error != 0)
				(void)door_forward_reply_cancel(
				    call->dc_forward_reply, EINTR);
			continue;
		}
		if (wait_error == 0) {
			wait_error = door_call_postwake_ast_locked(door, call,
			    td, (door->d_attributes & DOOR_NO_CANCEL) == 0);
			if (wait_error == 0)
				continue;
		}
		/* AST processing may have dropped d_lock while a relay committed
		 * a forward. Close and consume that registration before CALL can
		 * unwind; otherwise its client/CV pointers would outlive this frame. */
		if (call->dc_forward_detached) {
			(void)door_forward_reply_cancel(call->dc_forward_reply, EINTR);
			continue;
		}
		error = EINTR;
		(void)door_cancel_call_locked(door, call, EINTR, NULL);
		goto unlock_drop;
	}

	error = call->dc_error;
	if (call->dc_state == DOOR_CALL_REVOKED)
		error = EBADF;
	arg->dic_reply_size = call->dc_reply.dx_size;
	arg->dic_recv_desc_count = call->dc_reply_fds.df_count;
	if (error == 0 && call->dc_reply.dx_size > capacity && !auto_map)
		error = EMSGSIZE;
	if (error == 0 && call->dc_reply_fds.df_count != 0 &&
	    arg->dic_recv_desc_ptr != 0 &&
	    call->dc_reply_fds.df_count > desc_capacity)
		error = EMSGSIZE;

	simple_reply = call->dc_reply_fds.df_count == 0 &&
		       call->dc_reply.dx_mode != DOOR_XFER_PAGES;
	mtx_unlock(&door->d_lock);

#ifdef DOORFS_TEST
	if (error == 0 && call->dc_reply.dx_mode == DOOR_XFER_PAGES)
		door_test_gate(DOOR_TEST_CLIENT_COPY);
#endif
	if (error == 0 && call->dc_reply.dx_size > capacity) {
		error = door_reply_map(td, call->dc_reply.dx_size,
		    &reply_map_addr, &reply_map_size);
		if (error == 0) {
			reply_mapped = true;
			arg->dic_reply_ptr = reply_map_addr;
			arg->dic_flags |= DOOR_CALL_F_AUTO_MAP;
		}
	}

	if (error == 0 && consume != NULL)
		error = copyout(arg, (void *)(uintptr_t)consume->result_ptr,
		    sizeof(*arg));

	if (error == 0 && call->dc_reply.dx_size != 0)
		error =
		    door_xfer_copyout(&call->dc_reply, td, arg->dic_reply_ptr);
	install_error = error;
	if (install_error == 0 && call->dc_reply_fds.df_count != 0)
		install_error = door_fd_bundle_install_flags(td, &call->dc_reply_fds,
		    arg->dic_recv_desc_ptr, desc_capacity, &arg->dic_recv_fd,
		    call->dc_reply_admitted ? O_CLOEXEC : 0);

	/*
	 * BUFFER/NONE replies without descriptors have no server-side install
	 * barrier: door_return() already released the worker immediately after
	 * publishing the private kernel reply.  Do not reacquire d_lock merely
	 * to set fields that no thread will read.
	 */
	if (__predict_true(simple_reply)) {
		if (install_error == 0 && call->dc_request_fds.df_count != 0)
			door_fd_bundle_move_sources(
			    td, door, call, &call->dc_request_fds);
		if (install_error != 0 && reply_mapped)
			(void)kern_munmap(td, (vm_offset_t)reply_map_addr,
			    reply_map_size);
		door_call_local_drop(call);
		return (install_error);
	}

#ifdef DOORFS_TEST
	if (install_error == 0 && call->dc_reply_move_required)
		door_test_gate(DOOR_TEST_REPLY_MOVE_INSTALL);
#endif
	mtx_lock(&door->d_lock);
	call->dc_reply_install_error = install_error;
	call->dc_reply_install_done = true;
	cv_broadcast(&call->dc_cv);
	/* Successful receiver installation commits reply MOVE. Revoke cannot
	 * turn that installed transfer into an error while hiding receiver fds.
	 * SERVER retains the call until source close and acknowledgement. */
	if (install_error == 0 && call->dc_reply_move_required) {
		while (!call->dc_reply_move_done)
			(void)door_call_wait_client_locked(
			    door, call, td, false, NULL);
	}
	mtx_unlock(&door->d_lock);

	if (install_error == 0)
		door_fd_bundle_move_sources(
		    td, door, call, &call->dc_request_fds);
	if (install_error != 0 && reply_mapped)
		(void)kern_munmap(td, (vm_offset_t)reply_map_addr,
		    reply_map_size);
	door_call_local_drop(call);
	return (install_error);

unlock_drop:
	mtx_unlock(&door->d_lock);
early_drop:
	door_call_local_drop(call);
	return (error);
}

int
door_call_scalar(struct door *door, struct thread *td, uint64_t request_ptr,
    size_t request_size, uint64_t reply_ptr, size_t reply_capacity,
    uint64_t recv_desc_ptr, bool auto_map, uint64_t *reply_result_ptr,
    uint32_t *call_flagsp, uint64_t *packedp)
{
	struct door_ioc_call call;
	uint64_t packed;
	int error;

	call.dic_version = DOOR_ABI_VERSION;
	call.dic_flags = 0;
	call.dic_request_ptr = request_ptr;
	call.dic_request_size = request_size;
	call.dic_reply_ptr = reply_ptr;
	call.dic_reply_size = reply_capacity;
	call.dic_call_id = 0;
	call.dic_send_fd = -1;
	call.dic_recv_fd = -1;
	call.dic_send_desc_ptr = 0;
	call.dic_send_desc_count = 0;
	call.dic_recv_desc_ptr = recv_desc_ptr;
	call.dic_recv_desc_count = DOOR_FAST_CALL_DESC_CAP;

	error = door_call(door, &call, td, NULL, true, auto_map, NULL);
	if (error != 0)
		return (error);
	if (call.dic_reply_size > DOOR_FAST_CALL_REPLY_MASK ||
	    call.dic_recv_desc_count > DOOR_FAST_CALL_DESC_MASK) {
		if ((call.dic_flags & DOOR_CALL_F_AUTO_MAP) != 0)
			(void)kern_munmap(td, (vm_offset_t)call.dic_reply_ptr,
			    round_page((vm_size_t)call.dic_reply_size));
		return (EOVERFLOW);
	}
	packed = call.dic_reply_size | ((uint64_t)call.dic_recv_desc_count
					   << DOOR_FAST_CALL_DESC_SHIFT);
	if ((call.dic_flags & DOOR_CALL_F_ONEWAY) != 0)
		packed |= DOOR_FAST_CALL_F_ONEWAY;
	if (reply_result_ptr != NULL)
		*reply_result_ptr = call.dic_reply_ptr;
	if (call_flagsp != NULL)
		*call_flagsp = call.dic_flags;
	*packedp = packed;
	return (0);
}

static int
door_server_wait_locked(struct door *door, struct door_server_binding *ds)
{
	int error;
	bool used;

	error = door_shuttle_wait_locked(door, curthread, NULL, &ds->ds_cv,
	    DOOR_SHUTTLE_F_INTERRUPTIBLE | DOOR_SHUTTLE_F_IDLE_WAIT, NULL,
	    &used);
	if (used || error != EOPNOTSUPP)
		return (error);

	return (cv_wait_sig_shuttle(&ds->ds_cv, &door->d_lock, NULL, NULL, NULL,
	    DOOR_SHUTTLE_F_INTERRUPTIBLE | DOOR_SHUTTLE_F_IDLE_WAIT));
}

/*
 * Idle RETURN uses SIGDEFERSTOP_EINTR, unlike CALL's SILENT policy.
 * Check suspend without d_lock and recheck assignment/revoke afterwards.
 * If still idle, EINTR may unwind RETURN and remove the binding; the worker
 * can subsequently bind again. This helper does not suspend the kernel stack.
 */
static int
door_server_postwake_ast_locked(
    struct door *door, struct door_server_binding *ds, struct thread *td)
{
	struct proc *p;
	int error;

	mtx_assert(&door->d_lock, MA_OWNED);

	if (ds->ds_call != NULL || door->d_revoked) {
		return (0);
	}

	if (td_ast_pending(td, TDA_SUSPEND)) {
		p = td->td_proc;
		mtx_unlock(&door->d_lock);
		PROC_LOCK(p);
		/*
		 * Bound RETURN defers stops with SIGDEFERSTOP_EINTR at syscall entry.
		 * return_instead=1 permits safe EINTR/unwind without exiting this stack;
		 * an assignment or revoke that wins the recheck takes precedence.
		 */
		error = thread_suspend_check(1);
		PROC_UNLOCK(p);
		mtx_lock(&door->d_lock);

		if (ds->ds_call != NULL || door->d_revoked) {
			return (0);
		}
		if (error != 0) {
			return (error);
		}
	}

	if (!td_ast_pending(td, TDA_SIG)) {
		return (0);
	}

	mtx_unlock(&door->d_lock);
	error = sig_intr();
	mtx_lock(&door->d_lock);

	if (ds->ds_call != NULL || door->d_revoked) {
		return (0);
	}
	return (error);
}

/* d_lock is held on entry and return. */
static void
door_server_wait_request_ready_locked(struct door *door, struct door_call *call)
{
	u_int i;

	mtx_assert(&door->d_lock, MA_OWNED);
	/* ACTIVE alone is not capture publication; acquire pairs with ready release. */
	if (atomic_load_acq_int(&call->dc_request_ready) != 0)
		return;

	mtx_unlock(&door->d_lock);
	for (i = 0; i < DOOR_REQUEST_READY_SPINS; i++) {
		if (atomic_load_acq_int(&call->dc_request_ready) != 0)
			break;
		cpu_spinwait();
	}
	mtx_lock(&door->d_lock);

	while (atomic_load_acq_int(&call->dc_request_ready) == 0 &&
	       call->dc_state == DOOR_CALL_ACTIVE && !door->d_revoked)
		cv_wait(&call->dc_cv, &door->d_lock);
}

static bool
door_server_discard_cancelled_locked(
    struct door *door, struct door_server_binding *ds, struct door_call *call)
{
	if (call->dc_state != DOOR_CALL_CANCELLED &&
	    call->dc_state != DOOR_CALL_REVOKED)
		return (false);
	KASSERT(ds->ds_call == call, ("cancelled server call mismatch"));
	if (call->dc_state == DOOR_CALL_CANCELLED) {
		TAILQ_REMOVE(&door->d_active, call, dc_link);
		door_call_id_remove_locked(door, call);
		door->d_active_count--;
	}
	ds->ds_call = NULL;
	call->dc_server_td = NULL;
	door_call_detached_drop_locked(door, call);
	return (true);
}

/* Capacity refusal must remain one locked dequeue/requeue transaction.
 * Test export gates may release d_lock only for a request that fits; otherwise
 * observers could see a temporary request slot that never became available. */
static __inline bool
door_server_request_fits(const struct door_call *call, size_t capacity,
    uint64_t desc_ptr, uint32_t desc_capacity)
{
    return (call->dc_request.dx_size <= capacity &&
        (call->dc_request_fds.df_count == 0 ||
        (desc_ptr != 0 ? call->dc_request_fds.df_count <= desc_capacity :
        call->dc_request_fds.df_count <= 1)));
}

/*
 * Requeue an undelivered request for an undersized receive buffer. Later
 * export/copyout/descriptor-install errors retain the assignment for the
 * error/teardown path; this helper does not promise replay after EFAULT.
 * Activation owns SERVER. Internal one-way calls restore PENDING before
 * releasing SERVER; UNREF keeps its single queue/server lifetime reference.
 */
static void
door_server_requeue_undelivered_locked(
    struct door *door, struct door_server_binding *ds, struct door_call *call)
{
	mtx_assert(&door->d_lock, MA_OWNED);
	KASSERT(ds->ds_call == call, ("requeue server call mismatch"));
	KASSERT(call->dc_state == DOOR_CALL_ACTIVE,
	    ("requeue call in state %d", call->dc_state));

	TAILQ_REMOVE(&door->d_active, call, dc_link);
	door_call_id_remove_locked(door, call);
	door->d_active_count--;
	ds->ds_call = NULL;
	call->dc_server_td = NULL;
	call->dc_state = DOOR_CALL_PENDING;

	if (call->dc_type == DOOR_CALL_RPC && call->dc_oneway) {
		door_call_hold(call); /* restore async pending ownership */
	}

	TAILQ_INSERT_HEAD(&door->d_pending, call, dc_link);
	door_call_id_insert_locked(door, call);
	door->d_pending_count++;

	if (call->dc_type == DOOR_CALL_RPC) {
		door_call_drop(call); /* server reference */
	}
}

/* Clear only the exported request; the caller owns dir_flags. */
static __inline void
door_return_clear_request(struct door_ioc_return *arg)
{
	arg->dir_call_id = 0;
	arg->dir_request_size = 0;
	arg->dir_request_desc_count = 0;
	arg->dir_request_fd = -1;
	bzero(&arg->dir_cred, sizeof(arg->dir_cred));
}

/* Only the binding's own RETURN removes it. A completed old reply stays
 * successful; EXIT retires the worker without exporting another invocation. */
static bool
door_server_retire_epoch_locked(struct door *door, struct door_server_binding *ds,
    struct door_ioc_return *arg, bool *binding_drop)
{
    mtx_assert(&door->d_lock, MA_OWNED);
    if (ds->ds_receive_epoch == door->d_receive_epoch)
        return (false);
    KASSERT(ds->ds_call == NULL, ("transferred callback retains an assignment"));
    *binding_drop = door_server_remove_locked(door, ds);
    door_return_clear_request(arg);
    arg->dir_flags = (arg->dir_flags & DOOR_RETURN_F_COMPLETED) | DOOR_RETURN_F_EXIT;
    return (true);
}

/* Resource-bearing native-forward replies use the same independent reply
 * transaction as detached replies. No intermediate endpoint is used for final
 * FD installation, and no collector needs to run before MOVE can finish. */
static int
door_return_forward_resources_locked(struct door *door,
    struct door_server_binding *ds, struct door_call *call,
    struct door_ioc_return *arg, int status, uint8_t *data, size_t size,
    struct door_fd_bundle *fds)
{
    bool active;
    int error;

    mtx_assert(&door->d_lock, MA_OWNED);
    active = call->dc_state == DOOR_CALL_ACTIVE;
    if (active || call->dc_state == DOOR_CALL_CANCELLED) {
        TAILQ_REMOVE(&door->d_active, call, dc_link);
        door_call_id_remove_locked(door, call);
        door->d_active_count--;
    }
    ds->ds_call = NULL;
    call->dc_server_td = NULL;
    if (active)
        call->dc_state = DOOR_CALL_DONE;
    door_server_set_waiting_locked(door, ds, false);
    arg->dir_flags = DOOR_RETURN_F_COMPLETED | DOOR_RETURN_F_REWAIT;
    door_return_clear_request(arg);
    mtx_unlock(&door->d_lock);

    if (active) {
        if (status != 0) {
            door_fd_bundle_drop(fds, curthread);
            free(data, M_DOORFS);
            data = NULL;
            size = 0;
        }
        error = door_reply_publish_fds(call->dc_forward_reply, curthread,
            NULL, status, &data, size, fds);
        if (error != 0 && error != EALREADY) {
            /* A failed final RETURN still completes the RPC with that error.
             * None of the rejected source MOVE descriptors were consumed. */
            door_fd_bundle_drop(fds, curthread);
            free(data, M_DOORFS);
            data = NULL;
            (void)door_reply_publish_fds(call->dc_forward_reply, curthread,
                NULL, error, &data, 0, fds);
        }
    }
    door_fd_bundle_drop(fds, curthread);
    free(data, M_DOORFS);
    door_call_drop(call); /* server */
    door_call_drop(call); /* local pin from async RETURN */
    return (0);
}

/*
 * Complete a deferred RPC.  Enter with d_lock held and return unlocked,
 * including errors.  Keep copyin, taskqueue state and their stack frame out
 * of the synchronous RETURN path.  The server reference pins the call and
 * the owner thread keeps its binding alive while d_lock is dropped.
 */
static __noinline int
door_return_async_locked(struct door *door, struct door_server_binding *ds,
    struct door_ioc_return *arg)
{
	struct door_async_batch batch;
	struct door_fd_bundle fds;
	struct door_call *call;
	uint8_t *data;
	size_t size;
	int status;
	bool descriptor_reply, forward_resources;

	mtx_assert(&door->d_lock, MA_OWNED);
	door_async_batch_init(&batch);
	call = ds->ds_call;
	door_call_hold(call); /* across copyin and server-reference drop */
	size = (size_t)arg->dir_reply_size;
	status = 0;
	data = NULL;
	bzero(&fds, sizeof(fds));
	descriptor_reply = false;
	forward_resources = call->dc_forward_reply != NULL &&
	    !call->dc_forward_detached &&
	    (arg->dir_reply_desc_count != 0 || arg->dir_reply_fd >= 0);
	if ((arg->dir_reply_desc_count != 0 || arg->dir_reply_fd >= 0) &&
	    !call->dc_async_reply_desc && !forward_resources)
		status = ENOTSUP;
	else if (size > DOOR_ASYNC_REPLY_MAX)
		status = EMSGSIZE;
	if (status == 0)
		status = door_check_limits_locked(door, size,
		    door_input_desc_count(arg->dir_reply_desc_count,
		    arg->dir_reply_fd));
	mtx_unlock(&door->d_lock);
	if (status == 0 &&
	    (arg->dir_reply_desc_count != 0 || arg->dir_reply_fd >= 0))
		status = door_fd_bundle_capture(curthread, arg->dir_reply_desc_ptr,
		    arg->dir_reply_desc_count, arg->dir_reply_fd, &fds);
	if (status == 0 && size != 0) {
		data = malloc(size, M_DOORFS, M_WAITOK);
		if (copyin((const void *)(uintptr_t)arg->dir_reply_ptr,
		    data, size) != 0) {
			free(data, M_DOORFS);
			data = NULL;
			status = EFAULT;
		}
	}
	mtx_lock(&door->d_lock);
	/* copyin dropped d_lock; teardown may have detached this assignment. */
	if (ds->ds_call != call) {
		mtx_unlock(&door->d_lock);
		if (data != NULL)
			free(data, M_DOORFS);
		door_fd_bundle_drop(&fds, curthread);
		door_call_drop(call);
		return (EBADF);
	}
    if (status == 0 && call->dc_state == DOOR_CALL_ACTIVE) {
        status = door_bound_resource_guard_locked(door, call, &fds);
        if (status == ENOMEM)
            status = ENOBUFS; /* Legacy rejected-reply recovery contract. */
    }
	if (forward_resources)
		return (door_return_forward_resources_locked(door, ds, call, arg,
		    status, data, size, &fds));
	if (call->dc_state == DOOR_CALL_ACTIVE) {
		TAILQ_REMOVE(&door->d_active, call, dc_link);
		door_call_id_remove_locked(door, call);
		door->d_active_count--;
		call->dc_state = DOOR_CALL_DONE;
		call->dc_error = status;
		if (status == 0 && fds.df_count != 0) {
			call->dc_reply_fds = fds;
            door_gc_bundle_publish(call->dc_reply_fds.df_gc);
			bzero(&fds, sizeof(fds));
			call->dc_async_source = door;
			door_hold(door);
			TAILQ_INSERT_TAIL(&door->d_async_replies, call,
			    dc_async_reply_link);
			door_call_id_insert_locked(door, call);
			descriptor_reply = true;
		}
		door_async_schedule_locked(door, call, status,
		    data, status == 0 ? size : 0, &batch);
		data = NULL;
	}
	if (call->dc_state == DOOR_CALL_CANCELLED) {
		TAILQ_REMOVE(&door->d_active, call, dc_link);
		door_call_id_remove_locked(door, call);
		door->d_active_count--;
	}
	ds->ds_call = NULL;
	call->dc_server_td = NULL;
	/* This completion returns REWAIT instead of fusing the next receive.
	 * The worker is runnable, but must not accept a direct assignment before
	 * it re-enters RETURN with call_id == 0. Otherwise that receive-only
	 * invocation mistakes the newly assigned call for a reply and fails its
	 * call-id check. New requests remain pending until next_request publishes
	 * the worker as waiting under d_lock. */
	door_server_set_waiting_locked(door, ds, false);
	arg->dir_flags = DOOR_RETURN_F_COMPLETED |
	    DOOR_RETURN_F_REWAIT;
	door_return_clear_request(arg);
	mtx_unlock(&door->d_lock);
	door_async_batch_complete_forward(&batch);
	if (descriptor_reply) {
		mtx_lock(&door->d_lock);
		while (!call->dc_reply_install_done)
			cv_wait(&call->dc_cv, &door->d_lock);
		status = call->dc_reply_install_error;
		mtx_unlock(&door->d_lock);
		if (status == 0)
			door_fd_bundle_move_sources(curthread, door, call,
			    &call->dc_reply_fds);
		mtx_lock(&door->d_lock);
		TAILQ_REMOVE(&door->d_async_replies, call, dc_async_reply_link);
		door_call_id_remove_locked(door, call);
		call->dc_reply_move_done = true;
		cv_broadcast(&call->dc_cv);
		mtx_unlock(&door->d_lock);
	}
	door_fd_bundle_drop(&fds, curthread);
	if (data != NULL)
		free(data, M_DOORFS);
	door_call_drop(call); /* server */
	door_call_drop(call); /* local */
	return (0);
}

static int
door_return(struct door *door, struct door_ioc_return *arg, struct thread *td,
    struct door_ioc_shm_ref *shm_ref, uint64_t *shm_ptr,
    struct door_server_binding *bound_ds, bool scalar_fast,
    uint64_t *fast_result)
{
	struct door_server_binding *ds;
	struct door_call *call, *completed;
	struct door_reply_cache *reply_cache;
	struct door_xfer reply;
	struct door_fd_bundle reply_fds;
	size_t capacity, request_size;
	uint32_t desc_capacity, input_flags;
	bool binding_drop, completed_cancelled, reply_initialized, reply_unref;
	bool resizable, completed_oneway;
	int error;

	/* Old amd64 callers supplied unnamed padding; never validate it. */
	arg->dir_padding = 0;
	if (!scalar_fast &&
	    (arg->dir_version != DOOR_ABI_VERSION ||
		(arg->dir_reply_size != 0 && arg->dir_reply_ptr == 0) ||
		(arg->dir_request_size != 0 && arg->dir_request_ptr == 0) ||
		arg->dir_reply_fd < -1))
		return (EINVAL);
	if (!scalar_fast && (arg->dir_reply_size > SIZE_MAX ||
				arg->dir_request_size > SIZE_MAX))
		return (EOVERFLOW);
	/*
	 * RETURN authorization is the server binding itself.  BIND is owner-only
	 * and binds a concrete struct thread; checking door_list ownership again
	 * here would take the global door_list_lock on every RPC.
	 */
	reply_initialized = false;
	if (!scalar_fast) {
		bzero(&reply, sizeof(reply));
		bzero(&reply_fds, sizeof(reply_fds));
		reply_initialized = true;
	}
	if (!scalar_fast && shm_ref != NULL)
		bzero(shm_ref, sizeof(*shm_ref));
	if (!scalar_fast && shm_ptr != NULL)
		*shm_ptr = 0;
	reply_cache = NULL;
	reply_unref = false;
	binding_drop = false;
	completed = NULL;

	input_flags = arg->dir_flags;
	resizable = (input_flags & DOOR_RETURN_F_RESIZABLE) != 0;
	capacity = arg->dir_request_size;
	desc_capacity = arg->dir_request_desc_count;
	arg->dir_flags = 0;

	mtx_lock(&door->d_lock);
	if (__predict_true(bound_ds != NULL)) {
		ds = bound_ds;
	} else {
		ds = door_server_find_locked(door, td);
	}
	if (ds == NULL) {
		door_send_possible_notify_locked(door);
		mtx_unlock(&door->d_lock);
		return (EPERM);
	}

    if (door_server_retire_epoch_locked(door, ds, arg, &binding_drop)) {
        call = NULL;
        error = 0;
        goto unlock;
    }

	/*
	 * Revoke/cancel may race with direct dispatch to a worker which was
	 * already sleeping in RETURN.
	 *
	 * In that case ds->ds_call is assigned (typically call id 1), but this
	 * invocation of RETURN still has dir_call_id == 0 because the request has
	 * never been exported to userspace.  The normal completion fast path
	 * therefore cannot match the call id.  Previously the later
	 * `door->d_revoked` check returned EBADF immediately and left the server
	 * reference attached to ds_call.  Worker teardown usually cleaned it, but
	 * the rapid doorctl ONEWAY generation-replacement race can remove the
	 * generation before that cleanup, leaking exactly one server reference.
	 *
	 * Consume an already CANCELLED/REVOKED assigned request here, before any
	 * call-id/reply handling.  This is the same owner-side operation used
	 * later in next_request, but it must also cover a worker waking from its
	 * original dir_call_id == 0 wait.
	 */
	if (arg->dir_call_id == 0 && ds->ds_call != NULL &&
	    (ds->ds_call->dc_state == DOOR_CALL_CANCELLED ||
		ds->ds_call->dc_state == DOOR_CALL_REVOKED)) {
		call = ds->ds_call;
		KASSERT(door_server_discard_cancelled_locked(door, ds, call),
		    ("failed to discard cancelled/revoked assigned call"));
		call = NULL;
	}

	if (__predict_false(ds->ds_call != NULL && ds->ds_call->dc_async &&
	    ds->ds_call->dc_id == arg->dir_call_id))
		return (door_return_async_locked(door, ds, arg));

	/*
	 * Completion fast paths.
	 *
	 * ONEWAY never has a client reply and therefore only accepts an empty
	 * server completion.  DOOR_NO_RETURN keeps ordinary synchronous CALL
	 * semantics, but an empty reply can complete directly under this first
	 * d_lock acquisition without constructing reply transport state.
	 */
	if (ds->ds_call != NULL && ds->ds_call->dc_id == arg->dir_call_id &&
	    ds->ds_call->dc_type == DOOR_CALL_RPC) {
		bool empty_reply, fast_empty;

		call = ds->ds_call;
		empty_reply = arg->dir_reply_size == 0 &&
			      arg->dir_reply_fd < 0 &&
			      arg->dir_reply_desc_count == 0;

		if (call->dc_oneway && !empty_reply) {
			door_send_possible_notify_locked(door);
			mtx_unlock(&door->d_lock);
			return (EINVAL);
		}

		/*
		 * An explicit empty descriptor-free reply has no transport or
		 * install barrier regardless of endpoint attributes.  Complete it
		 * under this first lock acquisition; DOOR_NO_RETURN remains an API
		 * policy hint, not a requirement for the safe empty completion.
		 */
		fast_empty = empty_reply;
		if (__predict_true(fast_empty)) {
			completed_cancelled =
			    call->dc_state == DOOR_CALL_CANCELLED ||
			    call->dc_state == DOOR_CALL_REVOKED;
			if (call->dc_state == DOOR_CALL_ACTIVE ||
			    call->dc_state == DOOR_CALL_CANCELLED) {
				TAILQ_REMOVE(&door->d_active, call, dc_link);
				door_call_id_remove_locked(door, call);
				door->d_active_count--;
			}
			ds->ds_call = NULL;

			if (!completed_cancelled) {
				call->dc_error = 0;
				call->dc_state = DOOR_CALL_DONE;
				if (!call->dc_oneway) {
					door_call_wake_client_locked(
					    call, DOOR_SHUTTLE_F_REPLY);
				}
			}

			call->dc_server_td = NULL;
			completed_oneway = call->dc_oneway;
			completed = call;
			arg->dir_flags |= DOOR_RETURN_F_COMPLETED;

			/* Release detached SERVER before waiting for unrelated work. The
			 * final-drop interlock also covers a concurrent client release. */
			if (!completed_cancelled && !completed_oneway) {
				door_call_detached_drop_locked(door, call);
				completed = NULL;
			}

			/*
			 * Do not retain a cancelled transaction across the fused
			 * wait-for-next operation.  Its client may already have left
			 * the kernel and the only remaining reference belongs to this
			 * server completion.  Return a re-wait token so libdoor unwinds
			 * the callback and enters a fresh RETURN with call_id == 0.
			 */
			if (completed_cancelled && !completed_oneway) {
				door_server_set_waiting_locked(door, ds, false);
				door_return_clear_request(arg);
				arg->dir_flags |= DOOR_RETURN_F_REWAIT;
				call = NULL;
				error = 0;
				goto unlock;
			}

			KASSERT(ds->ds_call == NULL,
			    ("fast empty completion left server busy"));

			/*
			 * ONEWAY completion is independent of the original caller.  When a
			 * successor is already queued, retain the fused RETURN policy:
			 * release the old server reference and consume the next request
			 * without an extra userspace/kernel round trip.  An empty queue must
			 * still unwind this door_return() to preserve the public callback
			 * completion contract.
			 *
			 * The old REWAIT policy imposed one extra userspace/kernel round
			 * trip per queued ONEWAY request.  More importantly, an unbound
			 * worker lost its scheduler locality on every item, reducing a
			 * full pending queue to repeated cold worker rediscovery.
			 *
			 * A revoked or cancelled transaction remains conservative.  Its
			 * final server reference may be the only lifetime reference, and
			 * revoke also makes an implicit wait-for-next invalid.
			 */
			if (completed_oneway) {
				if (door->d_revoked || completed_cancelled) {
					door_server_set_waiting_locked(door, ds, false);
					door_return_clear_request(arg);

					if (door->d_revoked) {
						binding_drop =
						    door_server_remove_locked(door, ds);
						arg->dir_flags |= DOOR_RETURN_F_EXIT;
					} else {
						arg->dir_flags |= DOOR_RETURN_F_REWAIT;
					}

					door_send_possible_notify_locked(door);
					mtx_unlock(&door->d_lock);
					if (binding_drop)
						door_server_binding_drop(ds);
					door_call_drop(completed);
					return (0);
				}

				KASSERT(completed == call,
				    ("ONEWAY completion reference mismatch"));

				/*
				 * Preserve the public ONEWAY completion contract when this
				 * worker drained the last queued request.  door_return() must
				 * return to the callback in that case; libdoor will issue a
				 * fresh wait after the callback unwinds.
				 *
				 * Fuse only an already queued successor.  Keeping ds_waiting
				 * clear while dropping the completed reference also prevents
				 * a racing newer submitter from bypassing an older pending
				 * request through direct dispatch.
				 */
				if (TAILQ_EMPTY(&door->d_pending)) {
					door_server_set_waiting_locked(door, ds, false);
					door_return_clear_request(arg);
					arg->dir_flags |= DOOR_RETURN_F_REWAIT;
					door_call_detached_drop_locked(door, completed);
					completed = NULL;
					call = NULL;
					error = 0;
					goto unlock;
				}

				door_call_detached_drop_locked(door, completed);
				completed = NULL;
				call = NULL;
				goto next_request;
			}

			door_server_set_waiting_locked(door, ds, true);

			call = NULL;
			goto next_request;
		}
		call = NULL;
	}

	if (!reply_initialized) {
		bzero(&reply, sizeof(reply));
		bzero(&reply_fds, sizeof(reply_fds));
		reply_initialized = true;
	}
	if (arg->dir_reply_size != 0) {
		reply_cache = ds->ds_reply_cache;
		door_reply_cache_hold(reply_cache);
	}

	if (ds->ds_call != NULL && ds->ds_call->dc_id == arg->dir_call_id &&
	    ds->ds_call->dc_type == DOOR_CALL_UNREF)
		reply_unref = true;

	if (door->d_revoked)
		error = EBADF;
	else if (reply_unref) {
		if (arg->dir_reply_size != 0 || arg->dir_reply_fd >= 0 ||
		    arg->dir_reply_desc_count != 0)
			error = EINVAL;
		else
			error = 0;
	} else if (arg->dir_call_id != 0 || arg->dir_reply_size != 0 ||
		   arg->dir_reply_fd >= 0 || arg->dir_reply_desc_count != 0) {
		error =
		    door_check_limits_locked(door, (size_t)arg->dir_reply_size,
			door_input_desc_count(
			    arg->dir_reply_desc_count, arg->dir_reply_fd));
	} else {
		error = 0;
	}
	/*
	 * A reply-policy failure belongs to the current RPC, not to the server
	 * binding.  Complete the client with the same error and leave the worker
	 * bound so libdoor can discard this reply and wait for another call.
	 */
	if (error != 0 && ds != NULL && ds->ds_call != NULL &&
	    ds->ds_call->dc_id == arg->dir_call_id &&
	    ds->ds_call->dc_type == DOOR_CALL_RPC &&
	    (error == ENOTSUP || error == ENFILE || error == ENOBUFS)) {
		call = ds->ds_call;
		if (call->dc_state == DOOR_CALL_ACTIVE ||
		    call->dc_state == DOOR_CALL_CANCELLED) {
			TAILQ_REMOVE(&door->d_active, call, dc_link);
			door_call_id_remove_locked(door, call);
			door->d_active_count--;
		}
		ds->ds_call = NULL;
		call->dc_server_td = NULL;
		if (call->dc_state == DOOR_CALL_ACTIVE) {
			call->dc_error = error;
			call->dc_state = DOOR_CALL_DONE;
			door_call_wake_client_locked(
			    call, DOOR_SHUTTLE_F_REPLY);
		}
		door_send_possible_notify_locked(door);
		mtx_unlock(&door->d_lock);
		door_reply_cache_drop(reply_cache);
		reply_cache = NULL;
		door_call_drop(call); /* server reference */
		return (error);
	}
	door_send_possible_notify_locked(door);
	mtx_unlock(&door->d_lock);
	if (error != 0) {
		door_reply_cache_drop(reply_cache);
		return (error);
	}

	if (__predict_false(arg->dir_reply_size != 0))
		error = door_xfer_capture_reply_cached(&reply, td,
		    arg->dir_reply_ptr, (size_t)arg->dir_reply_size,
		    reply_cache);
	else
		error = 0;
	door_reply_cache_drop(reply_cache); /* temporary lookup reference */
	reply_cache = NULL;
	if (error != 0)
		return (error);
	if (__predict_false(
		arg->dir_reply_desc_count != 0 || arg->dir_reply_fd >= 0))
		error = door_fd_bundle_capture(td, arg->dir_reply_desc_ptr,
		    arg->dir_reply_desc_count, arg->dir_reply_fd, &reply_fds);
	else
		error = 0;
	if (error != 0) {
		door_xfer_destroy(&reply);
		return (error);
	}

	request_size = 0;
	/* Preserve DOOR_RETURN_F_COMPLETED from a fused prior completion. */
	arg->dir_request_fd = -1;
	completed_cancelled = false;
	call = NULL;

	mtx_lock(&door->d_lock);
	ds = door_server_find_locked(door, td);
	if (ds == NULL) {
		error = EPERM;
		goto unlock;
	}

	if (ds->ds_call != NULL) {
		call = ds->ds_call;
		if (arg->dir_call_id != call->dc_id) {
			error = EINVAL;
			goto unlock;
		}
		if (call->dc_type == DOOR_CALL_UNREF &&
		    (arg->dir_reply_size != 0 || arg->dir_reply_fd >= 0 ||
			arg->dir_reply_desc_count != 0)) {
			error = EINVAL;
			goto unlock;
		}
        if (call->dc_state == DOOR_CALL_ACTIVE) {
            error = door_bound_resource_guard_locked(door, call, &reply_fds);
            if (error != 0) {
                if (error == ENOMEM)
                    error = ENOBUFS;
                /* Legacy RETURN completes a rejected reply with an RPC error,
                 * as for descriptor policy failure. Acceptance-only RETURN
                 * APIs instead retain binding and allow a caller retry. */
                TAILQ_REMOVE(&door->d_active, call, dc_link);
                door_call_id_remove_locked(door, call);
                door->d_active_count--;
                ds->ds_call = NULL;
                call->dc_server_td = NULL;
                call->dc_error = error;
                call->dc_state = DOOR_CALL_DONE;
                door_call_wake_client_locked(call, DOOR_SHUTTLE_F_REPLY);
                door_server_set_waiting_locked(door, ds, false);
                arg->dir_flags = DOOR_RETURN_F_COMPLETED | DOOR_RETURN_F_REWAIT;
                door_return_clear_request(arg);
                door_send_possible_notify_locked(door);
                mtx_unlock(&door->d_lock);
                door_fd_bundle_drop(&reply_fds, td);
                door_xfer_destroy(&reply);
                door_call_drop(call); /* server reference */
                return (error);
            }
        }
		completed_cancelled = (call->dc_state == DOOR_CALL_CANCELLED ||
				       call->dc_state == DOOR_CALL_REVOKED);
		if (call->dc_state == DOOR_CALL_ACTIVE ||
		    call->dc_state == DOOR_CALL_CANCELLED) {
			TAILQ_REMOVE(&door->d_active, call, dc_link);
			door_call_id_remove_locked(door, call);
			door->d_active_count--;
		}
		ds->ds_call = NULL;

		if (call->dc_type == DOOR_CALL_UNREF) {
			if (!completed_cancelled) {
				call->dc_state = DOOR_CALL_DONE;
				call->dc_error = 0;
			}
		} else if (!completed_cancelled) {
			call->dc_reply = reply;
			bzero(&reply, sizeof(reply));
			call->dc_reply_fds = reply_fds;
			bzero(&reply_fds, sizeof(reply_fds));
			call->dc_reply_move_required =
			    door_fd_bundle_has_move(&call->dc_reply_fds);
			call->dc_reply_move_done = false;
			call->dc_error = 0;
			call->dc_state = DOOR_CALL_DONE;

			/*
			 * Publish this worker as reservable before handing execution
			 * back to the client.  The completed call is no longer attached
			 * to ds->ds_call; the local call pointer and server reference keep
			 * it alive through reply_install_done.
			 *
			 * A following client may reserve ds->ds_call immediately.
			 * door_call_activate_locked() clears ds_waiting atomically, and
			 * this server consumes that next call only after finishing the
			 * old reply-install barrier below.
			 *
			 * Keep MOVE replies conservative: sender-side fdclose() and the
			 * move acknowledgement still belong to the completed call.
			 */
			if (!call->dc_reply_move_required) {
				KASSERT(ds->ds_call == NULL,
				    ("early-available server already has a "
				     "call"));
				door_server_set_waiting_locked(door, ds, true);
			}

			door_call_wake_client_locked(
			    call, DOOR_SHUTTLE_F_REPLY);

			/*
			 * Fast completion is safe only when the published reply no
			 * longer aliases mutable server userspace.  BUFFER replies are
			 * private kernel copies and NONE has no payload, so the client's
			 * reference is sufficient to keep their contents alive while the
			 * server immediately re-enters the worker dispatch path.
			 *
			 * PAGES replies merely hold the server's userspace pages.  A
			 * reused worker can overwrite those pages in its next callback
			 * before the previous client finishes door_xfer_copyout(), so
			 * page-backed replies must retain the v13 install barrier.
			 * Descriptor-bearing replies also retain the barrier, preserving
			 * ordinary descriptor delivery and the stricter MOVE protocol.
			 */
			if (call->dc_reply_fds.df_count != 0 ||
			    call->dc_reply.dx_mode == DOOR_XFER_PAGES) {
				/* A published MOVE reply must receive install success/failure
				 * even after revoke. The client may be installing receiver fds
				 * outside d_lock; leaving here could strand its commit. */
				while (!call->dc_reply_install_done &&
				       (call->dc_reply_move_required || !door->d_revoked))
					cv_wait(&call->dc_cv, &door->d_lock);
				if (call->dc_reply_install_done) {
					if (call->dc_reply_install_error == 0 &&
					    call->dc_reply_move_required) {
						/*
						 * fdclose() acquires the process filedesc lock, so
						 * drop d_lock first.  The server call reference keeps
						 * the descriptor bundle alive while the source is
						 * removed.
						 */
						door_send_possible_notify_locked(door);
						mtx_unlock(&door->d_lock);
#ifdef DOORFS_TEST
						door_test_gate(DOOR_TEST_REPLY_MOVE_CLOSE);
#endif
						door_fd_bundle_move_sources(td,
						    door, call,
						    &call->dc_reply_fds);
						mtx_lock(&door->d_lock);
					}
					/* After source close, acknowledge MOVE to the client. */
					call->dc_reply_move_done = true;
					door_call_wake_client_locked(
					    call, DOOR_SHUTTLE_F_REPLY);
				}
			}
		}
		call->dc_server_td = NULL;

		/*
		 * The local SERVER ref protects the detached call through install/MOVE.
		 * The client may already have dropped its ref. Release SERVER through the
		 * final-drop interlock, never retain it across the next receive.
		 */
		if (call->dc_type == DOOR_CALL_RPC && !completed_cancelled) {
			door_call_detached_drop_locked(door, call);
			call = NULL;
			completed = NULL;
		} else {
			completed = call;
		}
		arg->dir_flags |= DOOR_RETURN_F_COMPLETED;

		/*
		 * A cancelled completion has no reply-install barrier and must not
		 * keep its final server reference across the next worker wait.
		 * Finish this transaction now; libdoor will issue a clean re-wait.
		 */
		if (completed_cancelled && completed != NULL &&
		    completed->dc_type == DOOR_CALL_RPC && !completed->dc_oneway) {
			door_server_set_waiting_locked(door, ds, false);
			door_return_clear_request(arg);
			arg->dir_flags |= DOOR_RETURN_F_REWAIT;
			call = NULL;
			error = 0;
			goto unlock;
		}
	} else if (arg->dir_call_id != 0 || arg->dir_reply_size != 0 ||
		   arg->dir_reply_fd >= 0 || arg->dir_reply_desc_count != 0) {
		error = EINVAL;
		goto unlock;
	}

next_request:
    if (door_server_retire_epoch_locked(door, ds, arg, &binding_drop)) {
        call = NULL;
        error = 0;
        goto unlock;
    }
	while (ds->ds_call == NULL &&
        (TAILQ_EMPTY(&door->d_pending) || door->d_callback_paused) &&
        ds->ds_receive_epoch == door->d_receive_epoch && !door->d_revoked) {
		/*
		 * Idempotent for the early-available path.  If a client reserved
		 * this worker during reply_install_done, ds_call is already non-NULL
		 * and this loop is skipped.
		 */
		door_server_set_waiting_locked(door, ds, true);
		error = door_server_wait_locked(door, ds);

		if (error == 0 && ds->ds_call == NULL && !door->d_revoked)
			error = door_server_postwake_ast_locked(door, ds, td);

		if (error != 0) {
			/*
			 * Assignment/revoke may win after the interruptible wait has
			 * selected an error but before d_lock is reacquired.  A binding
			 * which owns ds_call must never be removed.  Prioritize the
			 * committed Door state, exactly as postwake AST handling does,
			 * and let the loop exit through the normal assigned/revoked
			 * path on its next condition check.
			 */
			if (ds->ds_call != NULL || door->d_revoked) {
				error = 0;
				continue;
			}
			door_server_set_waiting_locked(door, ds, false);
			binding_drop = door_server_remove_locked(door, ds);
			error = EINTR;
			goto unlock;
		}
		/* Direct dispatch clears ds_waiting before signalling ds_cv. */
		if (ds->ds_call == NULL)
			door_server_set_waiting_locked(door, ds, false);
	}
	if (door->d_revoked) {
		/*
		 * The worker may have entered this RETURN before the ONEWAY request
		 * existed, slept in next_request with dir_call_id == 0, then raced:
		 *
		 *   direct dispatch -> ds_call = call
		 *   revoke          -> call state = REVOKED, removed from d_active
		 *   wake worker
		 *
		 * We are therefore already past the function-entry discard added in
		 * v10.17.  Do not remove/free the binding while it still owns the
		 * assigned server reference.  Consume that undelivered revoked call
		 * first, then tear down the binding.
		 */
		if (ds->ds_call != NULL) {
			call = ds->ds_call;
			KASSERT(call->dc_state == DOOR_CALL_REVOKED ||
				    call->dc_state == DOOR_CALL_CANCELLED,
			    ("revoked Door has assigned call in state %d",
				call->dc_state));
			KASSERT(door_server_discard_cancelled_locked(
				    door, ds, call),
			    ("failed to discard revoked assigned call after "
			     "wait"));
			call = NULL;
		}

		door_server_set_waiting_locked(door, ds, false);
		binding_drop = door_server_remove_locked(door, ds);
		error = EBADF;
		goto unlock;
	}

    if (door_server_retire_epoch_locked(door, ds, arg, &binding_drop)) {
        call = NULL;
        error = 0;
        goto unlock;
    }
	if (ds->ds_call != NULL) {
		call = ds->ds_call;
		KASSERT(call->dc_server_td == td,
		    ("direct dispatch server mismatch"));
	} else {
		call = TAILQ_FIRST(&door->d_pending);
		KASSERT(call != NULL, ("worker woke without assigned call"));
		TAILQ_REMOVE(&door->d_pending, call, dc_link);
		door_call_id_remove_locked(door, call);
		door->d_pending_count--;
		door_call_activate_locked(door, call, ds);

		/*
		 * This client slept before a concrete server was known.  Wake it so
		 * any subsequent wait can arm a precise client/server relationship.
		 */
		door_call_wake_client_locked(call, DOOR_SHUTTLE_F_DISPATCH);
	}

	if (call->dc_type == DOOR_CALL_RPC &&
	    __predict_false(call->dc_early_dispatch))
		door_server_wait_request_ready_locked(door, call);

#ifdef DOORFS_TEST
	if (call->dc_type == DOOR_CALL_RPC &&
        door_server_request_fits(call, capacity, arg->dir_request_desc_ptr,
            desc_capacity)) {
		bool still_assigned;
		door_call_hold(call);
		door_send_possible_notify_locked(door);
		mtx_unlock(&door->d_lock);
		door_test_gate(DOOR_TEST_EXPORT);
		mtx_lock(&door->d_lock);
		still_assigned = ds->ds_call == call;
		door_call_detached_drop_locked(door, call); /* TEMP, not SERVER */
		if (!still_assigned) {
			call = NULL;
			goto next_request;
		}
	}
#endif
	if (door_server_discard_cancelled_locked(door, ds, call)) {
		call = NULL;
		goto next_request;
	}
	if (door->d_revoked) {
		if (ds->ds_call != NULL) {
			call = ds->ds_call;
			ds->ds_call = NULL;
			call->dc_server_td = NULL;
			door_call_detached_drop_locked(door, call);
			call = NULL;
		}
		door_server_set_waiting_locked(door, ds, false);
		binding_drop = door_server_remove_locked(door, ds);
		error = EBADF;
		goto unlock;
	}

	if (call->dc_shm_region != NULL && shm_ref != NULL && shm_ptr != NULL) {
		error =
		    door_shm_server_export_locked(call, td, shm_ref, shm_ptr);
		if (error != 0)
			goto unlock;
		arg->dir_flags |= DOOR_RETURN_F_SHM;
	} else if (call->dc_shm_region != NULL) {
		error = ENOTSUP;
		goto unlock;
	}

	request_size = call->dc_request.dx_size;
	arg->dir_request_size = request_size;
	arg->dir_request_desc_count = call->dc_request_fds.df_count;
	arg->dir_call_id = call->dc_id;
	if (call->dc_type == DOOR_CALL_UNREF) {
		arg->dir_flags |= DOOR_RETURN_F_UNREF;
		bzero(&arg->dir_cred, sizeof(arg->dir_cred));
	} else if ((door->d_attributes & DOOR_NO_CRED) != 0) {
		bzero(&arg->dir_cred, sizeof(arg->dir_cred));
	} else if ((input_flags & DOOR_RETURN_F_CRED_LAZY) == 0) {
		door_export_cred(call, &arg->dir_cred);
	}
	if (!door_server_request_fits(call, capacity, arg->dir_request_desc_ptr,
        desc_capacity)) {
		door_server_requeue_undelivered_locked(door, ds, call);
		call = NULL;
		if (resizable) {
			arg->dir_flags &= DOOR_RETURN_F_COMPLETED;
			arg->dir_flags |= DOOR_RETURN_F_NEED_BUFS;
			arg->dir_call_id = 0;
			arg->dir_request_fd = -1;
			bzero(&arg->dir_cred, sizeof(arg->dir_cred));
			if (shm_ref != NULL)
				bzero(shm_ref, sizeof(*shm_ref));
			if (shm_ptr != NULL)
				*shm_ptr = 0;
			error = 0;
		} else {
			error = EMSGSIZE;
		}
		goto unlock;
	}

	/*
	 * Commit ONEWAY server delivery before releasing d_lock for request
	 * copyout/install.  Revoke must preserve the SERVER reference from this
	 * point onward because the callback may already be entering userspace.
	 *
	 * Marking here is deliberately conservative: if copyout/install later
	 * fails, worker/RETURN teardown still owns and releases the call.
	 */
	if (call != NULL && call->dc_type == DOOR_CALL_RPC && call->dc_oneway)
		call->dc_server_delivered = true;

	error = 0;

unlock:
	door_send_possible_notify_locked(door);
	mtx_unlock(&door->d_lock);

	/*
	 * The scalar empty-reply path has neither userspace transport to finish
	 * nor detached ownership to release.  Once the next empty request has
	 * been exported under d_lock, its call id is the complete result.  Keep
	 * that overwhelmingly common ping-pong case out of the generic cleanup,
	 * copyout and descriptor-install tail.
	 *
	 * reply_initialized being false proves that this invocation never
	 * entered the general reply-capture path.  The remaining predicates
	 * deliberately exclude revoke/cancel teardown, SHM and descriptor work.
	 */
	if (__predict_true(scalar_fast && !reply_initialized && error == 0 &&
			   call != NULL && completed == NULL && !binding_drop &&
			   call->dc_request.dx_size == 0 &&
			   call->dc_request_fds.df_count == 0 &&
			   call->dc_shm_region == NULL)) {
		if (__predict_true(
			fast_result != NULL && call->dc_type == DOOR_CALL_RPC &&
			arg->dir_call_id != 0 &&
			arg->dir_call_id < DOOR_FAST_RETURN_CALL_MASK &&
			(arg->dir_flags & ~DOOR_RETURN_F_COMPLETED) == 0))
			*fast_result =
			    DOOR_FAST_RETURN_F_REGISTER | arg->dir_call_id;
		return (0);
	}

	if (binding_drop)
		door_server_binding_drop(ds);
	if (completed != NULL) {
		door_call_drop(completed);
	}
	if (error == 0 && call != NULL && call->dc_request.dx_size != 0) {
		error = door_xfer_copyout(
		    &call->dc_request, td, arg->dir_request_ptr);
	}
	if (error == 0 && call != NULL && call->dc_request_fds.df_count != 0) {
		/* A native-forward child imports independent capabilities. Keep
		 * them out of a later exec; ordinary CALL keeps its legacy policy. */
		error = door_fd_bundle_install(td, &call->dc_request_fds,
		    arg->dir_request_desc_ptr, desc_capacity,
		    &arg->dir_request_fd,
		    call->dc_forward_reply != NULL ? O_CLOEXEC : 0);
	}
	if (reply_initialized && reply.dx_mode != DOOR_XFER_NONE)
		door_xfer_destroy(&reply);
	if (reply_initialized && reply_fds.df_files != NULL)
		door_fd_bundle_drop(&reply_fds, td);
	return (error);
}

static void
door_thread_cleanup_binding(struct door_server_binding *ds, struct thread *td)
{
	struct door_async_batch batch;
	struct door *door;
	struct door_call *call;
	bool drop_ref;

	door = ds->ds_door;
	if (door == NULL)
		return;

	call = NULL;
	drop_ref = false;
	door_async_batch_init(&batch);
	mtx_lock(&door->d_lock);

	/*
	 * Thread cleanup uses the direct thread slot. Its temporary ds_refs pin
	 * survives structural removal; retain the linked check for idempotence.
	 */
	if (!ds->ds_linked || ds->ds_td != td) {
		mtx_unlock(&door->d_lock);
		return;
	}

	call = ds->ds_call;
	if (call != NULL) {
		ds->ds_call = NULL;
		if (call->dc_state == DOOR_CALL_ACTIVE ||
		    call->dc_state == DOOR_CALL_CANCELLED) {
			TAILQ_REMOVE(&door->d_active, call, dc_link);
			door_call_id_remove_locked(door, call);
			door->d_active_count--;
		}
		if (call->dc_state == DOOR_CALL_ACTIVE) {
			/*
			 * Isolated thread disappearance keeps ECONNRESET semantics.
			 * Owner exit without backup has already run door_revoke(),
			 * so those calls arrive as REVOKED with EBADF published.
             * Callback backup preserves only the pending queue: an ACTIVE
             * dying-worker call follows ECONNRESET here and is never replayed.
			 */
			call->dc_error = ECONNRESET;
			call->dc_state = DOOR_CALL_DONE;
			if (call->dc_async)
				door_async_schedule_locked(
				    door, call, ECONNRESET, NULL, 0, &batch);
			if (call->dc_type != DOOR_CALL_UNREF)
				door_call_wake_client_locked(
				    call, DOOR_SHUTTLE_F_REPLY);
		}
		call->dc_server_td = NULL;
	}

	drop_ref = door_server_remove_locked(door, ds);
	mtx_unlock(&door->d_lock);
	door_async_batch_flush(&batch);

	if (call != NULL) {
		door_call_drop(call); /* server call reference */
	}
	if (drop_ref)
		door_server_binding_drop(ds); /* structural binding reference */
}

void
door_thread_cleanup_all(struct thread *td)
{
	struct door_server_binding *ds;

	/*
	 * A Door worker has at most one binding.  thread_dtor runs after td has
	 * stopped executing, while the binding's structural reference keeps ds
	 * and its Door alive.  Pin it across removal so cleanup remains robust if
	 * the structural reference is dropped by door_server_remove_locked().
	 */
	ds = td->td_door_server;
	if (ds == NULL)
		return;

	door_server_binding_hold(ds);
	door_thread_cleanup_binding(ds, td);
	door_server_binding_drop(ds);

	KASSERT(td->td_door_server == NULL,
	    ("Door thread cleanup left binding installed"));
}

/*
 * Process exit intentionally does not tear down bindings.
 *
 * door_revoke() wakes every server and marks assigned calls revoked.  A
 * RETURN worker removes its own binding after observing revoke; if it never
 * resumes, thread_dtor reaches the same object directly through
 * td_door_server.
 * This prevents a different process thread from freeing ds while RETURN still
 * has that pointer live after door_server_wait_locked().
 */

int
door_call_cap_array(struct door *door, struct door_ioc_call_cap_array *arg,
    struct thread *td, uint64_t result_ptr, bool *admitted)
{
    struct door_call_consume context = { .source = arg->dicac_entries,
        .size = arg->dicac_count, .result_ptr = result_ptr, .array_mode = true };
    int error;

    error = door_call(door, &arg->dicac_call, td, NULL, false, true, &context);
    *admitted = context.consumed;
    return (error);
}

int
door_call_ool_consumev(struct door *door, struct door_ioc_call_oolv *arg,
    const struct door_ool_batch *batch, struct thread *td, uint64_t result_ptr,
    bool *consumed)
{
    struct door_call_consume consume = { .batch = batch, .result_ptr = result_ptr };
    int error;

    error = door_call(door, &arg->dicov_call, td, NULL, false, true, &consume);
    *consumed = consume.consumed;
    return (error);
}

int
door_call_ool_consume(struct door *door, struct door_ioc_call_ool *arg,
    struct thread *td, uint64_t result_ptr, bool *consumed)
{
	struct door_call_consume consume = { .source = arg->dico_source,
	    .size = arg->dico_size, .result_ptr = result_ptr };
	int error;

	error = door_call(door, &arg->dico_call, td, NULL, false, true, &consume);
	*consumed = consume.consumed;
	return (error);
}

int
door_call_full(struct door *door, struct door_ioc_call *arg, struct thread *td)
{
	return (door_call(door, arg, td, NULL, false, true, NULL));
}

int
door_call_shm(
    struct door *door, struct door_ioc_call_shm *arg, struct thread *td)
{
	if (arg->dics_uniquifier != 0 &&
	    arg->dics_uniquifier != door->d_uniquifier)
		return (EXDEV);
	return (door_call(
	    door, &arg->dics_call, td, &arg->dics_shm, false, true, NULL));
}

int
door_info(struct door *door, struct door_ioc_info *info, struct thread *td)
{
	bool local;
	pid_t target;

	bzero(info, sizeof(*info));
	info->di_version = DOOR_ABI_VERSION;
	door_owner_snapshot(door, td->td_proc, &target, &local);
	info->di_target = target;
	if (local)
		info->di_flags |= DOOR_INFO_LOCAL;
	info->di_proc = 0;

	mtx_lock(&door->d_lock);
	if (door->d_revoked)
		info->di_flags |= DOOR_INFO_REVOKED;
	info->di_cookie = door->d_cookie;
	info->di_uniquifier = door->d_uniquifier;
	info->di_attributes = door->d_attributes;
	info->di_pending_calls = door->d_pending_count;
	info->di_active_calls = door->d_active_count;
	info->di_server_threads = door->d_server_count;
	info->di_jid = door->d_owner_cred != NULL
			   ? door->d_owner_cred->cr_prison->pr_id
			   : -1;
	mtx_unlock(&door->d_lock);
	return (0);
}
