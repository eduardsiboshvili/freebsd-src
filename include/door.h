/*-
 * Copyright (c) 2026 Eduard Siboshvili
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*-
 * Public libdoor interface for FreeBSD.
 *
 * This header preserves the public illumos Doors source interface while the
 * implementation uses the FreeBSD doorfs kernel transport.  Public structure
 * layouts and exported symbols form libdoor ABI 1 and must not be changed
 * incompatibly without a new shared-library major or symbol version.
 */
#ifndef _DOOR_H_
#define _DOOR_H_

#include <sys/door_core.h>
#include <sys/types.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef _UINT_T_DECLARED
typedef unsigned int uint_t;
#define _UINT_T_DECLARED
#endif

/*
 * ABI values used by door_info_t.  They are fixed-width handles rather than
 * native C pointers so the public layout is stable across data models.
 * di_proc and di_data may be converted back to process-local pointers only
 * when DOOR_LOCAL is present in di_attributes.
 */
typedef uint64_t door_ptr_t;
typedef uint64_t door_id_t;
typedef uint32_t door_attr_t;

#define DOOR_INVAL             (-1)    /* Invalid door descriptor. */
#define DOOR_QUERY             (-2)    /* Query the current worker binding. */

/*
 * data_ptr value delivered to a DOOR_UNREF callback.  It is a sentinel and
 * must not be dereferenced.  The callback receives data_size == 0 and no
 * descriptors.
 */
#define DOOR_UNREF_DATA        ((void *)(uintptr_t)1)

/* State attributes returned by door_info() or a creation callback. */
#define DOOR_LOCAL             DOOR_INFO_LOCAL
#define DOOR_REVOKED           DOOR_INFO_REVOKED
#define DOOR_IS_UNREF          0x00000020U /* Current callback is unref. */
#define DOOR_DEPLETION_CB      0x00000400U /* Transient depletion callback. */

/*
 * DOOR_UNREF_MULTI implies DOOR_UNREF and is normalized by libdoor.
 * DOOR_PRIVCREATE is included for illumos mask compatibility but is
 * output-only: applications must not pass it to either creation function.
 */
#define DOOR_CREATE_MASK (DOOR_UNREF | DOOR_PRIVATE | DOOR_UNREF_MULTI | \
    DOOR_REFUSE_DESC | DOOR_NO_CANCEL | DOOR_NO_DEPLETION_CB | \
    DOOR_PRIVCREATE | DOOR_ONEWAY | DOOR_NO_RETURN | DOOR_CROSS_JAIL | \
    DOOR_NO_CRED | DOOR_ALLOW_FORWARD | DOOR_ALLOW_DEFER)
#define DOOR_ATTR_MASK (DOOR_CREATE_MASK | DOOR_LOCAL | DOOR_REVOKED | \
    DOOR_IS_UNREF)

/* door_desc_t attributes. */
#define DOOR_DESCRIPTOR        0x00010000U /* d_descriptor contains an fd. */
#define DOOR_RELEASE           0x00040000U /* Transactionally move source fd. */

/*
 * The 4-byte packing of door_desc_t and door_info_t is part of ABI 1 and
 * matches the illumos x86 layout on amd64.
 */
#if defined(__GNUC__) || defined(__clang__)
#pragma pack(push, 4)
#endif

/* Descriptor metadata passed with an invocation or reply. */
typedef struct door_desc {
    door_attr_t d_attributes;
    union {
        struct {
            int d_descriptor;
            door_id_t d_id;
        } d_desc;
        int d_resv[5];
    } d_data;
} door_desc_t;

#define d_descriptor d_data.d_desc.d_descriptor
#define d_id         d_data.d_desc.d_id

/* Information returned by door_info().  di_resv must remain zero. */
typedef struct door_info {
    pid_t di_target;             /* Owner/server process, or -1 without a live owner. */
    door_ptr_t di_proc;          /* Local server procedure handle. */
    door_ptr_t di_data;          /* Creation cookie handle. */
    door_attr_t di_attributes;   /* Creation and current-state flags. */
    door_id_t di_uniquifier;     /* Stable identity of this door object. */
    int di_resv[4];              /* Reserved; applications must ignore. */
} door_info_t;

#if defined(__GNUC__) || defined(__clang__)
#pragma pack(pop)
#endif

/* Credentials of the client for the current server invocation. */
typedef struct door_cred {
    uid_t dc_euid;
    gid_t dc_egid;
    uid_t dc_ruid;
    gid_t dc_rgid;
    pid_t dc_pid;
    int dc_resv[4];              /* Reserved; applications must ignore. */
} door_cred_t;

/*
 * On input, data/descriptor fields describe the request and rbuf/rsize the
 * reply storage. Success points data_ptr at rbuf and returns a caller-owned
 * descriptor array (free after retaining/closing its fds). AUTO_MAP may replace
 * rbuf/rsize with a page-rounded mapping which the caller must munmap.
 * ONEWAY success clears data_ptr/data_size and desc_ptr/desc_num. Failure preserves visible fields, but
 * server effects and MOVE may already have committed; retry can repeat work.
 * A NULL argument invokes with an empty request and discards the result.
 */
typedef struct door_arg {
    char *data_ptr;
    size_t data_size;
    door_desc_t *desc_ptr;
    uint_t desc_num;
    char *rbuf;
    size_t rsize;
} door_arg_t;

/*
 * FreeBSD DoorFS persistent shared-memory extension.  A region is created and
 * mapped once, then hot-path calls pass only a region id plus offset/length.
 * Addresses are process-local and must never be sent to the peer.
 */
typedef uint64_t door_shm_id_t;

#define DOOR_SHM_READ          0x00000001U
#define DOOR_SHM_WRITE         0x00000002U
#define DOOR_SHM_RW            (DOOR_SHM_READ | DOOR_SHM_WRITE)
#define DOOR_SHM_CONSUMER_RO   0x00000004U
#define DOOR_SHM_PAIR          0x00000008U
#define DOOR_SHM_FLAG_MASK     (DOOR_SHM_RW | DOOR_SHM_CONSUMER_RO | DOOR_SHM_PAIR)

/* Region ids, held objects and VM mappings have separate lifetimes. Destroy
 * invalidates future export, even after capture, but leaves existing mappings.
 * Delivered callbacks can use those mappings. SHM is shared, not a snapshot;
 * applications synchronize edits and unmap each local mapping explicitly. */
typedef struct door_shm {
    door_shm_id_t dsh_region;
    void *dsh_addr;
    size_t dsh_size;
    uint_t dsh_flags;

    /*
     * Generation metadata filled by libdoor.  Applications should treat
     * these fields as read-only.  dsh_fd is a private duplicate pinned to
     * the Door generation which created/attached this mapping.
     */
    door_id_t dsh_uniquifier;
    int dsh_fd;
    uint32_t dsh_resv;
} door_shm_t;

typedef struct door_shm_ref {
    door_shm_id_t dsr_region;
    size_t dsr_offset;
    size_t dsr_size;

    /*
     * Optional strong generation identity.  door_shm_ref_init() always fills
     * this field.  A zero value denotes the legacy raw region-id form.
     */
    door_id_t dsr_uniquifier;
} door_shm_ref_t;

/*
 * Checked single-producer/single-consumer ring over a persistent region.
 * The control words and slot links are offsets and sequence numbers; no
 * process-local pointer is stored in shared memory.  Applications must use
 * the accessors below instead of modifying this structure.
 */
typedef struct door_shm_ring {
    door_shm_t dsr_shm;
    uint64_t dsr_slot_size;
    uint64_t dsr_slot_stride;
    uint64_t dsr_slot_count;
    uint64_t dsr_local_producer;
    uint64_t dsr_local_consumer;
    uint32_t dsr_role;
    uint32_t dsr_resv;
    uint64_t dsr_local_reservation;
} door_shm_ring_t;

/* Mutable producer slot.  It is valid only until commit() or abort(). */
typedef struct door_shm_ring_writer {
    void *drw_data;
    size_t drw_capacity;
    size_t drw_offset;
    uint64_t drw_sequence;
    uint64_t drw_reservation;
} door_shm_ring_writer_t;

/* Logical read view until consume; SPSC discipline, not VM immutability. */
typedef struct door_shm_ring_view {
    const void *drv_data;
    size_t drv_size;
    size_t drv_offset;
    uint64_t drv_sequence;
} door_shm_ring_view_t;

#define DOOR_SHM_RING_PRODUCER 0x00000001U
#define DOOR_SHM_RING_CONSUMER 0x00000002U

/*
 * FreeBSD named Door control plane.  CONNECT returns an ordinary Door
 * capability fd pinned to the generation current at connect time.
 */
#define DOOR_NAMED_GLOBAL      0x00000001U
/* Registration policies apply only to capabilities issued by named CONNECT. */
#define DOOR_NAMED_NO_PASS     0x00000002U
#define DOOR_NAMED_CONNECT_ONCE 0x00000004U

typedef struct door_named_info {
    int32_t dni_target_jid;
    uint32_t dni_attributes;
    uint64_t dni_uniquifier;
} door_named_info_t;

/* FreeBSD credential extension returned by door_ucred(). */
#define DOOR_UCRED_MAX_GROUPS 16
struct door_ucred {
    uid_t du_euid;
    uid_t du_ruid;
    uid_t du_suid;
    gid_t du_egid;
    gid_t du_rgid;
    gid_t du_sgid;
    pid_t du_pid;
    int32_t du_jid;
    uint32_t du_ngroups;
    gid_t du_groups[DOOR_UCRED_MAX_GROUPS];
};
typedef struct door_ucred door_ucred_t;
typedef struct door_ucred ucred_t;

/*
 * Server procedure invoked by a libdoor-managed worker.
 * Finish with door_return(), or delegate explicitly with door_forward().
 */
typedef void door_server_procedure_t(void *, char *, size_t,
    door_desc_t *, uint_t);

/* Process-wide legacy server-pool notification callback. */
typedef void door_server_func_t(door_info_t *);

/*
 * door_xcreate() worker factory.  start_func(start_arg) is the complete
 * libdoor worker entry point and must be run by the newly created thread.
 * Return 1 when a thread was created, 0 when no thread was created, and -1
 * on failure with errno set.
 */
typedef int door_xcreate_server_func_t(door_info_t *,
    void *(*start_func)(void *), void *start_arg, void *cookie);

/* Optional setup hook run in each xcreate worker before kernel binding. */
typedef void door_xcreate_thrsetup_func_t(void *);

/* Create a door and synchronously establish its initial managed worker. */
int door_create(door_server_procedure_t *, void *, uint_t);

/* Revoke a door owned by the current process.  Existing calls are aborted. */
int door_revoke(int);

/* Query a door descriptor or use DOOR_QUERY inside a server callback. */
int door_info(int, door_info_t *);

/*
 * Invoke a door.
 * Ordinary doors are synchronous.  DOOR_ONEWAY returns after the kernel has
 * snapshotted and queued/dispatched the request; on success it publishes an
 * empty result (data_ptr == NULL, data_size == 0, no descriptors).
 */
int door_call(int, door_arg_t *);
/* consumed is mandatory, outside source: set even on reply/cancel errors.
 * consumed=1 means admission removed source; never replay on that outcome. */
int door_call_ool_consume(int, door_arg_t *, void *, size_t, int *);

/*
 * FreeBSD DoorFS extension: compact data-only submit for a DOOR_ONEWAY
 * endpoint.  The request is fully snapshotted by the kernel before return.
 * No descriptor or reply state is constructed.
 */
int door_oneway(int, const void *, size_t);

/*
 * Ordinary Doors use kernel ASYNC_CALL and normal server callbacks/RETURN;
 * legacy DOOR_ONEWAY uses the registered reply protocol. The original callback
 * API has data-only replies; door_async_submit_desc opts into native fd replies,
 * up to 64 KiB. Callback-mode completions run on a fixed reply worker; close drains remaining
 * records with ECANCELED on the closing thread. Thread-affine runtimes must
 * marshal both cases. Completion bytes are borrowed only for the callback.
 * Close drains the reply endpoint, not callbacks executing at the peer.
 */
typedef struct door_async door_async_t;
typedef struct door_async_server door_async_server_t;
typedef struct door_async_request {
    uint64_t dar_id;
    uint64_t dar_token;
    pid_t dar_pid;
    int32_t dar_jid;
    const void *dar_data;
    size_t dar_size;
} door_async_request_t;
typedef void door_async_completion_t(uint64_t, int, const void *, size_t,
    void *);
/*
 * Native async descriptor replies. The descriptor array and data are borrowed
 * for this callback; each received fd belongs to the application, which must
 * retain or close it. Descriptor collection and MOVE acknowledgement complete
 * before user code runs. The original server may wait in door_return() until
 * collection; the submitting thread never waits for that reply.
 */
typedef void door_async_completion_desc_t(uint64_t, int, const void *, size_t,
    door_desc_t *, uint_t, void *);
int door_async_submit_desc(door_async_t *, const void *, size_t,
    door_async_completion_desc_t *, void *, uint64_t *);
/* Native async request descriptors (COPY or DOOR_RELEASE/MOVE).
 * A successful submit commits MOVE before returning; later cancellation,
 * revoke or receiver failure does not restore source FDs. Failed submit keeps
 * source FDs. Receiver visibility follows source close. No reply wait/thread
 * is added. Reply descriptors use the same explicit opt-in callback as above.
 */
int door_async_submit_fds(door_async_t *, const void *, size_t,
    const door_desc_t *, uint_t, door_async_completion_desc_t *, void *, uint64_t *);
/* Native async admission with new OOL at resource zero. Success removes source;
 * failure preserves mapping/MOVE and clears valid id_out. id_out, if supplied,
 * must be writable and outside source; completion may precede submit return. */
int door_async_submit_ool_consume(door_async_t *, const void *, size_t,
    void *, size_t, const door_desc_t *, uint_t,
    door_async_completion_desc_t *, void *, uint64_t *);
int door_async_open(int, size_t, door_async_t **);
/*
 * Native event-loop mode: no completion threads. Register the borrowed poll fd
 * with kqueue EVFILT_READ and call dispatch on that same existing application
 * thread. Dispatch never waits for data, but user callbacks/descriptor MOVE
 * acknowledgement may block. One dispatcher per context; recursion is EBUSY.
 * fd is owned by ctx: do not close, read or revoke it directly. Close drains
 * remaining callbacks with ECANCELED on the closing thread, as in callback mode.
 */
int door_async_open_poll(int, size_t, door_async_t **);
int door_async_poll_fd(const door_async_t *);
int door_async_dispatch(door_async_t *, unsigned int);
int door_async_reply_fd(const door_async_t *);
int door_async_token(const door_async_t *, uint64_t *);
int door_async_submit(door_async_t *, const void *, size_t,
    door_async_completion_t *, void *, uint64_t *);
int door_async_cancel(door_async_t *, uint64_t);
int door_async_request_parse(const void *, size_t, door_async_request_t *);
int door_async_respond(int, const door_async_request_t *, int,
    const void *, size_t);
int door_async_server_open(size_t, door_async_server_t **);
int door_async_server_register(door_async_server_t *, uint64_t, int);
int door_async_server_respond(door_async_server_t *,
    const door_async_request_t *, int, const void *, size_t);
int door_async_server_unregister(door_async_server_t *, uint64_t);
int door_async_server_close(door_async_server_t *);
int door_async_close(door_async_t *);

/*
 * Persistent DoorFS shared-memory extension.  CREATE maps a new region in the
 * caller.  ATTACH maps an existing region into the door owner/server process.
 * dsh_size is the exact requested/usable size; page rounding is private to
 * the VM implementation.  DOOR_SHM_CONSUMER_RO permanently caps the server
 * mapping at read-only and must be paired with a DOOR_SHM_READ attach.
 * UNMAP only removes the local mapping; DESTROY invalidates the creator-owned
 * region handle but deliberately does not unmap either participant.
 */
/* Pair regions reserve their first VM page for two 32-bit event words.
 * No field in that page authorizes access to another region or allocation. */
int door_shm_pair_create(int, size_t, door_shm_t *);
int door_shm_pair_attach(int, door_shm_id_t, door_shm_t *);
int door_shm_pair_load(const door_shm_t *, uint_t, uint32_t *);
int door_shm_pair_notify(const door_shm_t *, uint_t);
int door_shm_pair_wait(const door_shm_t *, uint_t, uint32_t, uint64_t);

#define DOOR_SHM_CHAIN_MAX_SEGMENTS 64U
struct door_shm_chain_segment {
    uint64_t dcs_offset;
    uint64_t dcs_length;
};
typedef struct door_shm_chain {
    uint64_t dsc_region;
    uint64_t dsc_uniquifier;
    uint64_t dsc_lease;
    uint64_t dsc_length;
    uint32_t dsc_count;
    uint32_t dsc_reserved;
    struct door_shm_chain_segment dsc_segments[DOOR_SHM_CHAIN_MAX_SEGMENTS];
} door_shm_chain_t;
struct door_shm_pool;
typedef struct door_shm_pool door_shm_pool_t;
struct iovec;
int door_shm_pool_create(int, size_t, uint_t, door_shm_pool_t **);
const door_shm_t *door_shm_pool_region(const door_shm_pool_t *);
int door_shm_pool_reserve(door_shm_pool_t *, size_t, door_shm_chain_t *);
int door_shm_pool_release(door_shm_pool_t *, const door_shm_chain_t *);
int door_shm_pool_destroy(door_shm_pool_t *);
int door_shm_chain_map(const door_shm_t *, const door_shm_chain_t *,
    struct iovec *, uint_t);

int door_shm_create(int, size_t, uint_t, door_shm_t *);
int door_shm_attach(int, door_shm_id_t, uint_t, door_shm_t *);
typedef struct door_shm_region_info {
    uint64_t dsri_id, dsri_size;
    uint32_t dsri_flags, dsri_reserved;
} door_shm_region_info_t;
/* Owner-only enumeration: next id > after; ENOENT ends iteration.
 * Output flags distinguish VIEW and LOAN_SOURCE entries from ordinary SHM. */
int door_shm_region_next(int, uint64_t, door_shm_region_info_t *);
int door_shm_unmap(door_shm_t *);
int door_shm_destroy(int, door_shm_id_t);

/*
 * Strong-handle helpers.  These avoid exposing the per-Door numeric region
 * namespace to normal application code.
 */
int door_shm_ref_init(const door_shm_t *, size_t, size_t, door_shm_ref_t *);
int door_call_shm_region(const door_shm_t *, size_t, size_t);
int door_shm_destroy_handle(door_shm_t *);

/*
 * A page view borrows disjoint, page-aligned source ranges from one Door.
 * Publish is creator-owned; attach/release are owner/server-owned. The
 * receiver mapping is read-only, initially non-inheritable, and removed by
 * RELEASE, including retired server mappings after receive transfer. Old
 * readers must stop before handoff; recover maps a new owner-local alias.
 * Do not create aliases, change inheritance, or use vfork/RFMEM with
 * a live view. Stop every reader before release.
 * No writable source alias or DMA buffer may change until RELEASED.
 * Cancellation/revoke is not a release barrier for an attached view.
 */
typedef struct door_shm_view {
    uint64_t dsv_id;
    uint64_t dsv_token;
    void *dsv_addr;
    size_t dsv_size;
    int dsv_fd; /* private duplicate, do not close while the view is live */
    uint32_t dsv_state;
    uint32_t dsv_role; /* producer or consumer; maintained by libdoor */
} door_shm_view_t;

#define DOOR_SHM_VIEW_PRODUCER 1
#define DOOR_SHM_VIEW_CONSUMER 2

int door_shm_view_publish(int, const door_shm_ref_t *, uint_t,
    door_shm_view_t *);
int door_shm_view_attach(int, uint64_t, uint64_t, door_shm_view_t *);
/* Owner-only recovery by catalog id; returns the existing token and a fresh alias. */
int door_shm_view_recover(int, uint64_t, door_shm_view_t *);
int door_shm_view_query(door_shm_view_t *, uint_t *);
int door_shm_view_release(door_shm_view_t *);
int door_shm_view_destroy(door_shm_view_t *);
int door_shm_view_close(door_shm_view_t *);

/*
 * Checked SPSC ring construction and data movement.  reserve() returns the
 * complete writable capacity of the next producer slot.  The producer may
 * append fragments directly to that memory and commit() publishes only the
 * final length.  abort() discards an unpublished reservation.  Only one
 * outstanding writer is permitted per producer handle; stale or modified
 * writers are rejected.  push() is the compatible copying wrapper.
 *
 * acquire() verifies and pins the next logical consumer slot in the local
 * ring handle; its view remains valid until the matching consume().
 * consume() revalidates the exact offset, generation, and length before
 * advancing the tail.  Only one outstanding view is permitted per consumer
 * handle.
 */
int door_shm_ring_create(int, size_t, size_t, door_shm_ring_t *);
int door_shm_ring_attach(int, door_shm_id_t, uint_t, door_shm_ring_t *);
int door_shm_ring_reserve(door_shm_ring_t *, door_shm_ring_writer_t *);
int door_shm_ring_commit(door_shm_ring_t *, const door_shm_ring_writer_t *,
    size_t, door_shm_ref_t *);
int door_shm_ring_abort(door_shm_ring_t *, const door_shm_ring_writer_t *);
int door_shm_ring_push(door_shm_ring_t *, const void *, size_t,
    door_shm_ref_t *);
int door_shm_ring_acquire(door_shm_ring_t *, door_shm_ring_view_t *);
int door_shm_ring_consume(door_shm_ring_t *, const door_shm_ring_view_t *);
int door_shm_ring_pop(door_shm_ring_t *, void *, size_t, size_t *);
int door_shm_ring_unmap(door_shm_ring_t *);

/*
 * This libdoor wrapper sends a persistent SHM request and supports only an
 * empty reply (ONEWAY or synchronous acknowledgement). Nonempty replies need
 * another interface; this is not a restriction of the kernel RETURN machinery.
 */
int door_call_shm(int, const door_shm_ref_t *);


/* GLOBAL applies only to register/unregister. Lookup/connect require flags 0
 * and select local scope before global. Lookup is a snapshot, not a reservation
 * for connect; connect reports generation/jail and sets attributes to 0. */
int door_named_register(int, const char *, uint_t);
int door_named_unregister(int, const char *, uint_t);
int door_named_lookup(const char *, uint_t, door_named_info_t *);
int door_named_connect(const char *, uint_t, door_named_info_t *);

/*
 * Complete the current invocation.  libdoor passes the caller's reply buffers
 * directly to the kernel while the callback frame is still alive.  On success
 * it returns 0; the server procedure must then return normally.  It returns -1
 * on invalid context/arguments or if the Door RETURN syscall fails.
 */
int door_return(char *, size_t, door_desc_t *, uint_t);

/*
 * Delegate this sync or native async, data-only invocation to target_fd.
 * Both endpoints must opt in with DOOR_ALLOW_FORWARD. Return from the callback;
 * the target completes the original call. Failure leaves this callback active.
 */
int door_forward(int target_fd, const char *data, size_t size);
/* Forward inline metadata plus exactly one existing native OOL capability.
 * Borrows ool_fd on success AND failure; caller closes its local FD separately.
 * No OOL map/capture occurs. Receiver owns one descriptor to the same object.
 * On success return from the callback; on failure its reply ownership remains.
 * Other received descriptors are not forwarded or closed by this operation.
 */
int door_forward_ool(int target_fd, const char *data, size_t size, int ool_fd);

/* Forward metadata and an ordered resource vector (up to DOOR_RECEIVE_MAX_DESC).
 * Flags=0 passes an opaque FD; DOOR_FORWARD_RESOURCE_OOL requires a native OOL
 * capability. DOOR_FORWARD_RESOURCE_CAP_ARRAY requires a native rights array;
 * OOL and CAP_ARRAY are mutually exclusive. Add DOOR_FORWARD_RESOURCE_MOVE to consume that source FD after
 * successful forward admission; default COPY borrows it. Failure before commit
 * preserves every source. Repeated source slots involving MOVE are EINVAL;
 * distinct dup aliases are allowed. Imported FDs are owned and CLOEXEC.
 * No OOL mapping/capture occurs; rights restrictions and object identity survive.
 * No resource type table is delivered implicitly: metadata defines the protocol.
 * Success transfers the current reply and requires returning from the callback.
 * Failure preserves callback reply ownership and all sources. Endpoints must
 * allow forward; zero resources is an explicit descriptor-aware delegation.
 * Final door_return() may return FD/OOL descriptors directly to the original
 * client. Native async clients must opt into descriptor replies. Reply MOVE
 * commits at admission, before receiver collection, as for detached replies.
 * Serialize descriptor slot access against close/dup2 during this operation.
 */
typedef struct door_forward_resource door_forward_resource_t;
int door_forward_resources(int target_fd, const char *data, size_t size,
    const door_forward_resource_t *, uint_t count);
/* Forward one new strict COW snapshot, removing its caller-owned source range
 * on acceptance. New OOL is resource zero; typed COPY/MOVE extras follow.
 * Both endpoints opt in with DOOR_ALLOW_FORWARD. No temporary FD is installed.
 * Return 0 commits source/MOVE and continuation transfer, or terminal discard
 * after a cancellation/revoke race. Return -1 preserves mapping/MOVE and TLS;
 * callback retry remains possible unless an independent terminal event won.
 * No COPY fallback; no next receive. Return from the callback after success.
 */
int door_forward_ool_consume(int, const void *, size_t, void *, size_t,
    const door_forward_resource_t *, uint_t);

/* Immutable array of send capabilities and one-shot receive escrow tokens.
 * MOVE_RECEIVE accepts an owned ADMIN|SERVICE source, relinquishes ownership
 * at commit and returns a READY backup capability on unpack. Claim with the
 * manual/callback backup API, then remap SHM/views and attach local handlers.
 * At most eight distinct receive endpoints; aliases share one claim winner.
 * Last unclaimed token close revokes the endpoint. Native request admission
 * rejects receive-token dependency cycles with ELOOP before MOVE/owner commit.
 * Reservations last through kernel request-resource retention; this is a
 * conservative guard. Reply/RETURN and retained completions also reserve
 * dependencies before resource acceptance; arbitrary SCM_RIGHTS graphs are
 * not universally collected. See RECEIVE-CYCLES.md, REPLY-CYCLES.md and
 * SCM-GC.md and REPLY-GC.md for bounded receive/completion collection.
 * MAKE_SEND creates a new
 * client from an owned service with ADMIN|CALL; at most eight distinct MAKE
 * source endpoints per transaction. Other entries retain existing rights. MOVE commits
 * at successful array construction, independently of later message admission.
 * Unpack duplicates captured rights atomically; send-once aliases share budget.
 * On EMSGSIZE count reports required capacity; other errors preserve count.
 * Serialize source FD slots against close/dup2 during construction. */
typedef struct door_cap_array_entry door_cap_array_entry_t;
int door_cap_array_create(const door_cap_array_entry_t *, uint_t count);
/* Atomic array construction + one send-once message, array at resource zero.
 * Failure preserves MOVE sources, transport budget and MAKE_SEND issuance.
 * Success accepts ownership even if a later endpoint death discards delivery. */
int door_send_once_send_cap_array(int, const void *, size_t,
    const door_cap_array_entry_t *, uint_t count);
/* Atomic array + synchronous CALL. admitted is mandatory, non-overlapping
 * writable storage. On reply/wait failure admitted=1 forbids replay.
 * arg input descriptors must be empty; resource replies use ordinary CALL rules. */
int door_call_cap_array(int, door_arg_t *, const door_cap_array_entry_t *,
    uint_t count, int *admitted);
/* Atomic array + native async CALL; failure preserves MAKE/MOVE, clears a
 * valid id_out and schedules no completion. Success is admission, not reply. */
int door_async_submit_cap_array(door_async_t *, const void *, size_t,
    const door_cap_array_entry_t *, uint_t, door_async_completion_desc_t *,
    void *, uint64_t *);
/* Atomic array + successful detached reply. Failure preserves MAKE/MOVE and
 * the pending right unless an independent terminal event won. Success is
 * admission; resource reception may still fail. Does not close the reply FD. */
int door_reply_send_cap_array(int, const void *, size_t,
    const door_cap_array_entry_t *, uint_t);
/* Atomic array + bound callback reply, without exporting a reply FD.
 * Return 0 accepts MAKE/MOVE and completes the callback; return from it next.
 * Return -1 preserves source rights and callback state for retry. No next receive. */
int door_return_cap_array(const void *, size_t, const door_cap_array_entry_t *, uint_t);
/* Success delegates the callback; return from it without another RETURN. */
int door_forward_cap_array(int, const void *, size_t,
    const door_cap_array_entry_t *, uint_t);
int door_cap_array_count(int, uint_t *count);
int door_cap_array_unpack(int, door_cap_array_entry_t *, uint_t capacity,
    uint_t *count);


/* Requires DOOR_ALLOW_DEFER. Export detaches the current copied RPC; return
 * from the callback without door_return(). FD is CLOEXEC and passable. All
 * dup/fork/COPY aliases share one terminal reply. close of the last alias
 * completes an unused right with ECONNRESET. No SHM/request descriptors.
 * Send snapshots <=64 KiB; failure preserves the right except when another
 * terminal event has already won (EALREADY). Send does not close the FD.
 */
int door_reply_export(void);
int door_reply_send(int, int, const void *, size_t);
/* Descriptor reply: admission commits COPY/MOVE before return, without waiting
 * for receiver execution. Failed send preserves source FDs and the reply right
 * unless another terminal event won. Later receive failure does not undo MOVE.
 * Imported FDs are CLOEXEC. DOOR_REFUSE_DESC rejects descriptor replies.
 * Async caller must opt into descriptor completions. Error status carries no FDs.
 */
int door_reply_send_fds(int, int, const void *, size_t,
    const door_desc_t *, uint_t);

typedef struct door_reply_status {
    uint_t drs_state; /* DOOR_REPLY_PENDING / COMPLETED / CLIENT_GONE */
    int drs_error;    /* terminal errno, zero for successful reply */
} door_reply_status_t;
/* Arms receiver-loss observation and returns a durable, non-consuming snapshot.
 * The same reply FD supports poll(POLLIN) and kqueue EVFILT_READ. Terminal state
 * remains ready; CLIENT_GONE also sets POLLHUP / EV_EOF. No handler is stopped.
 * Register before enqueueing application work. Registration after loss is safe.
 */
/* Reply-FD admission with new OOL at resource zero. Error preserves source
 * mapping/MOVE. Success consumes them, even if a receiver-loss race discards
 * delivery after accepted preparation. Does not close the reply FD. */
/* Bound callback reply: 0 commits source/MOVE; -1 preserves them and TLS. */
int door_return_ool_consume(const void *, size_t, void *, size_t,
    const door_desc_t *, uint_t);
int door_reply_send_ool_consume(int, const void *, size_t, void *, size_t,
    const door_desc_t *, uint_t);
int door_reply_watch(int, door_reply_status_t *);

typedef struct door_endpoint_status {
    uint_t des_state; /* DOOR_ENDPOINT_ALIVE / DOOR_ENDPOINT_DEAD */
    int des_error;    /* zero while alive, EBADF once dead */
} door_endpoint_status_t;
/* Returns an owned, passable CLOEXEC watch FD, borrowing the endpoint FD.
 * Requires CAP_EVENT. This FD conveys observation only; it cannot CALL, RECEIVE
 * or administer the endpoint, and does not keep its service/client files alive.
 * poll(POLLIN) / kqueue(EVFILT_READ) remain ready after revoke or owner exit;
 * DEAD also sets POLLHUP / EV_EOF. Registering after death is safe.
 * Claim changes ownership without death. A watch stays with the same endpoint
 * generation even if discovery later publishes another service under its name.
 * Death does not invalidate detached replies or already transferred OOL.
 */
int door_endpoint_watch(int endpoint_fd);
/* Durable, non-consuming snapshot on a watch FD; CAP_EVENT required. */
int door_endpoint_status(int watch_fd, door_endpoint_status_t *);

#define DOOR_CLIENT_NO_PASS DOOR_CLIENT_F_NO_PASS
/* Borrow an owned endpoint FD and return an owned CLOEXEC logical client FD.
 * Requires current endpoint owner and CAP_DOOR_ADMIN | CAP_DOOR_CALL. Captured
 * rights/ioctl/fcntl restrictions are preserved, with CAP_DOOR_ADMIN and
 * CAP_DOOR_SERVICE removed. It cannot revoke/set endpoint parameters/receive
 * or mint another client through those removed rights. Each successful export
 * adds one logical client. dup/fork/IPC aliases retain it until final release.
 * Flags=0 preserves source passability; NO_PASS narrows it. A non-passable
 * source can never produce a passable result. NO_PASS still permits fork.
 * No namespace publication or extra receive-owner file reference is added.
 */
int door_client_export(int service_fd, uint_t flags);
/* Owner mint requires ADMIN|CALL and returns a CLOEXEC one-message FD.
 * NO_PASS narrows delegation. dup/fork/IPC aliases share one right, not copies
 * of its budget. SEND requires CALL; INFO requires INFO. Capture/limit/queue
 * errors preserve the right and MOVE sources. Admission irrevocably spends it;
 * subsequent sends return EALREADY, competing capture EBUSY. No reply is sent
 * and manual receive reports dr_reply_fd=-1. Closing an unused right is
 * observable through a separately created watch FD.
 * Token pins the Door object, not a service file or a logical client count.
 */
typedef struct door_send_once_info {
    uint64_t dsoi_endpoint_id;
    uint32_t dsoi_state, dsoi_reserved;
} door_send_once_info_t;
int door_send_once_create(int service_fd, uint_t flags);
int door_send_once_send(int capability_fd, const void *, size_t);
int door_send_once_send_desc(int capability_fd, const void *, size_t,
    const door_desc_t *, uint_t count);
int door_send_once_info(int capability_fd, door_send_once_info_t *);
/* Passive, passable CLOEXEC observer. CAP_EVENT is required on the source.
 * Does not pin the capability file, its budget, a receiver or a logical client.
 * Terminal UNUSED/SENT/DEAD is durable; WAITING includes in-flight consume.
 * poll/kqueue signal terminal state; query does not consume readiness.
 */
typedef struct door_send_once_watch_status {
    uint32_t dsow_state;
    int32_t dsow_error;
    uint64_t dsow_endpoint;
} door_send_once_watch_status_t;
int door_send_once_watch(int capability_fd);
int door_send_once_watch_status(int watch_fd, door_send_once_watch_status_t *);
/* A new watch fires immediately when the selected budget has capacity;
 * otherwise it latches the next availability or endpoint death. It neither
 * reserves capacity nor keeps a receiver/client/send-once right alive.
 * REQUEST uses a CALL|EVENT endpoint or send-once FD; COMPLETION uses EVENT on
 * a native completion endpoint. It does not observe libdoor-local limits.
 */
typedef struct door_send_possible_status {
    uint32_t dsps_kind, dsps_state;
    int32_t dsps_error;
    uint32_t dsps_reserved;
    uint64_t dsps_endpoint;
} door_send_possible_status_t;
int door_send_possible_watch(int, uint_t kind);
int door_send_possible_status(int, door_send_possible_status_t *);

/* Atomic message admission + strict COW source consume. Resource zero is the
 * new OOL capability, followed by descriptors. Error preserves source mapping,
 * right and MOVE sources. Success consumes even if later revoke loses delivery.
 * No temporary sender FD is installed. See SEND-OOL-CONSUME.md for reservation
 * ordering; ordinary CALL/async/forward APIs keep their existing contracts. */
int door_send_once_send_ool_consume(int capability_fd, const void *metadata,
    size_t metadata_size, void *source, size_t source_size,
    const door_desc_t *descriptors, uint_t count);

typedef struct door_no_senders_status {
    uint_t dns_state; /* WAITING / FIRED / DEAD */
    int dns_error; /* EBADF for DEAD; otherwise zero */
    uint64_t dns_generation; /* first observed zero epoch; baseline if waiting */
    uint_t dns_clients; /* current logical-client file count, not event payload */
    uint_t dns_reserved; /* zero */
} door_no_senders_status_t;
/* Owned, passable CLOEXEC event FD. Requires current receive owner and
 * CAP_DOOR_ADMIN | CAP_EVENT on the source. Creation at zero fires immediately.
 * Otherwise latches the first later zero-client epoch even if clients reopen.
 * Logical client files come from explicit export, named connect or pathname
 * open; aliases, queued IPC transfer and fork retain them until final release.
 * Service/receive/offer files, send-once capabilities and observer FDs are not counted. Direct IPC
 * transfer of a service FD does not create a separately counted client.
 * poll(POLLIN)/EVFILT_READ stay ready once FIRED or DEAD. Only DEAD sets HUP/EOF.
 * Revoke before a zero event yields DEAD; a prior FIRED event survives revoke.
 * Claim does not fire or move the subscription; old watches remain usable.
 * A fresh watch starts a new one-shot observation; there is no implicit rearm.
 */
int door_no_senders_watch(int endpoint_fd);
/* Non-consuming snapshot; CAP_EVENT on watch required. Output unchanged on error. */
int door_no_senders_status(int watch_fd, door_no_senders_status_t *);

typedef struct door_no_senders_sync_status {
    door_no_senders_status_t dnss_status;
    uint64_t dnss_issued;       /* current successful client issuance count */
    uint64_t dnss_sync;         /* immutable minimum issuance threshold */
    uint64_t dnss_event_issued; /* issuance count at the first qualifying zero */
} door_no_senders_sync_status_t;
/* Owner + CAP_DOOR_ADMIN; returns a non-consuming endpoint issuance snapshot. */
int door_client_issuance(int endpoint_fd, uint64_t *issued);
/* Owner + CAP_DOOR_ADMIN | CAP_EVENT. Latch the first zero with issued >= sync.
 * At an eligible initial zero, fires immediately. Future thresholds can arm
 * before the first client. dup/fork/IPC transfer/claim do not issue new clients.
 * A prior eligible zero before registration is not replayed after reopening.
 * Claim preserves the counter and existing watches. No implicit rearm.
 */
int door_no_senders_watch_sync(int endpoint_fd, uint64_t sync);
/* CAP_EVENT; works on legacy and synchronized watch FDs. Output unchanged on error. */
int door_no_senders_status_sync(int watch_fd, door_no_senders_sync_status_t *);

/* OOL snapshot: an immutable native DoorFS memory capability, transferable using existing
 * descriptor COPY/MOVE APIs. Creation uses virtual or physical COPY; later source
 * writes/unmap do not affect it. Keep source stable during create().
 * Ordinary creation retains source VM; explicit CONSUME removes an eligible
 * range. No SHM-view release barrier. Auto mode may copy.
 */
#define DOOR_OOL_MAX_SIZE DOOR_OOL_DATA_MAX
typedef struct door_ool {
    const void *dol_addr;
    size_t dol_size;
    int dol_fd; /* owned CLOEXEC duplicate; release unmaps and closes it */
} door_ool_t;
/* Private writable view. The owned FD STILL denotes the original immutable
 * snapshot: passing it sends original bytes, not modifications in this view.
 * Publish modified bytes by creating another snapshot explicitly.
 */
typedef struct door_ool_private {
    void *dop_addr;
    size_t dop_size;
    int dop_fd; /* CLOEXEC snapshot duplicate, independent of private changes */
} door_ool_private_t;
int door_ool_map_private(int, door_ool_private_t *);
int door_ool_private_release(door_ool_private_t *);
/* Auto COW for eligible anonymous page ranges, otherwise physical COPY. */
int door_ool_create(const void *, size_t); /* owned CLOEXEC FD, or -1 */
/* REQUIRE_COW: ENOTSUP if ineligible; FORCE_COPY: always physically copy.
 * REQUIRE_COW/FORCE_COPY are mutually exclusive. CONSUME requires eligible
 * page-aligned COW and cannot combine with FORCE_COPY. Ordinary creation does
 * not unmap the source; the result is immutable in every mode.
 */
int door_ool_create_flags(const void *, size_t, uint_t);
/* Atomic snapshot creation + removal of a page-aligned private anonymous
 * source range. No COPY fallback. Success returns an owned FD; error preserves
 * the mapping. This consumes at creation, not at a later IPC send admission. */
int door_ool_create_consume(void *, size_t);
/* Standalone batch creation: success consumes every nonempty full VM entry
 * and returns owned CLOEXEC FDs in input order. Failure preserves all source
 * mappings; ignore output FD values on failure. No IPC admission is implied. */
typedef struct door_ool_source {
    void *dos_addr;
    size_t dos_size;
} door_ool_source_t;
int door_ool_create_consumev(const door_ool_source_t *, uint_t, int *);
/* Batch CALL: all new OOL precede arg extras. consumed=1 also on errors
 * after admission; never replay. arg and consumed must stay outside sources. */
int door_call_ool_consumev(int, door_arg_t *, const door_ool_source_t *, uint_t, int *);
/* Atomic fresh OOL batch plus typed extras and current callback forwarding. */
int door_forward_ool_consumev(int, const void *, size_t,
    const door_ool_source_t *, uint_t, const door_forward_resource_t *, uint_t);
/* Bound callback reply: failure preserves sources and binding for retry;
 * success consumes the complete batch and finishes callback accounting once. */
int door_return_ool_consumev(const void *, size_t,
    const door_ool_source_t *, uint_t, const door_desc_t *, uint_t);
/* Detached reply accepts all sources and extras together. Error preserves
 * mappings/MOVE; acceptance remains success if a later receiver loss discards it. */
int door_reply_send_ool_consumev(int, const void *, size_t,
    const door_ool_source_t *, uint_t, const door_desc_t *, uint_t);
/* Success admits/consumes the entire vector; error preserves all sources/MOVE.
 * Optional id_out must remain outside every source range and all input tables. */
int door_async_submit_ool_consumev(door_async_t *, const void *, size_t,
    const door_ool_source_t *, uint_t, const door_desc_t *, uint_t,
    door_async_completion_desc_t *, void *, uint64_t *);
/* One accepted SEND owns every new OOL followed by extra COPY/MOVE FDs.
 * Error preserves all ranges/MOVE sources; success consumes even when a later
 * revoke discards delivery. No temporary sender FD slots or output copyout. */
int door_send_once_send_ool_consumev(int, const void *, size_t,
    const door_ool_source_t *, uint_t, const door_desc_t *, uint_t);
int door_ool_size(int, size_t *); /* validates native object type and size, borrows FD */
int door_ool_map(int, door_ool_t *); /* borrows FD; caller supplies fresh handle */
int door_ool_release(door_ool_t *); /* exclusive use; handle reset on success */

/* Native owner-drained request queue. No callback, binding or worker pool.
 * Requests/replies are copied data only, up to 64 KiB. The owner process may
 * receive on multiple threads; each RPC success transfers one CLOEXEC reply FD.
 * A general send-once message has dr_reply_fd=-1 and needs no reply.
 * dr_size reports required size on EMSGSIZE without consuming the request.
 */
typedef struct door_received {
    uint64_t dr_id;
    size_t dr_size;
    int dr_reply_fd;
    int dr_jid;
    door_cred_t dr_cred;
} door_received_t;
int door_receive_create(uint_t);
int door_receive_create_desc(uint_t);
/* Offer/claim returns an owned CLOEXEC FD. Claim does not close the offer. */
int door_receive_offer(int);
int door_receive_claim(int);
/* Offer pauses callback dispatch. Claim returns ownership; attach starts a
 * process-local managed handler. Failed attach keeps that service FD usable. */
int door_callback_offer(int);
int door_callback_claim(int);
int door_callback_attach(int, door_server_procedure_t *, void *);
int door_callback_xattach(int, door_server_procedure_t *, void *,
    door_xcreate_server_func_t *, door_xcreate_thrsetup_func_t *, void *, int);
/* One-shot manual receiver recovery after owner exit; explicit claim, or
 * opt-in automatic claim when a READY token is received as a direct slot. */
typedef struct door_receive_backup_status {
    uint32_t drb_state, drb_reserved;
    uint64_t drb_epoch;
} door_receive_backup_status_t;
/* Callback backup uses the same durable states and status layout. Claim
 * returns ownership paused; use door_callback_attach() with a local handler. */
int door_callback_backup_create(int);
int door_callback_backup_claim(int);
int door_callback_backup_query(int, door_receive_backup_status_t *);
/* Reserve a supervisor request slot and return a CLOEXEC backup observer.
 * Owner loss delivers door_backup_message_t plus one READY token. Closing the
 * observer alone does not cancel delivery; cancel releases its private pin.
 * Destination must be a descriptor-capable manual receive endpoint.
 * Callback tokens require explicit callback claim/attach after delivery. */
typedef struct door_backup_message door_backup_message_t;
int door_receive_backup_queue_create(int, int, uint64_t);
int door_callback_backup_queue_create(int, int, uint64_t);
int door_receive_backup_queue_cancel(int);
int door_receive_backup_create(int);
int door_receive_backup_claim(int);
int door_receive_backup_query(int, door_receive_backup_status_t *);
int door_receive(int, void *, size_t, door_received_t *, uint_t);
/* Descriptor capacity/count are separate; required count is set on EMSGSIZE.
 * Received descriptors are CLOEXEC and owned only after a successful return.
 * DOOR_RECEIVE_CLAIM_RIGHTS atomically replaces direct manual READY receive
 * tokens with service FDs, restoring the source service Capsicum policy.
 * At most DOOR_RECEIVE_CLAIM_MAX distinct endpoints may be claimed together.
 * Supported by descriptor receive, vector/set, trailer and OOL variants;
 * arrays remain opaque and callback tokens return EOPNOTSUPP. Ownership and
 * dequeue commit together; ignore provisional FD/map outputs on any error.
 */
int door_receive_desc(int, void *, size_t, door_received_t *,
    door_desc_t *, uint_t, uint_t *, uint_t);

typedef struct door_receive_selection {
    uint_t drs_start; /* input scan cursor; advances only on success */
    uint_t drs_index; /* selected vector index; UINT_MAX without selection */
    uint64_t drs_endpoint_id; /* stable identity, not a newly returned service FD */
} door_receive_selection_t;
/* One-call receive set over 1..DOOR_RECEIVE_SET_MAX owned manual endpoints.
 * The kernel snapshots/pins the vector; duplicate endpoints (including dup
 * aliases) are rejected. Ownership/receive epoch are checked at admission.
 * No persistent set FD or membership change is introduced. Competing single
 * and set receivers share the same request reservation/rollback transaction.
 * NONBLOCK returns EAGAIN if no member is ready; otherwise the wait is signal
 * interruptible. A capacity failure reports required size/count and selection
 * without consumption or cursor advancement. Source FD slots must be stable
 * during entry; selected identity always describes the captured endpoint.
 */
int door_receive_set(const int *, uint_t, void *, size_t, door_received_t *,
    door_receive_selection_t *, uint_t);
int door_receive_set_desc(const int *, uint_t, void *, size_t, door_received_t *,
    door_desc_t *, uint_t, uint_t *, door_receive_selection_t *, uint_t);

/* Persistent set: owner process only. dup aliases share membership/cursor.
 * Fork inheritance permits close, but a child cannot use the parent's set.
 * Passing the set through IPC is unsupported. Membership pins Door objects,
 * not service files; closing the last real service handle can still revoke.
 */
typedef struct door_receive_set_source {
    uint64_t drss_cookie;
    uint64_t drss_endpoint_id;
} door_receive_set_source_t;
typedef struct door_receive_set_info {
    uint64_t drsi_generation;
    uint32_t drsi_count;
    uint32_t drsi_state;
} door_receive_set_info_t;
int door_receive_set_create(uint_t); /* flags=0, CLOEXEC */
int door_receive_set_add(int, int, uint64_t); /* set, owned endpoint, nonzero cookie */
int door_receive_set_remove(int, uint64_t); /* EBUSY if member is reserved */
int door_receive_set_revoke(int); /* EBUSY if a receive attempt is in flight */
int door_receive_set_info(int, door_receive_set_info_t *);
int door_receive_set_wait(int, void *, size_t, door_received_t *,
    door_receive_set_source_t *, uint_t);
int door_receive_set_wait_desc(int, void *, size_t, door_received_t *,
    door_desc_t *, uint_t, uint_t *, door_receive_set_source_t *, uint_t);

/* Additive, fixed-width trailer; assigned only on successful public receive.
 * Counts describe received resources, not per-resource types/placements. */
typedef struct door_receive_trailer door_receive_trailer_t;
typedef struct door_receive_ool door_receive_ool_t;
int door_receive_desc_ool(int, void *, size_t, door_received_t *,
    door_desc_t *, uint_t, uint_t *, door_receive_ool_t *, uint_t, uint_t *,
    door_receive_trailer_t *, uint_t);
int door_receive_set_desc_ool(const int *, uint_t, void *, size_t,
    door_received_t *, door_desc_t *, uint_t, uint_t *, door_receive_selection_t *,
    door_receive_ool_t *, uint_t, uint_t *, door_receive_trailer_t *, uint_t);
int door_receive_set_wait_desc_ool(int, void *, size_t, door_received_t *,
    door_desc_t *, uint_t, uint_t *, door_receive_set_source_t *,
    door_receive_ool_t *, uint_t, uint_t *, door_receive_trailer_t *, uint_t);
int door_receive_desc_trailer(int, void *, size_t, door_received_t *,
    door_desc_t *, uint_t, uint_t *, door_receive_trailer_t *, uint_t);
int door_receive_set_desc_trailer(const int *, uint_t, void *, size_t,
    door_received_t *, door_desc_t *, uint_t, uint_t *, door_receive_selection_t *,
    door_receive_trailer_t *, uint_t);
int door_receive_set_wait_desc_trailer(int, void *, size_t, door_received_t *,
    door_desc_t *, uint_t, uint_t *, door_receive_set_source_t *,
    door_receive_trailer_t *, uint_t);

/*
 * Obtain credentials for the current non-UNREF server invocation.
 * DOOR_NO_CRED endpoints return ENOTSUP.
 */
int door_cred(door_cred_t *);
int door_ucred(ucred_t **);

/* Explicitly bind or unbind the calling thread as a worker for one door. */
int door_bind(int);
int door_unbind(void);

/* Get or set a supported per-door limit. */
int door_getparam(int, int, size_t *);
int door_setparam(int, int, size_t);

/* Install a process-local legacy pool notification callback. */
door_server_func_t *door_server_create(door_server_func_t *);

/* Create a private door with an application-provided worker factory. */
int door_xcreate(door_server_procedure_t *, void *, uint_t,
    door_xcreate_server_func_t *, door_xcreate_thrsetup_func_t *, void *, int);

/* Attach/detach a door descriptor to/from a filesystem pathname. */
int fattach(int, const char *);
int fdetach(const char *);

#ifdef __cplusplus
}
#endif
#endif /* _DOOR_H_ */
