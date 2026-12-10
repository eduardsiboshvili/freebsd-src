/*-
 * Copyright (c) 2026 Eduard Siboshvili
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#ifndef _SYS_DOOR_CORE_H_
#define _SYS_DOOR_CORE_H_

#include <sys/ioccom.h>
#include <sys/types.h>



#define DOOR_ABI_VERSION 13

#ifdef _KERNEL
/*
 * Data payloads have no small global ceiling.  As in illumos, each door
 * carries DATA_MIN/DATA_MAX policy values; allocation and VM resource
 * failures provide the effective implementation limit.
 */
#define DOOR_MAX_DESC DOOR_RECEIVE_MAX_DESC
/*
 * Request and reply thresholds are independent, currently both 8 KiB.
 * Transfers at or above their direction's threshold use held pages.
 */
#define DOOR_REQUEST_PAGE_THRESHOLD (8 * 1024)
#define DOOR_REPLY_PAGE_THRESHOLD (8 * 1024)

/* Compatibility/internal default for code that is not direction-specific. */
#define DOOR_PAGE_THRESHOLD DOOR_REQUEST_PAGE_THRESHOLD
#endif /* _KERNEL */

/* illumos-compatible door creation attributes. */
#define DOOR_UNREF 0x00000001U
#define DOOR_PRIVATE 0x00000002U
#define DOOR_UNREF_MULTI 0x00000010U
#define DOOR_REFUSE_DESC 0x00000040U
#define DOOR_NO_CANCEL 0x00000080U
#define DOOR_NO_DEPLETION_CB 0x00000100U
#define DOOR_PRIVCREATE 0x00000200U
#define DOOR_ONEWAY 0x00000800U
#define DOOR_NO_RETURN 0x00001000U
#define DOOR_CROSS_JAIL 0x00002000U
#define DOOR_NO_CRED 0x00004000U
#define DOOR_ALLOW_FORWARD 0x00008000U
#define DOOR_ALLOW_DEFER 0x00010000U
#define DOOR_FORWARD_MAX_DEPTH 8U
#define DOOR_FORWARD_DATA_MAX (64U * 1024U)

#ifdef _KERNEL
#define DOOR_CREATE_ALLOWED                                                    \
	(DOOR_UNREF | DOOR_PRIVATE | DOOR_UNREF_MULTI | DOOR_REFUSE_DESC |     \
	    DOOR_NO_CANCEL | DOOR_NO_DEPLETION_CB | DOOR_ONEWAY |              \
	    DOOR_NO_RETURN | DOOR_CROSS_JAIL | DOOR_NO_CRED | DOOR_ALLOW_FORWARD | \
	    DOOR_ALLOW_DEFER)
#endif /* _KERNEL */

#define DOOR_PARAM_DESC_MAX 1
#define DOOR_PARAM_DATA_MAX 2
#define DOOR_PARAM_DATA_MIN 3

#define DOOR_DESC_F_MOVE 0x00000001U

struct door_kdesc {
	int32_t dd_fd;
	uint32_t dd_flags;
};
#define DOOR_CRED_MAX_GROUPS 16

#define DOOR_CREATE_F_NORMAL 0x00000001U
#define DOOR_CREATE_F_XCREATE 0x00000002U
/* Owner-drained native completion queue: no server binding or worker. */
#define DOOR_CREATE_F_COMPLETION 0x00000004U
#define DOOR_CREATE_F_RECEIVER 0x00000008U
#define DOOR_CREATE_F_RECEIVER_DESC 0x00000010U

/* One six-register native syscall: one selector and five operands. */
#define DOOR_SC_CALL 1U
#define DOOR_SC_RETURN 2U
#define DOOR_SC_FAST_CALL 3U
#define DOOR_SC_FAST_RETURN 4U
#define DOOR_SC_ONEWAY 5U
#define DOOR_SC_CREATE 6U
#define DOOR_SC_REVOKE 7U
#define DOOR_SC_INFO 8U
#define DOOR_SC_CANCEL 9U
#define DOOR_SC_GETPARAM 10U
#define DOOR_SC_SETPARAM 11U
#define DOOR_SC_BIND 12U
#define DOOR_SC_UNBIND 13U
#define DOOR_SC_WORKER_EXIT 14U
#define DOOR_SC_CRED 15U
#define DOOR_SC_SHM_CREATE 16U
#define DOOR_SC_SHM_ATTACH 17U
#define DOOR_SC_CALL_SHM 18U
#define DOOR_SC_SHM_DESTROY 19U
#define DOOR_SC_EMPTY_CALL 20U
#define DOOR_SC_EMPTY_RETURN 21U
#define DOOR_SC_FAST_CALL_MAPPED 22U
#define DOOR_SC_EMPTY_CALL_MAPPED 23U
#define DOOR_SC_ASYNC_CALL 24U
#define DOOR_SC_ASYNC_CANCEL 25U
/* Pointer payload preserves the ID across ILP32 and LP64. */
#define DOOR_SC_ASYNC_CANCEL_FULL 26U
#define DOOR_SC_SHM_VIEW_PUBLISH 27U
#define DOOR_SC_SHM_VIEW_ATTACH 28U
#define DOOR_SC_SHM_VIEW_QUERY 29U
#define DOOR_SC_SHM_VIEW_RELEASE 30U
#define DOOR_SC_SHM_VIEW_DESTROY 31U
#define DOOR_SC_SHM_PAIR_WAIT 32U
#define DOOR_SC_SHM_PAIR_WAKE 33U
#define DOOR_SC_ASYNC_RECV_DESC 34U
#define DOOR_SC_FORWARD 35U
#define DOOR_SC_REPLY_EXPORT 36U
#define DOOR_SC_REPLY_SEND 37U
#define DOOR_SC_RECEIVE 38U
#define DOOR_SC_RECEIVE_DESC 39U
#define DOOR_SC_RECEIVE_OFFER 40U
#define DOOR_SC_RECEIVE_CLAIM 41U
#define DOOR_SC_ASYNC_CALL_DESC 42U
#define DOOR_SC_REPLY_SEND_DESC 43U
#define DOOR_SC_REPLY_WATCH 44U
#define DOOR_SC_OOL_CREATE 45U
#define DOOR_SC_OOL_INFO 46U
#define DOOR_SC_FORWARD_RESOURCES 47U
#define DOOR_SC_ENDPOINT_WATCH 48U
#define DOOR_SC_NO_SENDERS_WATCH 49U
#define DOOR_SC_CLIENT_EXPORT 50U
#define DOOR_SC_NO_SENDERS_SYNC 51U
#define DOOR_SC_RECEIVE_SET 52U
#define DOOR_SC_RECEIVE_SET_CREATE 53U
#define DOOR_SC_RECEIVE_SET_CTL 54U
#define DOOR_SC_RECEIVE_SET_WAIT 55U
#define DOOR_SC_SEND_ONCE_CREATE 56U
#define DOOR_SC_SEND_ONCE_SEND 57U
#define DOOR_SC_SEND_ONCE_INFO 58U
#define DOOR_SC_SEND_ONCE_OOL_CONSUME 59U
#define DOOR_SC_CALL_OOL_CONSUME 60U
#define DOOR_SC_ASYNC_CALL_OOL_CONSUME 61U
#define DOOR_SC_REPLY_OOL_CONSUME 62U
#define DOOR_SC_RETURN_OOL_CONSUME 63U
#define DOOR_SC_FORWARD_OOL_CONSUME 64U
#define DOOR_SC_SEND_ONCE_WATCH 65U
#define DOOR_SC_SEND_POSSIBLE 66U
#define DOOR_SC_CAP_ARRAY 67U
#define DOOR_SC_SEND_ONCE_CAP_ARRAY 68U
#define DOOR_SC_CALL_CAP_ARRAY 69U
#define DOOR_SC_ASYNC_CALL_CAP_ARRAY 70U
#define DOOR_SC_REPLY_CAP_ARRAY 71U
#define DOOR_SC_RETURN_CAP_ARRAY 72U
#define DOOR_SC_FORWARD_CAP_ARRAY 73U
#define DOOR_SC_RECEIVE_BACKUP_CREATE 74U
#define DOOR_SC_RECEIVE_BACKUP_CLAIM 75U
#define DOOR_SC_RECEIVE_BACKUP_QUERY 76U
#define DOOR_SC_CALLBACK_OFFER 77U
#define DOOR_SC_CALLBACK_CLAIM 78U
#define DOOR_SC_CALLBACK_CONTROL 79U
#define DOOR_SC_CALLBACK_BACKUP_CREATE 80U
#define DOOR_SC_CALLBACK_BACKUP_CLAIM 81U
#define DOOR_SC_SHM_NEXT 82U
#define DOOR_SC_OOL_CONSUMEV 83U
#define DOOR_SC_SEND_ONCE_OOL_CONSUMEV 84U
#define DOOR_SC_CALL_OOL_CONSUMEV 85U
#define DOOR_SC_ASYNC_CALL_OOL_CONSUMEV 86U
#define DOOR_SC_REPLY_OOL_CONSUMEV 87U
#define DOOR_SC_RETURN_OOL_CONSUMEV 88U
#define DOOR_SC_FORWARD_OOL_CONSUMEV 89U
#define DOOR_SC_BACKUP_QUEUE 90U
#define DOOR_BACKUP_QUEUE_MANUAL 1U
#define DOOR_BACKUP_QUEUE_CALLBACK 2U
#define DOOR_BACKUP_QUEUE_CANCEL 3U
#define DOOR_BACKUP_MESSAGE_VERSION 1U
#define DOOR_BACKUP_MESSAGE_CALLBACK 1U
struct door_backup_message {
    uint32_t dbm_version, dbm_flags;
    uint64_t dbm_cookie, dbm_endpoint, dbm_epoch;
};
struct door_ioc_backup_queue {
    uint32_t dibq_version, dibq_operation;
    int32_t dibq_source, dibq_target;
    uint64_t dibq_cookie;
    uint32_t dibq_flags, dibq_reserved;
};
struct door_ioc_shm_next {
    uint32_t disn_version, disn_flags;
    uint64_t disn_after, disn_id, disn_size;
    uint32_t disn_region_flags, disn_reserved;
};
#define DOOR_CALLBACK_QUERY 1U
#define DOOR_CALLBACK_CONFIGURE 2U
#define DOOR_CALLBACK_BIND 3U
#define DOOR_CALLBACK_CONFIGURE_POOL 4U
#define DOOR_CALLBACK_ACTIVATE_POOL 5U
#define DOOR_CALLBACK_ABORT_POOL 6U
struct door_ioc_callback_control {
    uint32_t dicb_version, dicb_operation;
    uint64_t dicb_epoch, dicb_cookie;
    /* QUERY: attributes; CONFIGURE_POOL: initial worker count; else zero. */
    uint32_t dicb_attributes, dicb_reserved;
};
#define DOOR_RECEIVE_BACKUP_WAITING 0U
#define DOOR_RECEIVE_BACKUP_READY 1U
#define DOOR_RECEIVE_BACKUP_CLAIMED 2U
#define DOOR_RECEIVE_BACKUP_DEAD 3U
#define DOOR_RECEIVE_BACKUP_STALE 4U
struct door_ioc_receive_backup {
    uint32_t dirb_state, dirb_reserved;
    uint64_t dirb_epoch;
};
/* Nonnegative result: low 16 bits errno, bit16 source consumed. */
#define DOOR_CALL_CONSUMED 0x10000U
#define DOOR_CALL_ADMITTED DOOR_CALL_CONSUMED
#define DOOR_CALL_STATUS_MASK 0xffffU

#define DOOR_OOL_DATA_MAX (64U * 1024U * 1024U)
#define DOOR_OOL_F_IMMUTABLE 1U
/* Create policy; flags=0 attempts COW and falls back to physical COPY. */
#define DOOR_OOL_CREATE_REQUIRE_COW 1U
#define DOOR_OOL_CREATE_FORCE_COPY 2U
/* Consume a page-aligned private anonymous range only after FD reservation. */
#define DOOR_OOL_CREATE_CONSUME 4U

/* Fixed-width wire records, identical for native and compat32 callers. */
struct door_ioc_ool_create {
    uint32_t dioc_version;
    uint32_t dioc_flags;
    uint64_t dioc_data_ptr;
    uint64_t dioc_size;
};

/* Standalone all-or-none creation/consume, not IPC admission. */
#define DOOR_OOL_CONSUMEV_MAX 16U
struct door_ool_range {
    uint64_t dor_address, dor_size;
};
struct door_ioc_ool_consumev {
    uint32_t diocv_version, diocv_flags;
    uint64_t diocv_ranges, diocv_fds;
    uint32_t diocv_count, diocv_reserved;
};

struct door_ioc_ool_info {
    uint32_t dioi_version;
    uint32_t dioi_flags;
    uint64_t dioi_size;
};
#define DOOR_RECEIVE_NONBLOCK 0x00000001U
#define DOOR_RECEIVE_WITH_TRAILER 0x00000004U
#define DOOR_RECEIVE_MAP_OOL 0x00000008U
/* Opt-in direct manual READY token -> owned service, atomic with dequeue. */
#define DOOR_RECEIVE_CLAIM_RIGHTS 0x00000010U
#define DOOR_RECEIVE_CLAIM_MAX 8U
/* Output only: successful receive has no reply FD; syscall result is zero. */
#define DOOR_RECEIVE_NO_REPLY 0x00000002U
#define DOOR_RECEIVE_MAX_DESC 1024U

/* Two independent event words, in separate cache lines of the first page. */
#define DOOR_SHM_PAIR_LANES 2U
#define DOOR_SHM_PAIR_STRIDE 64U
#define DOOR_SHM_PAIR_CONTROL_SIZE 128U
#define DOOR_SHM_PAIR_TIMEOUT_MAX_NS 86400000000000ULL
#define DOOR_SHM_PAIR_FOREVER (~(uint64_t)0)

struct door_ioc_shm_pair {
    uint32_t disp_version;
    uint32_t disp_lane;
    uint64_t disp_region;
    uint64_t disp_timeout_ns; /* relative duration, UINT64_MAX = infinite */
    uint32_t disp_expected;
    uint32_t disp_reserved;
};

#define DOOR_SHM_VIEW_RECOVER 1U
/* Output-only region catalog flags; never accepted as create/attach flags. */
#define DOOR_SHM_REGION_VIEW 0x80000000U
#define DOOR_SHM_REGION_LOAN_SOURCE 0x40000000U
#define DOOR_SHM_REGION_VIEW_STATE_SHIFT 16U
#define DOOR_SHM_REGION_VIEW_STATE(flags) (((flags) >> 16U) & 7U)
#define DOOR_SHM_VIEW_MAX_SEGMENTS 64
#define DOOR_SHM_VIEW_PUBLISHED 1
#define DOOR_SHM_VIEW_MAPPING 2
#define DOOR_SHM_VIEW_ATTACHED 3
#define DOOR_SHM_VIEW_RELEASING 4
#define DOOR_SHM_VIEW_RELEASED 5

/* Shared fixed-width request/result for the page-view operations. */
struct door_ioc_shm_view {
    uint32_t disv_version;
    uint32_t disv_flags;
    uint64_t disv_id;
    uint64_t disv_token;
    uint64_t disv_addr;
    uint64_t disv_size;
    uint64_t disv_segments_ptr; /* door_shm_ref_t-compatible 32-byte records */
    uint32_t disv_segment_count;
    uint32_t disv_state;
};

struct door_ioc_shm_view_segment {
    uint64_t disvs_region;
    uint64_t disvs_offset;
    uint64_t disvs_size;
    uint64_t disvs_uniquifier;
};


/* Descriptor replies require explicit opt-in. */
#define DOOR_ASYNC_DESC_MAX 1024U
#define DOOR_ASYNC_F_REPLY_DESC 0x00000001U
#define DOOR_ASYNC_F_MASK DOOR_ASYNC_F_REPLY_DESC

/* Fixed-width layout is shared by native and compat32 callers. */
struct door_ioc_async_recv_desc {
	uint32_t diard_version;
	uint32_t diard_capacity;
	uint64_t diard_call_id;
	uint64_t diard_desc_ptr;
	int32_t diard_completion_fd;
	uint32_t diard_reserved;
};

/* The reply notification is delivered to completion_fd. */
struct door_ioc_async_call {
	uint32_t diac_version;
	uint32_t diac_flags; /* DOOR_ASYNC_F_* */
	uint64_t diac_call_id; /* nonzero, chosen before submission */
	uint64_t diac_request_ptr;
	uint64_t diac_request_size;
	int32_t diac_completion_fd;
	uint32_t diac_reserved; /* must be zero */
};

/* Additive request-FD ABI; the original 40-byte submit remains unchanged. */
struct door_ioc_async_call_desc {
	struct door_ioc_async_call diacd_call;
	uint64_t diacd_desc_ptr;
	uint32_t diacd_count;
	uint32_t diacd_reserved;
};

/* Single-copyin, no-copyout async admission with source VA consume. */
/* Input-only batch admission; no user copyout after ownership transfer. */
struct door_ioc_async_call_oolv {
    struct door_ioc_async_call_desc diacov_message;
    uint64_t diacov_ranges;
    uint32_t diacov_count, diacov_reserved;
};

struct door_ioc_async_call_ool {
	struct door_ioc_async_call_desc diaco_message;
	uint64_t diaco_source;
	uint64_t diaco_size;
};

struct door_ioc_async_cancel {
	uint32_t diacc_version;
	uint32_t diacc_flags; /* must be zero */
	int32_t diacc_completion_fd;
	uint32_t diacc_reserved; /* must be zero */
	uint64_t diacc_call_id;
};

#define DOOR_ASYNC_C_REVOKED 0x00000001U
#define DOOR_ASYNC_C_WORKER_EXIT 0x00000002U
#define DOOR_ASYNC_C_CANCELLED 0x00000004U
#define DOOR_ASYNC_C_REPLY_DESC 0x00000008U
#define DOOR_ASYNC_C_FLAG_MASK 0x0000000fU

/* The request body delivered to the completion Door follows this header. */
struct door_async_completion {
	uint32_t dac_version;
	uint32_t dac_flags; /* DOOR_ASYNC_C_* */
	uint64_t dac_call_id;
	/* 0 or positive errno from lifecycle/reply validation or copy failure.
	 * A nonzero status carries no result bytes. */
	int32_t dac_status;
	uint32_t dac_reserved;
	uint64_t dac_data_size;
};

#define DOOR_INFO_LOCAL 0x00000004U
#define DOOR_INFO_REVOKED 0x00000008U

struct door_kcred {
	uid_t dc_euid;
	uid_t dc_ruid;
	uid_t dc_suid;
	gid_t dc_egid;
	gid_t dc_rgid;
	gid_t dc_sgid;
	pid_t dc_pid;
	int32_t dc_jid;
	uint32_t dc_ngroups;
	gid_t dc_groups[DOOR_CRED_MAX_GROUPS];
};

/*
 * Door call output flags.
 * ONEWAY means the request was accepted by the asynchronous door and there is
 * deliberately no reply payload or descriptor set.
 */
#define DOOR_CALL_F_ONEWAY 0x00000001U
#define DOOR_CALL_F_AUTO_MAP 0x00000002U

struct door_ioc_call {
	uint32_t dic_version;
	uint32_t dic_flags;
	uint64_t dic_request_ptr;
	uint64_t dic_request_size;
	uint64_t dic_reply_ptr;
	uint64_t dic_reply_size;
	uint64_t
	    dic_call_id; /* input 0=allocate, otherwise requested id; output */
	int32_t dic_send_fd;	    /* input, -1 for none */
	int32_t dic_recv_fd;	    /* output, -1 for none */
	uint64_t dic_send_desc_ptr; /* struct door_kdesc[] input */
	uint32_t dic_send_desc_count;
	uint32_t dic_reserved2;
	uint64_t dic_recv_desc_ptr;   /* struct door_kdesc[] output */
	uint32_t dic_recv_desc_count; /* capacity on input, actual on output */
	uint32_t dic_reserved3;
};

/* Input: base CALL with flags/id/reserved=0, send_fd=-1, then source range.
 * Successful reply metadata is copied to the base before reply FD install.
 * Ownership is returned in the syscall value, even on post-admission errors. */
/* Batch sources are snapshotted before admission. Base CALL is output only
 * on successful reply; packed syscall status always reports consumption. */
struct door_ioc_call_oolv {
    struct door_ioc_call dicov_call;
    uint64_t dicov_ranges;
    uint32_t dicov_count, dicov_reserved;
};

struct door_ioc_call_ool {
	struct door_ioc_call dico_call;
	uint64_t dico_source;
	uint64_t dico_size;
};

/*
 * call_id == 0 with no reply is a pure receive. Normally RETURN completes
 * that call and receives the next, but success may instead report NEED_BUFS,
 * REWAIT or EXIT. COMPLETED alone does not imply a next request; kernel async
 * completion returns COMPLETED|REWAIT and receives again separately.
 */
#define DOOR_RETURN_F_UNREF 0x00000001U

struct door_ioc_return {
	uint32_t dir_version;
	uint32_t dir_flags;   /* input: RESIZABLE/CRED_LAZY; output: DOOR_RETURN_F_* */
	uint64_t dir_call_id; /* previous call on entry, next call out */
	uint64_t dir_reply_ptr;
	uint64_t dir_reply_size;
	uint64_t dir_request_ptr;
	uint64_t dir_request_size;
	struct door_kcred dir_cred;  /* client credential snapshot, output */
	int32_t dir_reply_fd;	     /* input, -1 for none */
	int32_t dir_request_fd;	     /* output, -1 for none */
	/* Explicit amd64 padding: ignored on input, zero on output. */
	uint32_t dir_padding;
	uint64_t dir_reply_desc_ptr; /* struct door_kdesc[] input */
	uint32_t dir_reply_desc_count;
	uint32_t dir_reserved2;
	uint64_t dir_request_desc_ptr; /* struct door_kdesc[] output */
	uint32_t
	    dir_request_desc_count; /* capacity on input, actual on output */
	uint32_t dir_reserved3;
};

/* Kernel-owned out-of-line array of send capabilities. */
#define DOOR_CAP_ARRAY_MAX 1024U
#define DOOR_CAP_ARRAY_MAKE_ENDPOINTS_MAX 8U
#define DOOR_CAP_COPY_SEND 1U
#define DOOR_CAP_MOVE_SEND 2U
#define DOOR_CAP_MOVE_SEND_ONCE 3U
#define DOOR_CAP_MAKE_SEND 4U
#define DOOR_CAP_MOVE_RECEIVE 5U
#define DOOR_CAP_ARRAY_RECEIVE_ENDPOINTS_MAX 8U
#define DOOR_CAP_ARRAY_CREATE 1U
#define DOOR_CAP_ARRAY_INFO 2U
#define DOOR_CAP_ARRAY_UNPACK 3U
struct door_cap_array_entry {
    int32_t dca_fd;
    uint32_t dca_disposition;
};
struct door_ioc_cap_array {
    uint32_t dica_version, dica_operation;
    uint64_t dica_entries;
    uint32_t dica_count, dica_capacity;
    uint64_t dica_reserved;
};

/* Input-only extension; successful reply copies out the base CALL only. */
struct door_ioc_call_cap_array {
    struct door_ioc_call dicac_call;
    uint64_t dicac_entries;
    uint32_t dicac_count, dicac_reserved;
};

struct door_ioc_async_call_cap_array {
    struct door_ioc_async_call diaca_call;
    uint64_t diaca_entries;
    uint32_t diaca_count, diaca_reserved;
};

struct door_ioc_reply_cap_array {
    uint32_t dirca_version, dirca_flags;
    uint64_t dirca_data, dirca_size, dirca_entries;
    uint32_t dirca_count, dirca_reserved;
};

struct door_ioc_return_cap_array {
    uint64_t dirtca_call_id;
    struct door_ioc_reply_cap_array dirtca_reply;
};

struct door_ioc_cap_array_send {
    uint32_t dicas_version, dicas_flags;
    uint64_t dicas_data, dicas_size, dicas_entries;
    uint32_t dicas_count, dicas_reserved;
};

/* Explicit OOL forwarding borrows one native capability FD in dif_reserved.
 * With flags=0 dif_reserved must remain zero (the original data-only ABI). */
#define DOOR_FORWARD_F_OOL 0x00000001U
/* Forward the currently delivered call; no caller-supplied reply handle. */
struct door_ioc_forward {
	uint32_t dif_version;
	uint32_t dif_flags;
	int32_t dif_target_fd;
	uint32_t dif_reserved;
	uint64_t dif_call_id;
	uint64_t dif_request_ptr;
	uint64_t dif_request_size;
};

/* Typed forwarding: COPY is the default, MOVE commits each selected source.
 * Zero type flags mean opaque FD; OOL validates the pinned native file type. */
#define DOOR_FORWARD_RESOURCE_OOL 0x00000001U
#define DOOR_FORWARD_RESOURCE_MOVE 0x00000002U
#define DOOR_FORWARD_RESOURCE_CAP_ARRAY 0x00000004U
struct door_forward_resource {
	int32_t dfr_fd;
	uint32_t dfr_flags;
};
struct door_ioc_forward_resources {
	struct door_ioc_forward difr_forward; /* flags/reserved must be zero */
	uint64_t difr_resources_ptr;
	uint32_t difr_count;
	uint32_t difr_reserved;
};

/* Fresh array is the sole outer descriptor, including for an empty vector. */
struct door_ioc_forward_cap_array {
    struct door_ioc_forward difca_forward;
    uint64_t difca_entries;
    uint32_t difca_count, difca_reserved;
};

/* Input-only vector creation and forwarding share one admission commit. */
struct door_ioc_forward_oolv {
    struct door_ioc_forward_resources difov_forward;
    uint64_t difov_ranges;
    uint32_t difov_count, difov_reserved;
};

/* Input only: a new consumed OOL precedes the typed extra resource vector. */
struct door_ioc_forward_ool {
    struct door_ioc_forward_resources difo_forward;
    uint64_t difo_source;
    uint64_t difo_size;
};

/* Endpoint observation is independent of service/client file accounting. */
#define DOOR_ENDPOINT_ALIVE 0U
#define DOOR_ENDPOINT_DEAD 1U
#define DOOR_ENDPOINT_WATCH_CREATE 0x00000001U
struct door_ioc_endpoint_watch {
	uint32_t diew_version;
	uint32_t diew_flags; /* CREATE returns a watch FD; zero queries a watch FD */
	uint32_t diew_state; /* input zero; query output */
	int32_t diew_error;  /* input zero; query output: DEAD -> EBADF */
};

#define DOOR_CLIENT_F_NO_PASS 0x00000001U
struct door_ioc_client_export {
	uint32_t dice_version;
	uint32_t dice_flags;
	uint32_t dice_reserved[2];
};

/* General one-message authority; aliases share consumption, not new rights. */
#define DOOR_SEND_ONCE_NO_PASS 0x00000001U
#define DOOR_SEND_ONCE_READY 0U
#define DOOR_SEND_ONCE_BUSY 1U
#define DOOR_SEND_ONCE_SPENT 2U
#define DOOR_SEND_ONCE_DEAD 3U
struct door_ioc_send_once_create {
    uint32_t disoc_version, disoc_flags;
    uint32_t disoc_reserved[2];
};
struct door_ioc_send_once_send {
    uint32_t disos_version, disos_flags;
    uint64_t disos_data_ptr, disos_data_size, disos_desc_ptr;
    uint32_t disos_desc_count, disos_reserved;
};
/* First delivered resource is the newly captured OOL, then message FD vector. */
struct door_ioc_send_once_ool {
    struct door_ioc_send_once_send disoo_message;
    uint64_t disoo_source, disoo_size;
};
/* Batch OOL resources precede extras, with no temporary sender FD slots. */
struct door_ioc_send_once_oolv {
    struct door_ioc_send_once_send disov_message;
    uint64_t disov_ranges;
    uint32_t disov_count, disov_reserved;
};
struct door_ioc_send_once_info {
    uint32_t disoi_version, disoi_state; /* state input zero */
    uint64_t disoi_endpoint, disoi_reserved; /* input zero */
};

/* One-shot capacity hint; it grants no slot or send authority. */
#define DOOR_SEND_POSSIBLE_REQUEST 0U
#define DOOR_SEND_POSSIBLE_COMPLETION 1U
#define DOOR_SEND_POSSIBLE_WAITING 0U
#define DOOR_SEND_POSSIBLE_READY 1U
#define DOOR_SEND_POSSIBLE_DEAD 2U
#define DOOR_SEND_POSSIBLE_CREATE 0x00000001U
struct door_ioc_send_possible {
    uint32_t disp_version, disp_flags;
    uint32_t disp_kind, disp_state;
    int32_t disp_error;
    uint32_t disp_reserved;
    uint64_t disp_endpoint;
};

/* A passive watch does not hold the send-once file or its single-use budget. */
#define DOOR_SEND_ONCE_WATCH_WAITING 0U
#define DOOR_SEND_ONCE_WATCH_UNUSED 1U
#define DOOR_SEND_ONCE_WATCH_SENT 2U
#define DOOR_SEND_ONCE_WATCH_DEAD 3U
#define DOOR_SEND_ONCE_WATCH_CREATE 0x00000001U
struct door_ioc_send_once_watch {
    uint32_t disow_version, disow_flags; /* CREATE or zero (query) */
    uint32_t disow_state; /* state/error/endpoint are zero on input */
    int32_t disow_error;
    uint64_t disow_endpoint;
};

/* One-shot, durable observation of a logical-client zero transition. */
#define DOOR_NO_SENDERS_WAITING 0U
#define DOOR_NO_SENDERS_FIRED 1U
#define DOOR_NO_SENDERS_DEAD 2U
#define DOOR_NO_SENDERS_WATCH_CREATE 0x00000001U
struct door_ioc_no_senders_watch {
	uint32_t dins_version;
	uint32_t dins_flags;
	uint32_t dins_state; /* input zero */
	int32_t dins_error; /* input zero */
	uint64_t dins_generation; /* input zero; first observed zero epoch */
	uint32_t dins_clients; /* input zero; current logical client file count */
	uint32_t dins_reserved;
};

#define DOOR_NO_SENDERS_SYNC_CREATE 1U
#define DOOR_NO_SENDERS_SYNC_ISSUANCE 2U
struct door_ioc_no_senders_sync {
	uint32_t dins_version;
	uint32_t dins_flags;
	uint64_t dins_sync;
	uint32_t dins_state;
	int32_t dins_error;
	uint64_t dins_generation;
	uint64_t dins_issued;
	uint64_t dins_event_issued;
	uint32_t dins_clients;
	uint32_t dins_reserved;
};

/* Fixed records; exporting returns the FD in the syscall result register. */
struct door_ioc_reply_export {
	uint32_t dire_version;
	uint32_t dire_flags;
	uint64_t dire_call_id;
};

struct door_ioc_reply_send {
	uint32_t dirs_version;
	uint32_t dirs_flags;
	int32_t dirs_status;
	uint32_t dirs_reserved;
	uint64_t dirs_ptr;
	uint64_t dirs_size;
};

/* Additive ABI: successful descriptor send commits MOVE before return. */
struct door_ioc_reply_send_desc {
    struct door_ioc_reply_send dirsd_reply;
    uint64_t dirsd_desc_ptr;
    uint32_t dirsd_count;
    uint32_t dirsd_reserved;
};

/* Input-only detached resource reply with atomic multi-range consume. */
struct door_ioc_reply_oolv {
    struct door_ioc_reply_send_desc dirov_reply;
    uint64_t dirov_ranges;
    uint32_t dirov_count, dirov_reserved;
};

struct door_ioc_reply_ool {
	struct door_ioc_reply_send_desc diroo_reply;
	uint64_t diroo_source;
	uint64_t diroo_size;
};

/* Acceptance-only bound batch reply; no next receive or output copyout. */
struct door_ioc_return_oolv {
    struct door_ioc_reply_oolv dirtv_reply;
    uint64_t dirtv_call_id;
};

/* Input only: bound callback identity plus an ordinary consume reply. */
struct door_ioc_return_ool {
    struct door_ioc_reply_ool dirt_reply;
    uint64_t dirt_call_id;
};

#define DOOR_REPLY_PENDING 0U
#define DOOR_REPLY_COMPLETED 1U
#define DOOR_REPLY_CLIENT_GONE 2U
struct door_ioc_reply_watch {
    uint32_t dirw_version;
    uint32_t dirw_flags;
    uint32_t dirw_state;
    int32_t dirw_error;
};

/* Reply FD is returned in the syscall result only after receive commits. */
struct door_ioc_receive {
	uint32_t direc_version;
	uint32_t direc_flags;
	uint64_t direc_ptr;
	uint64_t direc_capacity;
	uint64_t direc_size;
	uint64_t direc_id;
	struct door_kcred direc_cred;
	uint32_t direc_reserved;
};

/* Additive receive ABI; the original 144-byte record is unchanged. */
struct door_ioc_receive_desc {
	struct door_ioc_receive dird_receive;
	uint64_t dird_desc_ptr;       /* struct door_kdesc[] output */
	uint32_t dird_capacity;
	uint32_t dird_count;          /* output; required count on EMSGSIZE */
};

#define DOOR_RECEIVE_SET_MAX 64U
struct door_ioc_receive_set {
    struct door_ioc_receive_desc dirs_receive; /* first: existing receive transaction */
    uint64_t dirs_fds; /* int32_t[count], captured once */
    uint32_t dirs_count;
    uint32_t dirs_start;
    uint32_t dirs_index; /* input zero; selected member on success/EMSGSIZE */
    uint32_t dirs_reserved;
    uint64_t dirs_endpoint; /* input zero; endpoint uniquifier */
};


/* Persistent, process-owned receive set; existing vector receive is unchanged. */
#define DOOR_RECEIVE_SET_ADD 1U
#define DOOR_RECEIVE_SET_REMOVE 2U
#define DOOR_RECEIVE_SET_REVOKE 3U
#define DOOR_RECEIVE_SET_QUERY 4U
#define DOOR_RECEIVE_SET_DEAD 1U
struct door_ioc_receive_set_ctl {
    uint32_t dirsc_version;
    uint32_t dirsc_op;
    int32_t dirsc_endpoint; /* ADD source; -1 for other operations */
    uint32_t dirsc_flags; /* input zero; QUERY state */
    uint64_t dirsc_cookie; /* nonzero ADD/REMOVE application identity */
    uint64_t dirsc_generation; /* input zero; QUERY output */
    uint32_t dirsc_count; /* input zero; QUERY output */
    uint32_t dirsc_reserved;
};
struct door_ioc_receive_set_wait {
    struct door_ioc_receive_desc dirsw_receive;
    uint64_t dirsw_cookie; /* input zero */
    uint64_t dirsw_endpoint; /* input zero; stable endpoint ID */
};

/* Versioned, fixed-width receive metadata; old records retain their size. */
#define DOOR_RECEIVE_TRAILER_VERSION 1U
#define DOOR_RECEIVE_TRAILER_NO_REPLY 0x00000001U
#define DOOR_RECEIVE_TRAILER_ASYNC_TRANSPORT 0x00000002U
#define DOOR_RECEIVE_TRAILER_FORWARDED 0x00000004U
#define DOOR_RECEIVE_TRAILER_HAS_OOL 0x00000008U
#define DOOR_RECEIVE_TRAILER_HAS_CAP_ARRAY 0x00000010U
struct door_receive_trailer {
    uint32_t drt_version, drt_size;
    uint32_t drt_flags, drt_reserved;
    uint64_t drt_endpoint, drt_receive_epoch, drt_call_id;
    uint32_t drt_fd_count, drt_forward_depth;
    uint32_t drt_ool_count, drt_cap_array_count;
};
struct door_ioc_receive_desc_trailer {
    struct door_ioc_receive_desc dirt_receive;
    struct door_receive_trailer dirt_trailer;
};
struct door_ioc_receive_set_trailer {
    struct door_ioc_receive_set dirst_receive;
    struct door_receive_trailer dirst_trailer;
};
struct door_ioc_receive_set_wait_trailer {
    struct door_ioc_receive_set_wait dirswt_receive;
    struct door_receive_trailer dirswt_trailer;
};

/* Output-only mappings, one entry per native immutable OOL descriptor slot.
 * Exact logical length and page-rounded mapping length are distinct. */
#define DOOR_RECEIVE_OOL_IMMUTABLE 1U
struct door_receive_ool {
    uint32_t dro_index, dro_flags;
    uint64_t dro_address, dro_size, dro_length;
};
struct door_receive_ool_ctl {
    uint64_t droc_ptr;
    uint32_t droc_capacity, droc_count;
};
struct door_ioc_receive_desc_ool {
    struct door_ioc_receive_desc_trailer diro_receive;
    struct door_receive_ool_ctl diro_ool;
};
struct door_ioc_receive_set_ool {
    struct door_ioc_receive_set_trailer dirso_receive;
    struct door_receive_ool_ctl dirso_ool;
};
struct door_ioc_receive_set_wait_ool {
    struct door_ioc_receive_set_wait_trailer dirswo_receive;
    struct door_receive_ool_ctl dirswo_ool;
};

struct door_ioc_cancel {
	uint32_t dican_version;
	uint32_t dican_flags;
	uint64_t dican_call_id;
};

struct door_ioc_param {
	uint32_t dip_version;
	int32_t dip_type;
	uint64_t dip_value;
};

struct door_ioc_info {
	uint32_t di_version;
	uint32_t di_flags; /* DOOR_INFO_* */
	int32_t di_target; /* owner/server process, -1 after exit */
	int32_t di_jid;
	uint64_t di_proc; /* kernel: 0; libdoor may resolve a process-local callback */
	uint64_t di_cookie;
	uint64_t di_uniquifier;
	uint32_t di_attributes;	    /* create-time attributes */
	uint32_t di_pending_calls;  /* FreeBSD diagnostic extension */
	uint32_t di_active_calls;   /* FreeBSD diagnostic extension */
	uint32_t di_server_threads; /* FreeBSD diagnostic extension */
};

/*
 * Persistent kernel-managed shared-memory regions.
 *
 * CREATE allocates one anonymous VM object and maps it into the caller.
 * ATTACH is owner/server-only and maps the same object into that process.
 * CALL_SHM carries only a validated region/offset/length reference; the
 * server receives its own local virtual address through the extended RETURN payload.
 *
 * Region setup is intentionally outside the RPC hot path.
 */
#define DOOR_SHM_F_READ 0x00000001U
#define DOOR_SHM_F_WRITE 0x00000002U
#define DOOR_SHM_F_RW (DOOR_SHM_F_READ | DOOR_SHM_F_WRITE)
#define DOOR_SHM_F_CONSUMER_RO 0x00000004U
#define DOOR_SHM_F_PAIR 0x00000008U
#define DOOR_SHM_F_MASK (DOOR_SHM_F_RW | DOOR_SHM_F_CONSUMER_RO | DOOR_SHM_F_PAIR)

struct door_ioc_shm_ref {
	uint64_t disr_region;
	uint64_t disr_offset;
	uint64_t disr_size;
};

struct door_ioc_shm_create {
	uint32_t disc_version;
	uint32_t disc_flags;
	uint64_t disc_size;
	uint64_t disc_region; /* output */
	uint64_t disc_addr;   /* output: caller-local mapping */
	uint64_t disc_uniquifier; /* output: Door generation */
};

struct door_ioc_shm_attach {
	uint32_t disa_version;
	uint32_t disa_flags;
	uint64_t disa_region;
	uint64_t disa_size; /* output */
	uint64_t disa_addr; /* output: current-process mapping */
	uint64_t disa_uniquifier; /* output: Door generation */
};

struct door_ioc_shm_destroy {
	uint32_t disd_version;
	uint32_t disd_flags;
	uint64_t disd_region;
};

struct door_ioc_call_shm {
	struct door_ioc_call dics_call;
	struct door_ioc_shm_ref dics_shm;
	uint64_t dics_uniquifier; /* input: expected Door generation */
};

#define DOOR_RETURN_F_SHM 0x00000002U
#define DOOR_RETURN_F_COMPLETED 0x00000004U
#define DOOR_RETURN_F_EXIT 0x00000008U

/*
 * Fused RETURN receive-resize protocol.
 *
 * RESIZABLE is an input capability bit.  If the next request does not fit
 * the supplied receive buffers, a capable kernel requeues that request and
 * returns success with NEED_BUFS plus the required sizes.  Returning a normal
 * syscall error is not sufficient because modified argument data is not
 * a reliable output channel on failure.
 *
 * Callers without RESIZABLE retain the legacy EMSGSIZE receive behavior.
 * This does not imply compatibility with every older binary ABI layout.
 */
#define DOOR_RETURN_F_RESIZABLE 0x00000010U
#define DOOR_RETURN_F_NEED_BUFS 0x00000020U
#define DOOR_RETURN_F_REWAIT 0x00000040U
#define DOOR_RETURN_F_CRED_LAZY 0x80000000U

struct door_ioc_return_shm {
	struct door_ioc_return dirs_return;
	struct door_ioc_shm_ref dirs_shm; /* output */
	uint64_t dirs_shm_ptr;		  /* output: server-local address */
};

struct door_ioc_cred {
	uint32_t dicr_version;
	uint32_t dicr_reserved;
	uint64_t dicr_call_id;
	struct door_kcred dicr_cred;
	/* Explicit amd64 tail padding: ignored on input, zero on output. */
	uint32_t dicr_padding;
};

/* Scalar FAST_CALL result packed into register_t. */
#define DOOR_FAST_CALL_REPLY_MASK ((1ULL << 56) - 1)
#define DOOR_FAST_CALL_DESC_SHIFT 56
#define DOOR_FAST_CALL_DESC_MASK 0x7fULL
#define DOOR_FAST_CALL_F_ONEWAY (1ULL << 63)
#define DOOR_FAST_CALL_DESC_CAP 64U

struct door_sys_fast_call_io {
	uint64_t dsfci_reply_capacity;
	uint64_t dsfci_recv_desc_ptr;
};

/*
 * Replacement-buffer capable scalar CALL.  Separate selectors preserve the
 * layout and behavior of the original register fast paths for old binaries.
 */
struct door_sys_fast_call_mapped_io {
	uint32_t dsfcmi_version;
	uint32_t dsfcmi_flags; /* output: DOOR_CALL_F_* */
	uint64_t dsfcmi_reply_capacity;
	uint64_t dsfcmi_recv_desc_ptr;
	uint64_t dsfcmi_reply_ptr; /* output: original or automatic mapping */
};

/* FAST_RETURN register result for an ordinary empty next request. */
#define DOOR_FAST_RETURN_F_REGISTER (1ULL << 63)
#define DOOR_FAST_RETURN_CALL_MASK (DOOR_FAST_RETURN_F_REGISTER - 1)

struct door_sys_fast_return_out {
	uint64_t dsfro_call_id;
	uint64_t dsfro_request_size;
	uint32_t dsfro_request_desc_count;
	uint32_t dsfro_flags;
	struct door_ioc_shm_ref dsfro_shm;
	uint64_t dsfro_shm_ptr;
};

struct door_sys_fast_return_io {
	uint64_t dsfri_request_capacity;
	uint64_t dsfri_out_ptr;
};

/*
 * Global named Door control plane (/dev/doorctl).
 *
 * Names are logical service identifiers.  Local registrations are scoped to
 * the owner's jail; DOOR_NAMED_F_GLOBAL registrations live in the host-wide
 * namespace and may only be created from prison0.
 *
 * CONNECT returns a client capability fd pinned to the generation current at
 * connect time.  Subsequent RPCs do not re-run discovery/policy.
 */
#define DOOR_CTL_ABI_VERSION 1
#define DOOR_NAME_MAX 128

#define DOOR_NAMED_F_GLOBAL 0x00000001U
#define DOOR_NAMED_F_NO_PASS 0x00000002U
#define DOOR_NAMED_F_CONNECT_ONCE 0x00000004U
#define DOOR_NAMED_F_REGISTER_MASK \
    (DOOR_NAMED_F_GLOBAL | DOOR_NAMED_F_NO_PASS | DOOR_NAMED_F_CONNECT_ONCE)

struct door_ctl_register {
	uint32_t dcr_version;
	uint32_t dcr_flags;
	int32_t dcr_door_fd;
	uint32_t dcr_reserved;
	char dcr_name[DOOR_NAME_MAX];
};

struct door_ctl_unregister {
	uint32_t dcu_version;
	uint32_t dcu_flags;
	int32_t dcu_door_fd;
	uint32_t dcu_reserved;
	char dcu_name[DOOR_NAME_MAX];
};

struct door_ctl_connect {
	uint32_t dcc_version;
	uint32_t dcc_flags;
	int32_t dcc_fd;		 /* output */
	int32_t dcc_target_jid;	 /* output */
	uint64_t dcc_uniquifier; /* output */
	char dcc_name[DOOR_NAME_MAX];
};

struct door_ctl_lookup {
	uint32_t dcl_version;
	uint32_t dcl_flags;
	int32_t dcl_target_jid;	 /* output */
	uint32_t dcl_attributes; /* output */
	uint64_t dcl_uniquifier; /* output */
	char dcl_name[DOOR_NAME_MAX];
};

#define DOORCTL_IOC_REGISTER _IOW('N', 1, struct door_ctl_register)
#define DOORCTL_IOC_UNREGISTER _IOW('N', 2, struct door_ctl_unregister)
#define DOORCTL_IOC_CONNECT _IOWR('N', 3, struct door_ctl_connect)
#define DOORCTL_IOC_LOOKUP _IOWR('N', 4, struct door_ctl_lookup)

#endif /* _SYS_DOOR_CORE_H_ */
