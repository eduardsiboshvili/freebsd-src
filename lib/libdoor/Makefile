.include <src.opts.mk>

PACKAGE=	clibs
LIB=		door
SHLIB_MAJOR=	1
HAS_TESTS=

MAN=		door.2 door.3 door_shm_pair.3 doorfs.4 namefs.4
MLINKS= door.3 door_shm_region_next.3 \
 door.3 door_callback_xattach.3 \
 door.3 door_callback_backup_create.3 \
 door.3 door_callback_backup_claim.3 \
 door.3 door_callback_backup_query.3 \
 door.3 door_callback_offer.3 \
 door.3 door_callback_claim.3 \
 door.3 door_callback_attach.3 \
  door.3 door_receive_backup_queue_create.3 \
 door.3 door_callback_backup_queue_create.3 \
 door.3 door_receive_backup_queue_cancel.3 \
 door.3 door_receive_backup_create.3 \
 door.3 door_receive_backup_claim.3 \
 door.3 door_receive_backup_query.3 \
  door.3 door_forward_cap_array.3 \
 door.3 door_return_cap_array.3 \
 door.3 door_reply_send_cap_array.3 \
 door.3 door_async_submit_cap_array.3 \
 door.3 door_call_cap_array.3 \
 door.3 door_send_once_send_cap_array.3 \
 door.3 door_cap_array_create.3 \
		door.3 door_cap_array_count.3 \
		door.3 door_cap_array_unpack.3 \
 door.3 door_send_possible_watch.3 \
		door.3 door_send_possible_status.3 \
 door.3 door_send_once_watch.3 \
		door.3 door_send_once_watch_status.3 \
 door.3 door_forward_ool_consumev.3 \
		door.3 door_forward_ool_consume.3 \
 door.3 door_return_ool_consumev.3 \
		door.3 door_return_ool_consume.3 \
		door.3 door_reply_send_ool_consumev.3 \
		door.3 door_reply_send_ool_consume.3 \
		door.3 door_async_submit_ool_consumev.3 \
		door.3 door_async_submit_ool_consume.3 \
		door.3 door_call_ool_consumev.3 \
		door.3 door_call_ool_consume.3 \
		door.3 door_send_once_send_ool_consumev.3 \
    door.3 door_send_once_send_ool_consume.3 \
		door.3 door_send_once_create.3 \
		door.3 door_send_once_send.3 \
		door.3 door_send_once_send_desc.3 \
		door.3 door_send_once_info.3 \
		door.3 door_create.3 \
		door.3 door_revoke.3 \
		door.3 door_info.3 \
		door.3 door_call.3 \
		door.3 door_oneway.3 \
		door.3 door_async_open.3 \
		door.3 door_async_open_poll.3 \
		door.3 door_async_poll_fd.3 \
		door.3 door_async_dispatch.3 \
		door.3 door_async_submit.3 \
	door.3 door_async_submit_fds.3 \
		door.3 door_async_cancel.3 \
		door.3 door_async_close.3 \
		door.3 door_async_server_open.3 \
		door.3 door_async_server_register.3 \
		door.3 door_async_server_respond.3 \
		door.3 door_forward.3 \
		door.3 door_forward_ool.3 \
		door.3 door_forward_resources.3 \
		door.3 door_reply_export.3 \
		door.3 door_reply_send.3 \
		door.3 door_receive_create.3 \
		door.3 door_receive_create_desc.3 \
		door.3 door_receive_offer.3 \
		door.3 door_receive_claim.3 \
		door.3 door_receive.3 \
		door.3 door_receive_desc.3 \
		door.3 door_receive_desc_ool.3 \
		door.3 door_receive_set_desc_ool.3 \
		door.3 door_receive_set_wait_desc_ool.3 \
		door.3 door_receive_desc_trailer.3 \
		door.3 door_receive_set_desc_trailer.3 \
		door.3 door_receive_set_wait_desc_trailer.3 \
		door.3 door_return.3 \
		door.3 door_cred.3 \
		door.3 door_ucred.3 \
		door.3 door_bind.3 \
		door.3 door_unbind.3 \
		door.3 door_getparam.3 \
		door.3 door_setparam.3 \
		door.3 door_server_create.3 \
		door.3 door_xcreate.3 \
		door.3 fattach.3 \
		door.3 fdetach.3 \
		door.3 door_shm_create.3 \
		door.3 door_shm_attach.3 \
		door.3 door_shm_unmap.3 \
		door.3 door_shm_destroy.3 \
		door.3 door_call_shm.3 \
		door.3 door_call_shm_region.3 \
		door.3 door_shm_ref_init.3 \
		door.3 door_shm_destroy_handle.3 \
		door.3 door_shm_view_publish.3 \
		door.3 door_shm_view_attach.3 \
		door.3 door_shm_view_recover.3 \
		door.3 door_shm_view_query.3 \
		door.3 door_shm_view_release.3 \
		door.3 door_shm_view_destroy.3 \
		door.3 door_shm_view_close.3 \
		door.3 door_shm_ring_create.3 \
		door.3 door_shm_ring_attach.3 \
		door.3 door_shm_ring_reserve.3 \
		door.3 door_shm_ring_commit.3 \
		door.3 door_shm_ring_abort.3 \
		door.3 door_shm_ring_push.3 \
		door.3 door_shm_ring_acquire.3 \
		door.3 door_shm_ring_consume.3 \
		door.3 door_shm_ring_pop.3 \
		door.3 door_shm_ring_unmap.3 \
		door.3 door_named_register.3 \
		door.3 door_named_unregister.3 \
		door.3 door_named_lookup.3 \
		door.3 door_named_connect.3

MLINKS+= door.3 door_client_issuance.3 \
    door.3 door_no_senders_watch_sync.3 \
    door.3 door_no_senders_status_sync.3

MLINKS+= door.3 door_receive_set.3 \
         door.3 door_receive_set_desc.3 \
    door.3 door_receive_set_create.3 \
    door.3 door_receive_set_add.3 \
    door.3 door_receive_set_remove.3 \
    door.3 door_receive_set_revoke.3 \
    door.3 door_receive_set_info.3 \
    door.3 door_receive_set_wait.3 \
    door.3 door_receive_set_wait_desc.3

MLINKS+= door.3 door_client_export.3

MLINKS+= door.3 door_no_senders_watch.3 \
    door.3 door_no_senders_status.3

MLINKS+= door.3 door_endpoint_watch.3 \
    door.3 door_endpoint_status.3

MLINKS+= door.3 door_ool_create_consumev.3 \
		door.3 door_ool_create_consume.3 \
    door.3 door_ool_create.3 \
    door.3 door_ool_size.3 \
    door.3 door_ool_map.3 \
    door.3 door_ool_release.3

MLINKS+= door_shm_pair.3 door_shm_pair_create.3 \
    door_shm_pair.3 door_shm_pair_attach.3 \
    door_shm_pair.3 door_shm_pair_load.3 \
    door_shm_pair.3 door_shm_pair_notify.3 \
    door_shm_pair.3 door_shm_pair_wait.3 \
    door_shm_pair.3 door_shm_pool_create.3 \
    door_shm_pair.3 door_shm_pool_region.3 \
    door_shm_pair.3 door_shm_pool_reserve.3 \
    door_shm_pair.3 door_shm_pool_release.3 \
    door_shm_pair.3 door_shm_pool_destroy.3 \
    door_shm_pair.3 door_shm_chain_map.3

SUBDIR.${MK_TESTS}+=	tests

SRCS=	 door_attach.c \
	 door_async.c \
	 door_async_server.c \
	 door_call.c \
	 door_create.c \
	 door_desc.c \
	 door_iov.c \
	 door_misc.c \
	 door_named.c \
	 door_oneway.c \
	 door_ool.c \
	 door_registry.c \
	 door_shm_ring.c \
	 door_safe.c \
	 door_server.c \
	 door_shm_view.c \
	 door_shm.c \
	 door_shm_pair.c \
	 door_shm_pool.c

CFLAGS+=	-I${SRCTOP}/include -I${SRCTOP}/sys
LIBADD=		pthread
LDFLAGS+=	-Wl,-z,nodelete

VERSION_MAP=	${.CURDIR}/Symbol.map

.include <bsd.lib.mk>
