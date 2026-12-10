ATF_TESTS_C=	recursive_test forward_test handoff_test reply_cap_test receive_test \
		receive_descriptor_test receive_right_test reply_descriptor_test reply_notify_test \
		endpoint_watch_test no_senders_test client_export_test \
		no_senders_sync_test receive_set_test persistent_receive_set_test send_once_test
SRCS.send_once_test=	send_once_test.c ../common/test_common.c
SRCS.persistent_receive_set_test=	persistent_receive_set_test.c ../common/test_common.c
SRCS.receive_set_test=	receive_set_test.c ../common/test_common.c
SRCS.no_senders_sync_test=	no_senders_sync_test.c ../common/test_common.c
SRCS.client_export_test=	client_export_test.c ../common/test_common.c
SRCS.no_senders_test=	no_senders_test.c ../common/test_common.c
SRCS.endpoint_watch_test=	endpoint_watch_test.c ../common/test_common.c
SRCS.reply_notify_test=	reply_notify_test.c ../common/test_common.c
SRCS.reply_descriptor_test=	reply_descriptor_test.c ../common/test_common.c
SRCS.receive_right_test=	receive_right_test.c ../common/test_common.c
SRCS.receive_descriptor_test=	receive_descriptor_test.c ../common/test_common.c
SRCS.receive_test=	receive_test.c ../common/test_common.c
SRCS.reply_cap_test=	reply_cap_test.c ../common/test_common.c
SRCS.handoff_test=	handoff_test.c ../common/test_common.c
SRCS.recursive_test=	recursive_test.c ../common/test_common.c
SRCS.forward_test=	forward_test.c ../common/test_common.c

PROGS=		receive_set_exec_helper
BINDIR=		${TESTSDIR}

.include "../Makefile.inc"
ATF_TESTS_C+= send_once_watch_test
SRCS.send_once_watch_test= send_once_watch_test.c ../common/test_common.c

ATF_TESTS_C+= send_possible_test
SRCS.send_possible_test= send_possible_test.c ../common/test_common.c

ATF_TESTS_C+= cap_array_test
SRCS.cap_array_test= cap_array_test.c ../common/test_common.c

ATF_TESTS_C+= cap_array_return_test
SRCS.cap_array_return_test= cap_array_return_test.c ../common/test_common.c
ATF_TESTS_C+= cap_array_reply_test
SRCS.cap_array_reply_test= cap_array_reply_test.c ../common/test_common.c
ATF_TESTS_C+= cap_array_async_test
SRCS.cap_array_async_test= cap_array_async_test.c ../common/test_common.c
ATF_TESTS_C+= cap_array_call_test
SRCS.cap_array_call_test= cap_array_call_test.c ../common/test_common.c
ATF_TESTS_C+= cap_array_send_test
SRCS.cap_array_send_test= cap_array_send_test.c ../common/test_common.c

ATF_TESTS_C+= cap_array_forward_test
SRCS.cap_array_forward_test= cap_array_forward_test.c ../common/test_common.c

ATF_TESTS_C+= receive_backup_test
SRCS.receive_backup_test= receive_backup_test.c ../common/test_common.c

ATF_TESTS_C+= shm_pair_transfer_test
SRCS.shm_pair_transfer_test= shm_pair_transfer_test.c ../common/test_common.c

ATF_TESTS_C+= shm_transfer_test
SRCS.shm_transfer_test= shm_transfer_test.c ../common/test_common.c

ATF_TESTS_C+= xcallback_transfer_test
SRCS.xcallback_transfer_test= xcallback_transfer_test.c ../common/test_common.c

ATF_TESTS_C+= callback_backup_test
SRCS.callback_backup_test= callback_backup_test.c ../common/test_common.c

ATF_TESTS_C+= callback_transfer_test
SRCS.callback_transfer_test= callback_transfer_test.c ../common/test_common.c

ATF_TESTS_C+= shm_view_transfer_test
SRCS.shm_view_transfer_test= shm_view_transfer_test.c ../common/test_common.c

ATF_TESTS_C+= move_receive_shm_test move_receive_view_test
SRCS.move_receive_shm_test= move_receive_shm_test.c ../common/test_common.c
SRCS.move_receive_view_test= move_receive_view_test.c ../common/test_common.c

ATF_TESTS_C+= move_receive_test
SRCS.move_receive_test= move_receive_test.c ../common/test_common.c

ATF_TESTS_C+= receive_ool_test
SRCS.receive_ool_test= receive_ool_test.c ../common/test_common.c

ATF_TESTS_C+= receive_trailer_test
SRCS.receive_trailer_test= receive_trailer_test.c ../common/test_common.c

ATF_TESTS_C+= receive_cycle_test
SRCS.receive_cycle_test= receive_cycle_test.c ../common/test_common.c

ATF_TESTS_C+= reply_cycle_test
SRCS.reply_cycle_test= reply_cycle_test.c ../common/test_common.c

ATF_TESTS_C+= scm_gc_test
SRCS.scm_gc_test= scm_gc_test.c ../common/test_common.c

ATF_TESTS_C+= reply_gc_test
SRCS.reply_gc_test= reply_gc_test.c ../common/test_common.c

ATF_TESTS_C+= receive_claim_test
SRCS.receive_claim_test= receive_claim_test.c ../common/test_common.c

ATF_TESTS_C+= backup_queue_test
SRCS.backup_queue_test= backup_queue_test.c ../common/test_common.c

.include <bsd.test.mk>

# Refresh the generated manifest after the test list changes.
.if target(Kyuafile)
Kyuafile: ${.CURDIR}/Makefile
.endif
