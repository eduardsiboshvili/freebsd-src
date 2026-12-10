ATF_TESTS_C=	recursive_test forward_test handoff_test reply_cap_test receive_test \
		receive_descriptor_test receive_right_test
SRCS.receive_right_test=	receive_right_test.c ../common/test_common.c
SRCS.receive_descriptor_test=	receive_descriptor_test.c ../common/test_common.c
SRCS.receive_test=	receive_test.c ../common/test_common.c
SRCS.reply_cap_test=	reply_cap_test.c ../common/test_common.c
SRCS.handoff_test=	handoff_test.c ../common/test_common.c
SRCS.recursive_test=	recursive_test.c ../common/test_common.c
SRCS.forward_test=	forward_test.c ../common/test_common.c

.include "../Makefile.inc"
.include <bsd.test.mk>

# Refresh the generated manifest after the test list changes.
.if target(Kyuafile)
Kyuafile: ${.CURDIR}/Makefile
.endif
