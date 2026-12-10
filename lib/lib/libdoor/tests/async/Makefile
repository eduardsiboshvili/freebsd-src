ATF_TESTS_C= async_test async_kernel_limits_test \
    async_descriptor_test async_request_descriptor_test async_poll_test async_id_index_test

SRCS.async_request_descriptor_test= async_request_descriptor_test.c \
    ../common/test_common.c

.if defined(WITH_DOOR_TESTS) && ${WITH_DOOR_TESTS} == "yes"
CFLAGS+= -DDOOR_TESTS -I${SRCTOP}/sys
# The strict raw race uses the global test drain interface.
TEST_METADATA.async_kernel_limits_test+= is_exclusive="true"
.endif

.include "../Makefile.inc"
.include <bsd.test.mk>

# Refresh the installed test manifest after the test list changes.
.if target(Kyuafile)
Kyuafile: ${.CURDIR}/Makefile
.endif
