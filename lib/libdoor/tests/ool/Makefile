ATF_TESTS_C= reply_ool_consume_test async_ool_consume_test call_ool_consume_test send_ool_consume_test consume_ool_test ool_test forward_ool_test cow_ool_test private_ool_test forward_resources_test forward_reply_resources_test shadow_ool_test
SRCS.reply_ool_consume_test= reply_ool_consume_test.c ../common/test_common.c
SRCS.async_ool_consume_test= async_ool_consume_test.c ../common/test_common.c
SRCS.call_ool_consume_test= call_ool_consume_test.c ../common/test_common.c
SRCS.send_ool_consume_test= send_ool_consume_test.c ../common/test_common.c
SRCS.consume_ool_test= consume_ool_test.c ../common/test_common.c
SRCS.shadow_ool_test= shadow_ool_test.c ../common/test_common.c
SRCS.forward_reply_resources_test= forward_reply_resources_test.c ../common/test_common.c
SRCS.forward_resources_test= forward_resources_test.c ../common/test_common.c
SRCS.private_ool_test= private_ool_test.c ../common/test_common.c
SRCS.cow_ool_test= cow_ool_test.c ../common/test_common.c
SRCS.forward_ool_test= forward_ool_test.c ../common/test_common.c
SRCS.ool_test= ool_test.c ../common/test_common.c
.include "../Makefile.inc"
ATF_TESTS_C+= return_ool_consume_test
SRCS.return_ool_consume_test= return_ool_consume_test.c

ATF_TESTS_C+= forward_ool_consume_test
SRCS.forward_ool_consume_test= forward_ool_consume_test.c

ATF_TESTS_C+= consumev_ool_test
SRCS.consumev_ool_test= consumev_ool_test.c ../common/test_common.c

ATF_TESTS_C+= send_ool_consumev_test
SRCS.send_ool_consumev_test= send_ool_consumev_test.c ../common/test_common.c

ATF_TESTS_C+= call_ool_consumev_test
SRCS.call_ool_consumev_test= call_ool_consumev_test.c ../common/test_common.c

ATF_TESTS_C+= async_ool_consumev_test
SRCS.async_ool_consumev_test= async_ool_consumev_test.c ../common/test_common.c

ATF_TESTS_C+= reply_ool_consumev_test
SRCS.reply_ool_consumev_test= reply_ool_consumev_test.c ../common/test_common.c

ATF_TESTS_C+= return_ool_consumev_test
SRCS.return_ool_consumev_test= return_ool_consumev_test.c ../common/test_common.c

ATF_TESTS_C+= forward_ool_consumev_test
SRCS.forward_ool_consumev_test= forward_ool_consumev_test.c ../common/test_common.c

.include <bsd.test.mk>

# Refresh manifest when test programs are added.
.if target(Kyuafile)
Kyuafile: ${.CURDIR}/Makefile
.endif
