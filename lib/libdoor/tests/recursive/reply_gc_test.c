/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include "door_raw.h"
#include <sys/event.h>
#include <sys/sysctl.h>
#include <fcntl.h>
#include <poll.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static void
pass_fd(int socket, int fd, bool duplicate)
{
    char byte = 'x';
    struct iovec io = {&byte, 1};
    union { struct cmsghdr align; char data[CMSG_SPACE(2 * sizeof(int))]; } control;
    struct msghdr msg;
    int fds[2] = {fd, fd};
    size_t size = (duplicate ? 2 : 1) * sizeof(int);
    memset(&msg, 0, sizeof(msg));
    memset(&control, 0, sizeof(control));
    msg.msg_iov = &io;
    msg.msg_iovlen = 1;
    msg.msg_control = control.data;
    msg.msg_controllen = CMSG_SPACE(size);
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(size);
    memcpy(CMSG_DATA(c), fds, size);
    ATF_REQUIRE(sendmsg(socket, &msg, 0) == 1);
}

static void
collect(void)
{
    int one = 1;
    ATF_REQUIRE_MSG(sysctlbyname("kern.doorfs.gc_run", NULL, NULL,
        &one, sizeof(one)) == 0, "GC trigger errno=%d", errno);
}

static bool
dead(int fd)
{
    struct pollfd p = {fd, POLLIN, 0};
    int n = poll(&p, 1, 0);
    ATF_REQUIRE(n >= 0);
    return (n != 0);
}

static void
wait_dead(int fd)
{
    struct timespec delay = {0, 1000000};
    for (int n = 0; n < 10000; n++) {
        collect();
        if (dead(fd))
            return;
        nanosleep(&delay, NULL);
    }
    atf_tc_fail("Unreachable SCM/native receive cycle was not reclaimed");
}


static void
ready(int fd)
{
    int queue = kqueue();
    struct kevent event;
    struct timespec timeout = {10, 0};
    ATF_REQUIRE(queue >= 0);
    EV_SET(&event, fd, EVFILT_READ, EV_ADD, 0, 0, NULL);
    ATF_REQUIRE(kevent(queue, &event, 1, NULL, 0, NULL) == 0);
    ATF_REQUIRE(kevent(queue, NULL, 0, &event, 1, &timeout) == 1);
    ATF_REQUIRE((event.flags & EV_ERROR) == 0);
    close(queue);
}

/* mode0/1: completion -> socket -> SCM completion-file.
 * Others: completion -> receive token/array -> READY endpoint request ->
 * socket -> SCM completion-file. Source service remains owned and live. */
static void
run(int type, unsigned mode)
{
    int pair[2], token = -1, array = -1, backup_watch = -1;
    int service, completion, watch, reply, receiver, source;
    bool self = mode <= 1 || mode == 4;
    bool held = mode == 7;
    alarm(30);
    service = door_receive_create_desc(DOOR_ALLOW_FORWARD);
    ATF_REQUIRE(service >= 0);
    completion = (int)raw_op(DOOR_SC_CREATE,
        DOOR_ONEWAY | DOOR_PRIVATE | DOOR_NO_DEPLETION_CB,
        0, DOOR_CREATE_F_COMPLETION, 0, 0);
    ATF_REQUIRE(completion >= 0);
    watch = door_endpoint_watch(completion);
    ATF_REQUIRE(watch >= 0);
    ATF_REQUIRE(socketpair(AF_UNIX, type, 0, pair) == 0);
    receiver = pair[1];
    door_desc_t descriptors[2];
    if (!self) {
        int target = door_receive_create_desc(DOOR_ALLOW_FORWARD);
        ATF_REQUIRE(target >= 0);
        int once = door_send_once_create(target, 0);
        backup_watch = door_endpoint_watch(target);
        ATF_REQUIRE(once >= 0 && backup_watch >= 0);
        door_cap_array_entry_t in = {target, DOOR_CAP_MOVE_RECEIVE}, out;
        uint_t count;
        array = door_cap_array_create(&in, 1);
        ATF_REQUIRE(array >= 0);
        ATF_REQUIRE(door_cap_array_unpack(array, &out, 1, &count) == 0);
        ATF_REQUIRE(count == 1);
        token = out.dca_fd;
        test_init_desc(&descriptors[0], receiver, DOOR_DESCRIPTOR);
        ATF_REQUIRE(door_send_once_send_desc(once, NULL, 0, descriptors, 1) == 0);
        close(once);
    }
    struct door_ioc_async_call_desc arg = {.diacd_call = {
        .diac_version = DOOR_ABI_VERSION, .diac_flags = DOOR_ASYNC_F_REPLY_DESC,
        .diac_call_id = 101, .diac_completion_fd = completion}};
    ATF_REQUIRE(raw_op(DOOR_SC_ASYNC_CALL_DESC, service,
        (long)(uintptr_t)&arg, 0, 0, 0) == 0);
    door_received_t request;
    ATF_REQUIRE(door_receive(service, NULL, 0, &request, 0) == 0);
    reply = request.dr_reply_fd;
    ATF_REQUIRE(reply >= 0);
    source = self ? receiver : (mode == 2 || mode == 5 || mode == 8 ? token : array);
    test_init_desc(&descriptors[0], source, DOOR_DESCRIPTOR);
    descriptors[1] = descriptors[0];
    ATF_REQUIRE_MSG(door_reply_send_fds(reply, 0, NULL, 0, descriptors,
        mode == 1 ? 2 : 1) == 0, "reply errno=%d", errno);
    close(reply);
    ready(completion);
    if (held) {
        struct door_async_completion event;
        ATF_REQUIRE(read(completion, &event, sizeof(event)) == (ssize_t)sizeof(event));
        ATF_REQUIRE(event.dac_call_id == 101 && event.dac_status == 0);
    }
    /* Construct the opaque return edge after reply admission. */
    pass_fd(pair[0], completion, mode == 1);
    close(pair[0]);
    bool completion_root = mode == 4 || mode == 5;
    bool socket_root = mode == 6;
    bool token_root = mode == 8;
    bool array_root = mode == 9;
    if (!completion_root) close(completion);
    if (!socket_root) close(receiver);
    if (token >= 0 && !token_root) close(token);
    if (array >= 0 && !array_root) close(array);
    if (completion_root || socket_root || token_root || array_root) {
        for (unsigned n = 0; n < 8; n++) {
            collect();
            ATF_REQUIRE_MSG(!dead(watch), "Collected reachable completion mode=%u", mode);
            if (backup_watch >= 0) ATF_REQUIRE(!dead(backup_watch));
        }
    }
    if (completion_root) close(completion);
    if (socket_root) close(receiver);
    if (token_root) close(token);
    if (array_root) close(array);
    wait_dead(watch);
    if (backup_watch >= 0) { wait_dead(backup_watch); close(backup_watch); }
    close(watch);
    ATF_REQUIRE(door_revoke(service) == 0);
    close(service);
}

#define CASE(name,type,mode) \
ATF_TC(name); \
ATF_TC_HEAD(name,tc) { atf_tc_set_md_var(tc,"require.user","root"); } \
ATF_TC_BODY(name,tc) { (void)tc; run(type,mode); }
CASE(dgram_self_cycle,SOCK_DGRAM,0)
CASE(dgram_duplicate_refs,SOCK_DGRAM,1)
CASE(dgram_token_cycle,SOCK_DGRAM,2)
CASE(dgram_array_cycle,SOCK_DGRAM,3)
CASE(dgram_completion_root,SOCK_DGRAM,4)
CASE(dgram_completion_protects_token,SOCK_DGRAM,5)
CASE(dgram_socket_root,SOCK_DGRAM,6)
CASE(dgram_held_notification,SOCK_DGRAM,7)
CASE(dgram_token_root,SOCK_DGRAM,8)
CASE(dgram_array_root,SOCK_DGRAM,9)
CASE(stream_self_cycle,SOCK_STREAM,0)
CASE(stream_duplicate_refs,SOCK_STREAM,1)
CASE(stream_token_cycle,SOCK_STREAM,2)
CASE(stream_array_cycle,SOCK_STREAM,3)
CASE(stream_completion_root,SOCK_STREAM,4)
CASE(stream_completion_protects_token,SOCK_STREAM,5)
CASE(stream_socket_root,SOCK_STREAM,6)
CASE(stream_held_notification,SOCK_STREAM,7)
CASE(stream_token_root,SOCK_STREAM,8)
CASE(stream_array_root,SOCK_STREAM,9)
CASE(seqpacket_self_cycle,SOCK_SEQPACKET,0)
CASE(seqpacket_duplicate_refs,SOCK_SEQPACKET,1)
CASE(seqpacket_token_cycle,SOCK_SEQPACKET,2)
CASE(seqpacket_array_cycle,SOCK_SEQPACKET,3)
CASE(seqpacket_completion_root,SOCK_SEQPACKET,4)
CASE(seqpacket_completion_protects_token,SOCK_SEQPACKET,5)
CASE(seqpacket_socket_root,SOCK_SEQPACKET,6)
CASE(seqpacket_held_notification,SOCK_SEQPACKET,7)
CASE(seqpacket_token_root,SOCK_SEQPACKET,8)
CASE(seqpacket_array_root,SOCK_SEQPACKET,9)

ATF_TP_ADD_TCS(tp)
{
    ATF_TP_ADD_TC(tp,dgram_self_cycle);
    ATF_TP_ADD_TC(tp,dgram_duplicate_refs);
    ATF_TP_ADD_TC(tp,dgram_token_cycle);
    ATF_TP_ADD_TC(tp,dgram_array_cycle);
    ATF_TP_ADD_TC(tp,dgram_completion_root);
    ATF_TP_ADD_TC(tp,dgram_completion_protects_token);
    ATF_TP_ADD_TC(tp,dgram_socket_root);
    ATF_TP_ADD_TC(tp,dgram_held_notification);
    ATF_TP_ADD_TC(tp,dgram_token_root);
    ATF_TP_ADD_TC(tp,dgram_array_root);
    ATF_TP_ADD_TC(tp,stream_self_cycle);
    ATF_TP_ADD_TC(tp,stream_duplicate_refs);
    ATF_TP_ADD_TC(tp,stream_token_cycle);
    ATF_TP_ADD_TC(tp,stream_array_cycle);
    ATF_TP_ADD_TC(tp,stream_completion_root);
    ATF_TP_ADD_TC(tp,stream_completion_protects_token);
    ATF_TP_ADD_TC(tp,stream_socket_root);
    ATF_TP_ADD_TC(tp,stream_held_notification);
    ATF_TP_ADD_TC(tp,stream_token_root);
    ATF_TP_ADD_TC(tp,stream_array_root);
    ATF_TP_ADD_TC(tp,seqpacket_self_cycle);
    ATF_TP_ADD_TC(tp,seqpacket_duplicate_refs);
    ATF_TP_ADD_TC(tp,seqpacket_token_cycle);
    ATF_TP_ADD_TC(tp,seqpacket_array_cycle);
    ATF_TP_ADD_TC(tp,seqpacket_completion_root);
    ATF_TP_ADD_TC(tp,seqpacket_completion_protects_token);
    ATF_TP_ADD_TC(tp,seqpacket_socket_root);
    ATF_TP_ADD_TC(tp,seqpacket_held_notification);
    ATF_TP_ADD_TC(tp,seqpacket_token_root);
    ATF_TP_ADD_TC(tp,seqpacket_array_root);
    return atf_no_error();
}
