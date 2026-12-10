/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <poll.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

struct fixture { int watch, token, array, rx, tx; };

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

static struct fixture
cycle(int type, bool array, bool duplicate, bool native_duplicate)
{
    struct fixture f;
    int pair[2], service, once;
    uint_t count;
    door_cap_array_entry_t out;
    alarm(30);
    service = door_receive_create_desc(DOOR_ALLOW_FORWARD);
    ATF_REQUIRE(service >= 0);
    once = door_send_once_create(service, 0);
    f.watch = door_endpoint_watch(service);
    ATF_REQUIRE(once >= 0 && f.watch >= 0);
    door_cap_array_entry_t in = {service, DOOR_CAP_MOVE_RECEIVE};
    f.array = door_cap_array_create(&in, 1);
    ATF_REQUIRE(f.array >= 0);
    ATF_REQUIRE(door_cap_array_unpack(f.array, &out, 1, &count) == 0);
    ATF_REQUIRE(count == 1);
    f.token = out.dca_fd;
    ATF_REQUIRE(socketpair(AF_UNIX, type, 0, pair) == 0);
    f.tx = pair[0];
    f.rx = pair[1];
    door_desc_t desc[2];
    memset(desc, 0, sizeof(desc));
    desc[0].d_attributes = DOOR_DESCRIPTOR;
    desc[0].d_descriptor = f.rx;
    desc[1] = desc[0];
    ATF_REQUIRE(door_send_once_send_desc(once, "q", 1, desc,
        native_duplicate ? 2 : 1) == 0);
    close(once);
    pass_fd(f.tx, array ? f.array : f.token, duplicate);
    return (f);
}

/* Keep one externally accessible capability alive, then remove it. Each pass
 * must retain the endpoint until the last root disappears. Observers alone
 * must not keep the receive escrow alive. */
static void
run(int type, bool array, bool duplicate, bool native_duplicate, int root)
{
    struct fixture f = cycle(type, array, duplicate, native_duplicate);
    if (root != 1) { close(f.rx); f.rx = -1; }
    close(f.tx);
    if (root != 2) { close(f.token); f.token = -1; }
    if (root != 3) { close(f.array); f.array = -1; }
    if (root != 0) {
        for (int n = 0; n < 8; n++) {
            collect();
            ATF_REQUIRE_MSG(!dead(f.watch), "Collected a reachable receive escrow");
        }
    }
    if (f.rx >= 0) close(f.rx);
    if (f.token >= 0) close(f.token);
    if (f.array >= 0) close(f.array);
    wait_dead(f.watch);
    close(f.watch);
}

#define CASE(name,type,array,duplicate,native_duplicate,root) \
ATF_TC(name); \
ATF_TC_HEAD(name,tc) { atf_tc_set_md_var(tc,"require.user","root"); } \
ATF_TC_BODY(name,tc) { (void)tc; run(type,array,duplicate,native_duplicate,root); }
CASE(dgram_token,SOCK_DGRAM,false,false,false,0)
CASE(dgram_array,SOCK_DGRAM,true,false,false,0)
CASE(stream_token,SOCK_STREAM,false,false,false,0)
CASE(stream_array,SOCK_STREAM,true,false,false,0)
CASE(seqpacket_token,SOCK_SEQPACKET,false,false,false,0)
CASE(seqpacket_array,SOCK_SEQPACKET,true,false,false,0)
CASE(duplicate_scm_token,SOCK_DGRAM,false,true,false,0)
CASE(duplicate_scm_array,SOCK_DGRAM,true,true,false,0)
CASE(duplicate_native_token,SOCK_DGRAM,false,false,true,0)
CASE(duplicate_native_array,SOCK_DGRAM,true,false,true,0)
CASE(duplicate_both,SOCK_DGRAM,true,true,true,0)
CASE(receiver_fd_root,SOCK_DGRAM,false,false,false,1)
CASE(stream_receiver_root,SOCK_STREAM,true,false,false,1)
CASE(seqpacket_receiver_root,SOCK_SEQPACKET,false,false,false,1)
CASE(token_fd_root,SOCK_DGRAM,false,false,false,2)
CASE(array_fd_root,SOCK_DGRAM,true,false,false,3)
CASE(independent_array_root,SOCK_DGRAM,false,false,false,3)
CASE(token_roots_array_cycle,SOCK_DGRAM,true,true,false,2)


ATF_TC(fork_token_root);
ATF_TC_HEAD(fork_token_root,tc) { atf_tc_set_md_var(tc,"require.user","root"); }
ATF_TC_BODY(fork_token_root,tc)
{
    (void)tc;
    struct fixture f = cycle(SOCK_DGRAM, false, false, false);
    int ready[2], release[2], status;
    char byte;
    ATF_REQUIRE(pipe(ready) == 0 && pipe(release) == 0);
    pid_t pid = fork();
    ATF_REQUIRE(pid >= 0);
    if (pid == 0) {
        close(ready[0]); close(release[1]);
        close(f.rx); close(f.tx); close(f.array); close(f.watch);
        byte = 'r';
        if (write(ready[1], &byte, 1) != 1 || read(release[0], &byte, 1) != 1)
            _exit(1);
        close(f.token);
        _exit(0);
    }
    close(ready[1]); close(release[0]);
    ATF_REQUIRE(read(ready[0], &byte, 1) == 1);
    close(ready[0]); close(f.rx); close(f.tx); close(f.token); close(f.array);
    for (int n = 0; n < 8; n++) { collect(); ATF_REQUIRE(!dead(f.watch)); }
    ATF_REQUIRE(write(release[1], &byte, 1) == 1);
    close(release[1]);
    ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
    ATF_REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    wait_dead(f.watch); close(f.watch);
}

ATF_TC(discard_ancillary);
ATF_TC_HEAD(discard_ancillary,tc) { atf_tc_set_md_var(tc,"require.user","root"); }
ATF_TC_BODY(discard_ancillary,tc)
{
    (void)tc;
    struct fixture f = cycle(SOCK_DGRAM, false, true, false);
    char byte;
    close(f.tx); close(f.token); close(f.array);
    collect(); ATF_REQUIRE(!dead(f.watch));
    /* No control buffer: socket receive discards the queued capabilities. */
    ATF_REQUIRE(recv(f.rx, &byte, 1, 0) == 1);
    wait_dead(f.watch);
    close(f.rx); close(f.watch);
}

ATF_TP_ADD_TCS(tp)
{
    ATF_TP_ADD_TC(tp,dgram_token); ATF_TP_ADD_TC(tp,dgram_array);
    ATF_TP_ADD_TC(tp,stream_token); ATF_TP_ADD_TC(tp,stream_array);
    ATF_TP_ADD_TC(tp,seqpacket_token); ATF_TP_ADD_TC(tp,seqpacket_array);
    ATF_TP_ADD_TC(tp,duplicate_scm_token); ATF_TP_ADD_TC(tp,duplicate_scm_array);
    ATF_TP_ADD_TC(tp,duplicate_native_token); ATF_TP_ADD_TC(tp,duplicate_native_array);
    ATF_TP_ADD_TC(tp,duplicate_both); ATF_TP_ADD_TC(tp,receiver_fd_root);
    ATF_TP_ADD_TC(tp,stream_receiver_root); ATF_TP_ADD_TC(tp,seqpacket_receiver_root);
    ATF_TP_ADD_TC(tp,token_fd_root); ATF_TP_ADD_TC(tp,array_fd_root);
    ATF_TP_ADD_TC(tp,independent_array_root); ATF_TP_ADD_TC(tp,token_roots_array_cycle);
    ATF_TP_ADD_TC(tp,fork_token_root); ATF_TP_ADD_TC(tp,discard_ancillary);
    return atf_no_error();
}
