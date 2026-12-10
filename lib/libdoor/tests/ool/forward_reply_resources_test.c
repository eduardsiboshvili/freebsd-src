/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include "door_raw.h"
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/capsicum.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

enum { NORMAL, ALL_COPY, ALL_MOVE, HOLD, RESTRICTED, BAD_DATA, BAD_FD,
    ROOT_LIMIT, CAPACITY, COPYOUT, OWNER_EXIT, CLOSE_COMPLETION };
#define FIRST_SIZE (2U * 1024U * 1024U + 37U)
#define SECOND_SIZE (256U * 1024U)
struct message { uint64_t size; uint32_t hops, mode; int error, observed; pid_t caller; };
struct endpoint { int fd, control; pid_t pid; };
static int target = -1, control_fd;
static pthread_mutex_t gate = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t wake = PTHREAD_COND_INITIALIZER;
static int released;
static void
wait_ready(int fd)
{
    struct pollfd p = { .fd = fd, .events = POLLIN };
    int n;
    do { n = poll(&p, 1, 10000); } while (n < 0 && errno == EINTR);
    ATF_REQUIRE_MSG(n == 1 && (p.revents & (POLLIN | POLLHUP)) != 0,
        "poll fd=%d result=%d revents=%#x errno=%d (%s)",
        fd, n, (unsigned)p.revents, errno, strerror(errno));
}
static int
pass_fd(int sock, int fd)
{
    union { struct cmsghdr alignment; char bytes[CMSG_SPACE(sizeof(int))]; } control;
    char byte = 'F';
    struct iovec iov = { .iov_base = &byte, .iov_len = 1 };
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg)); memset(&control, 0, sizeof(control));
    msg.msg_iov = &iov; msg.msg_iovlen = 1;
    msg.msg_control = control.bytes; msg.msg_controllen = sizeof(control.bytes);
    if (fd >= 0) {
        struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
        c->cmsg_level = SOL_SOCKET; c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(sizeof(fd)); memcpy(CMSG_DATA(c), &fd, sizeof(fd));
        ATF_REQUIRE(sendmsg(sock, &msg, 0) == 1);
        return (fd);
    }
    wait_ready(sock);
    ATF_REQUIRE(recvmsg(sock, &msg, 0) == 1 && (msg.msg_flags & MSG_CTRUNC) == 0);
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    ATF_REQUIRE(c != NULL && c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS);
    ATF_REQUIRE(c->cmsg_len == CMSG_LEN(sizeof(fd)));
    memcpy(&fd, CMSG_DATA(c), sizeof(fd));
    return (fd);
}
static void
procedure(void *cookie, char *data, size_t size, door_desc_t *descs, uint_t count)
{
    (void)cookie;
    struct message m;
    ATF_REQUIRE(size == sizeof(m) && count == 3);
    memcpy(&m, data, sizeof(m));
    door_forward_resource_t resources[3];
    for (unsigned i = 0; i < 3; i++)
        resources[i] = (door_forward_resource_t){ descs[i].d_descriptor,
            i == 1 ? 0 : DOOR_FORWARD_RESOURCE_OOL };
    if (target >= 0) {
        m.hops++;
        ATF_REQUIRE_MSG(door_forward_resources(target, (const char *)&m, sizeof(m),
            resources, 3) == 0, "forward errno=%d (%s)", errno, strerror(errno));
        for (unsigned i = 0; i < count; i++) close(resources[i].dfr_fd);
        return;
    }
    door_cred_t cred;
    ATF_REQUIRE(door_cred(&cred) == 0);
    m.caller = cred.dc_pid;
    ATF_REQUIRE(m.hops == 2);
    for (unsigned i = 0; i < 3; i += 2) {
        door_ool_t view;
        if (m.mode == RESTRICTED && i == 0) {
            ATF_REQUIRE(door_ool_map(resources[i].dfr_fd, &view) == -1 && errno == ENOTCAPABLE);
        } else {
            ATF_REQUIRE(door_ool_map(resources[i].dfr_fd, &view) == 0);
            ATF_REQUIRE(view.dol_size == (i == 0 ? FIRST_SIZE : SECOND_SIZE));
            for (size_t j = 0; j < view.dol_size; j++)
                ATF_REQUIRE(((const unsigned char *)view.dol_addr)[j] == 0x73);
            ATF_REQUIRE(door_ool_release(&view) == 0);
        }
    }
    if (m.mode == HOLD || m.mode == OWNER_EXIT) {
        pthread_mutex_lock(&gate);
        ATF_REQUIRE(write(control_fd, "A", 1) == 1);
        while (!released) pthread_cond_wait(&wake, &gate);
        pthread_mutex_unlock(&gate);
    }
    ATF_REQUIRE(write(resources[1].dfr_fd, "R", 1) == 1);
    door_desc_t reply[4];
    unsigned reply_count = m.mode == ROOT_LIMIT ? 4 : 3;
    int extra = -1;
    for (unsigned i = 0; i < 3; i++) {
        bool move = m.mode == ALL_MOVE || (m.mode != ALL_COPY && i != 1);
        reply[i] = (door_desc_t){ .d_attributes = DOOR_DESCRIPTOR | (move ? DOOR_RELEASE : 0),
            .d_descriptor = resources[i].dfr_fd };
    }
    if (m.mode == ROOT_LIMIT) {
        extra = dup(resources[1].dfr_fd); ATF_REQUIRE(extra >= 0);
        reply[3] = (door_desc_t){ .d_attributes = DOOR_DESCRIPTOR, .d_descriptor = extra };
    }
    int original = reply[2].d_descriptor;
    if (m.mode == BAD_FD) reply[2].d_descriptor = 1000000;
    char *payload = m.mode == BAD_DATA ? (char *)1 : (char *)&m;
    int rc = door_return(payload, sizeof(m), reply, reply_count);
    ATF_REQUIRE_MSG(rc == 0,
        "RETURN mode=%u rc=%d errno=%d (%s)", m.mode, rc, errno, strerror(errno));
    bool accepted = m.mode != HOLD && m.mode != BAD_DATA && m.mode != BAD_FD &&
        m.mode != ROOT_LIMIT;
    for (unsigned i = 0; i < 3; i++) {
        int fd = i == 2 ? original : resources[i].dfr_fd;
        bool moved = (reply[i].d_attributes & DOOR_RELEASE) != 0;
        if (accepted && moved)
            ATF_REQUIRE(fcntl(fd, F_GETFD) == -1 && errno == EBADF);
        else {
            ATF_REQUIRE(fcntl(fd, F_GETFD) >= 0);
            close(fd);
        }
    }
    if (extra >= 0) close(extra);
    ATF_REQUIRE(write(control_fd, "D", 1) == 1);
}
static struct endpoint
start(int next, int policy)
{
    int sockets[2];
    ATF_REQUIRE(socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sockets) == 0);
    pid_t pid = fork(); ATF_REQUIRE(pid >= 0);
    if (pid == 0) {
        close(sockets[0]); control_fd = sockets[1]; target = next;
        uint_t flags = DOOR_ALLOW_FORWARD | (policy == 1 ? DOOR_REFUSE_DESC : 0);
        int fd = door_create(procedure, NULL, flags);
        ATF_REQUIRE(fd >= 0);
        if (policy == 2)
            ATF_REQUIRE(door_setparam(fd, DOOR_PARAM_DESC_MAX, 3) == 0);
        (void)pass_fd(control_fd, fd);
        char command;
        while (read(control_fd, &command, 1) == 1 && command != 'Q') {
            ATF_REQUIRE(command == 'R');
            pthread_mutex_lock(&gate); released = 1;
            pthread_cond_broadcast(&wake); pthread_mutex_unlock(&gate);
        }
        pthread_mutex_lock(&gate); released = 1;
        pthread_cond_broadcast(&wake); pthread_mutex_unlock(&gate);
        ATF_REQUIRE(door_revoke(fd) == 0); close(fd); close(control_fd);
        _exit(0);
    }
    close(sockets[1]);
    return ((struct endpoint){ .fd = pass_fd(sockets[0], -1),
        .control = sockets[0], .pid = pid });
}
static void
stop(struct endpoint e)
{
    char q = 'Q'; int status;
    ATF_REQUIRE(write(e.control, &q, 1) == 1);
    close(e.control); close(e.fd);
    ATF_REQUIRE(waitpid(e.pid, &status, 0) == e.pid);
    ATF_REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}
static int
snapshot(size_t size)
{
    unsigned char *source = malloc(size); ATF_REQUIRE(source != NULL);
    memset(source, 0x73, size);
    int fd = door_ool_create(source, size);
    ATF_REQUIRE(fd >= 0);
    memset(source, 0x19, size); free(source);
    return (fd);
}
static int
snapshot_cow(size_t size)
{
    size_t page = (size_t)getpagesize();
    unsigned char *base = mmap(NULL, size + 2 * page, PROT_NONE,
        MAP_PRIVATE | MAP_ANON, -1, 0);
    ATF_REQUIRE(base != MAP_FAILED);
    unsigned char *source = base + page;
    /* Use a separate anonymous object. mprotect would leave the guard
     * entries holding references to the original reservation's object. */
    ATF_REQUIRE(mmap(source, size, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0) == source);
    memset(source, 0x73, size);
    int fd = door_ool_create_flags(source, size, DOOR_OOL_CREATE_REQUIRE_COW);
    ATF_REQUIRE_MSG(fd >= 0, "COW snapshot errno=%d (%s)", errno, strerror(errno));
    memset(source, 0x19, size);
    ATF_REQUIRE(munmap(base, size + 2 * page) == 0);
    return (fd);
}
struct completed { unsigned calls, count; int status; struct message message; int fds[3]; };
static void
complete(uint64_t id, int status, const void *data, size_t size,
    door_desc_t *fds, uint_t count, void *cookie)
{
    struct completed *c = cookie;
    ATF_REQUIRE(id != 0 && ++c->calls == 1 && count <= 3);
    c->status = status; c->count = count;
    if (status == 0) {
        ATF_REQUIRE(size == sizeof(c->message)); memcpy(&c->message, data, size);
    }
    for (unsigned i = 0; i < count; i++) c->fds[i] = fds[i].d_descriptor;
}
static void
signal_read(int fd, char expected)
{
    char byte; wait_ready(fd);
    ATF_REQUIRE(read(fd, &byte, 1) == 1 && byte == expected);
}
static void
verify(struct completed *c, unsigned mode)
{
    ATF_REQUIRE(c->status == 0 && c->count == 3 && c->message.hops == 2 && c->message.caller == getpid());
    for (unsigned i = 0; i < 3; i++) {
        int flags = fcntl(c->fds[i], F_GETFD);
        ATF_REQUIRE(flags >= 0 && (flags & FD_CLOEXEC) != 0);
        if (i != 1) {
            size_t bytes;
            ATF_REQUIRE(door_ool_size(c->fds[i], &bytes) == 0 && bytes == (i == 0 ? FIRST_SIZE : SECOND_SIZE));
            door_ool_t view;
            if (mode == RESTRICTED && i == 0)
                ATF_REQUIRE(door_ool_map(c->fds[i], &view) == -1 && errno == ENOTCAPABLE);
            else {
                ATF_REQUIRE(door_ool_map(c->fds[i], &view) == 0);
                ATF_REQUIRE(((const unsigned char *)view.dol_addr)[bytes - 1] == 0x73);
                ATF_REQUIRE(door_ool_release(&view) == 0);
            }
        }
        close(c->fds[i]);
    }
}
static void
exercise(unsigned mode, bool async)
{
    alarm(40);
    struct endpoint back = start(-1, 0), relay = start(back.fd, 0), front = start(relay.fd, mode == ROOT_LIMIT ? 2 : 0);
    int pipefd[2]; ATF_REQUIRE(pipe(pipefd) == 0);
    int first = snapshot(FIRST_SIZE), second = snapshot_cow(SECOND_SIZE);
    if (mode == RESTRICTED) {
        cap_rights_t rights; cap_rights_init(&rights, CAP_FSTAT);
        ATF_REQUIRE(cap_rights_limit(first, &rights) == 0);
    }
    struct message m = { .size = FIRST_SIZE, .mode = mode };
    door_desc_t request[3] = {
        { .d_attributes = DOOR_DESCRIPTOR, .d_descriptor = first },
        { .d_attributes = DOOR_DESCRIPTOR, .d_descriptor = pipefd[1] },
        { .d_attributes = DOOR_DESCRIPTOR, .d_descriptor = second }
    };
    struct completed c = {0};
    int expected = mode == HOLD ? ECANCELED : mode == BAD_DATA ? EFAULT :
        mode == BAD_FD ? EBADF : mode == ROOT_LIMIT ? EMSGSIZE : 0;
    if (async) {
        door_async_t *ctx; uint64_t id;
        ATF_REQUIRE(door_async_open_poll(front.fd, 1, &ctx) == 0);
        ATF_REQUIRE(door_async_submit_fds(ctx, &m, sizeof(m), request, 3, complete, &c, &id) == 0);
        close(first); close(second); close(pipefd[1]);
        bool owners_stopped = false;
        if (mode == HOLD || mode == OWNER_EXIT) {
            signal_read(back.control, 'A');
            if (mode == HOLD) ATF_REQUIRE(door_async_cancel(ctx, id) == 0);
            else { stop(front); stop(relay); owners_stopped = true; }
            ATF_REQUIRE(write(back.control, "R", 1) == 1);
        }
        signal_read(back.control, 'D'); /* MOVE completed before any client dispatch. */
        if (mode == CAPACITY || mode == COPYOUT) {
            struct door_kdesc imported[3];
            struct door_ioc_async_recv_desc r = { .diard_version = DOOR_ABI_VERSION,
                .diard_call_id = id, .diard_completion_fd = door_async_poll_fd(ctx),
                .diard_desc_ptr = mode == COPYOUT ? 1 : (uintptr_t)imported,
                .diard_capacity = mode == CAPACITY ? 1 : 3 };
            ATF_REQUIRE(raw_op(DOOR_SC_ASYNC_RECV_DESC, front.fd, (long)(uintptr_t)&r, 0, 0, 0) == -1);
            ATF_REQUIRE(errno == (mode == CAPACITY ? EMSGSIZE : EFAULT));
        }
        if (mode == CLOSE_COMPLETION) {
            ATF_REQUIRE(door_async_close(ctx) == 0);
        } else {
            if (mode == OWNER_EXIT) { stop(back); back.pid = -1; }
            while (!c.calls) {
                int n = door_async_dispatch(ctx, 1);
                ATF_REQUIRE_MSG(n >= 0, "dispatch=%d errno=%d (%s)", n, errno, strerror(errno));
                if (!c.calls) wait_ready(door_async_poll_fd(ctx));
            }
            ATF_REQUIRE_MSG(c.status == expected, "mode=%u status=%d expected=%d", mode, c.status, expected);
            if (!expected) verify(&c, mode); else ATF_REQUIRE(c.count == 0);
            ATF_REQUIRE(door_async_close(ctx) == 0);
        }
        if (!owners_stopped) { stop(front); stop(relay); }
    } else {
        struct message result;
        door_arg_t a = { .data_ptr = (char *)&m, .data_size = sizeof(m),
            .desc_ptr = request, .desc_num = 3, .rbuf = (char *)&result, .rsize = sizeof(result) };
        int rc = door_call(front.fd, &a), error = errno;
        ATF_REQUIRE_MSG(rc == (expected ? -1 : 0), "CALL mode=%u rc=%d errno=%d (%s)", mode, rc, error, strerror(error));
        if (expected) ATF_REQUIRE(error == expected);
        else {
            ATF_REQUIRE(a.data_size == sizeof(result) && a.desc_num == 3);
            c.count = 3; memcpy(&c.message, a.data_ptr, sizeof(result));
            for (unsigned i = 0; i < 3; i++) c.fds[i] = a.desc_ptr[i].d_descriptor;
            verify(&c, mode); free(a.desc_ptr);
            if (a.rbuf != (char *)&result) ATF_REQUIRE(munmap(a.rbuf, a.rsize) == 0);
        }
        signal_read(back.control, 'D');
        close(first); close(second); close(pipefd[1]);
        stop(front); stop(relay);
    }
    signal_read(pipefd[0], 'R'); close(pipefd[0]);
    if (back.pid > 0) stop(back);
}
#define CASE(name, mode, async) ATF_TC_WITHOUT_HEAD(name); \
ATF_TC_BODY(name, tc) { (void)tc; exercise(mode, async); }
CASE(sync_copy_move, NORMAL, false)
CASE(sync_all_copy, ALL_COPY, false)
CASE(sync_all_move, ALL_MOVE, false)
CASE(sync_restricted_rights, RESTRICTED, false)
CASE(async_copy_move, NORMAL, true)
CASE(async_capacity_retry, CAPACITY, true)
CASE(async_copyout_retry, COPYOUT, true)
CASE(cancel_preserves_sources, HOLD, true)
CASE(data_fault_preserves_sources, BAD_DATA, false)
CASE(bad_fd_preserves_sources, BAD_FD, false)
CASE(original_reply_limit, ROOT_LIMIT, false)
CASE(relay_and_backend_exit, OWNER_EXIT, true)
CASE(completion_close_discards_bundle, CLOSE_COMPLETION, true)
ATF_TP_ADD_TCS(tp)
{
    ATF_TP_ADD_TC(tp, sync_copy_move);
    ATF_TP_ADD_TC(tp, sync_all_copy);
    ATF_TP_ADD_TC(tp, sync_all_move);
    ATF_TP_ADD_TC(tp, sync_restricted_rights);
    ATF_TP_ADD_TC(tp, async_copy_move);
    ATF_TP_ADD_TC(tp, async_capacity_retry);
    ATF_TP_ADD_TC(tp, async_copyout_retry);
    ATF_TP_ADD_TC(tp, cancel_preserves_sources);
    ATF_TP_ADD_TC(tp, data_fault_preserves_sources);
    ATF_TP_ADD_TC(tp, bad_fd_preserves_sources);
    ATF_TP_ADD_TC(tp, original_reply_limit);
    ATF_TP_ADD_TC(tp, relay_and_backend_exit);
    ATF_TP_ADD_TC(tp, completion_close_discards_bundle);
    return (atf_no_error());
}
