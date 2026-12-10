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

enum { NORMAL, BAD_METADATA, HOLD, RESTRICTED, BAD_RESOURCE, BAD_VECTOR, BAD_TYPE, ZERO_VECTOR, DUPLICATE_MOVE, BAD_FLAGS };
#define MOVE_MIXED 0x100U
#define MOVE_ALL 0x200U
#define BASE_MODE(m) ((m) & 0xffU)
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
    ATF_REQUIRE(size == sizeof(m));
    memcpy(&m, data, sizeof(m));
    unsigned mode = BASE_MODE(m.mode);
    if (mode == ZERO_VECTOR) {
        ATF_REQUIRE(count == 0 || count == 3);
        if (target >= 0) {
            m.hops++;
            ATF_REQUIRE(door_forward_resources(target, (const char *)&m, sizeof(m), NULL, 0) == 0);
        } else {
            door_cred_t cred;
            ATF_REQUIRE(door_cred(&cred) == 0);
            m.caller = cred.dc_pid;
            ATF_REQUIRE(door_return((char *)&m, sizeof(m), NULL, 0) == 0);
        }
        for (unsigned i = 0; i < count; i++) close(descs[i].d_descriptor);
        return;
    }
    ATF_REQUIRE(count == 3);
    int fd = descs[0].d_descriptor;
    ATF_REQUIRE((descs[0].d_attributes & DOOR_DESCRIPTOR) != 0);
    door_forward_resource_t resources[3] = {
        { fd, DOOR_FORWARD_RESOURCE_OOL },
        { descs[1].d_descriptor, 0 },
        { descs[2].d_descriptor, DOOR_FORWARD_RESOURCE_OOL }
    };
    for (unsigned i = 0; i < 3; i++)
        if ((m.mode & MOVE_ALL) != 0 || ((m.mode & MOVE_MIXED) != 0 && i != 1))
            resources[i].dfr_flags |= DOOR_FORWARD_RESOURCE_MOVE;
    for (unsigned i = 0; i < 3; i++) {
        ATF_REQUIRE((descs[i].d_attributes & DOOR_DESCRIPTOR) != 0);
        int flags = fcntl(resources[i].dfr_fd, F_GETFD);
        ATF_REQUIRE_MSG(flags >= 0, "received index=%u fd=%d hops=%u errno=%d (%s)",
            i, resources[i].dfr_fd, m.hops, errno, strerror(errno));
        if (m.hops != 0)
            ATF_REQUIRE_MSG((flags & FD_CLOEXEC) != 0,
                "forwarded index=%u fd=%d hops=%u lacks CLOEXEC",
                i, resources[i].dfr_fd, m.hops);
    }
    if (target >= 0) {
        int rc;
        m.hops++;
        if (mode == BAD_METADATA) {
            ATF_REQUIRE(door_forward_resources(target, (const char *)1, sizeof(m), resources, 3) == -1);
            ATF_REQUIRE(errno == EFAULT && fcntl(fd, F_GETFD) >= 0);
            m.observed = EFAULT;
            m.mode = (m.mode & ~0xffU) | NORMAL;
            mode = NORMAL;
        }
        if (mode == BAD_RESOURCE || mode == BAD_VECTOR || mode == BAD_TYPE ||
            mode == DUPLICATE_MOVE || mode == BAD_FLAGS) {
            door_forward_resource_t attempted[3];
            memcpy(attempted, resources, sizeof(attempted));
            const door_forward_resource_t *ptr = attempted;
            int expected;
            if (mode == BAD_RESOURCE) { attempted[2].dfr_fd = -1; expected = EINVAL; }
            else if (mode == BAD_VECTOR) { ptr = (const void *)1; expected = EFAULT; }
            else if (mode == BAD_TYPE) { attempted[2].dfr_fd = resources[1].dfr_fd; expected = EINVAL; }
            else if (mode == DUPLICATE_MOVE) {
                attempted[2].dfr_fd = resources[0].dfr_fd;
                attempted[2].dfr_flags |= DOOR_FORWARD_RESOURCE_MOVE; expected = EINVAL;
            } else { attempted[2].dfr_flags |= 0x80000000U; expected = EINVAL; }
            ATF_REQUIRE(door_forward_resources(target, (const char *)&m, sizeof(m), ptr, 3) == -1);
            ATF_REQUIRE_MSG(errno == expected, "expected=%d errno=%d (%s)", expected, errno, strerror(errno));
            for (unsigned i = 0; i < 3; i++) ATF_REQUIRE(fcntl(resources[i].dfr_fd, F_GETFD) >= 0);
            m.observed = expected;
            m.mode = (m.mode & ~0xffU) | NORMAL;
            mode = NORMAL;
        }
        rc = door_forward_resources(target, (const char *)&m, sizeof(m), resources, 3);
        int saved = errno;
        /* Only successful admission consumes MOVE; COPY and failed attempts
         * retain every local imported FD for explicit close or retry. */
        for (unsigned i = 0; i < 3; i++) {
            if (rc == 0 && (resources[i].dfr_flags & DOOR_FORWARD_RESOURCE_MOVE) != 0)
                ATF_REQUIRE(fcntl(resources[i].dfr_fd, F_GETFD) == -1 && errno == EBADF);
            else {
                ATF_REQUIRE(fcntl(resources[i].dfr_fd, F_GETFD) >= 0);
                ATF_REQUIRE(close(resources[i].dfr_fd) == 0);
            }
        }
        if (rc == 0)
            return;
        m.error = saved;
    } else {
        door_cred_t cred;
        ATF_REQUIRE(door_cred(&cred) == 0);
        m.caller = cred.dc_pid;
        door_ool_t second;
        ATF_REQUIRE(door_ool_map(resources[2].dfr_fd, &second) == 0 && second.dol_size == SECOND_SIZE);
        for (size_t i = 0; i < second.dol_size; i++)
            ATF_REQUIRE(((const unsigned char *)second.dol_addr)[i] == 0x73);
        ATF_REQUIRE(door_ool_release(&second) == 0);
        ATF_REQUIRE(write(resources[1].dfr_fd, "V", 1) == 1);
        size_t logical;
        ATF_REQUIRE(door_ool_size(fd, &logical) == 0 && logical == m.size);
        door_ool_t view;
        if (mode == RESTRICTED) {
            ATF_REQUIRE(door_ool_map(fd, &view) == -1 && errno == ENOTCAPABLE);
            m.observed = ENOTCAPABLE;
        } else {
            ATF_REQUIRE(door_ool_map(fd, &view) == 0 && view.dol_size == m.size);
            const unsigned char *p = view.dol_addr;
            for (size_t i = 0; i < view.dol_size; i++)
                ATF_REQUIRE(p[i] == 0x73);
            if (mode == HOLD) {
                char byte = 'A';
                pthread_mutex_lock(&gate);
                ATF_REQUIRE(write(control_fd, &byte, 1) == 1);
                while (!released)
                    pthread_cond_wait(&wake, &gate);
                pthread_mutex_unlock(&gate);
                ATF_REQUIRE(p[0] == 0x73); /* Cancellation does not revoke maps. */
            }
            ATF_REQUIRE(door_ool_release(&view) == 0);
        }
        for (unsigned i = 0; i < 3; i++)
            ATF_REQUIRE(close(resources[i].dfr_fd) == 0);
    }
    int result = door_return((char *)&m, sizeof(m), NULL, 0);
    if (result < 0)
        ATF_REQUIRE(mode == HOLD && (errno == ECANCELED || errno == EBADF || errno == EINTR));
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
            ATF_REQUIRE(door_setparam(fd, DOOR_PARAM_DESC_MAX, 2) == 0);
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
/* Guards prevent an unrelated anonymous entry from being coalesced into
 * this source object; REQUIRE_COW proves the test exercised virtual COPY. */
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
static struct message
call(int service, int fd, unsigned mode, size_t size)
{
    struct message m = { .size = size, .mode = mode }, result;
    int signal[2]; ATF_REQUIRE(pipe(signal) == 0);
    int second = snapshot_cow(SECOND_SIZE);
    door_desc_t desc[3] = {
        { .d_attributes = DOOR_DESCRIPTOR, .d_descriptor = fd },
        { .d_attributes = DOOR_DESCRIPTOR, .d_descriptor = signal[1] },
        { .d_attributes = DOOR_DESCRIPTOR, .d_descriptor = second }
    };
    door_arg_t arg = { .data_ptr = (char *)&m, .data_size = sizeof(m),
        .desc_ptr = desc, .desc_num = 3, .rbuf = (char *)&result, .rsize = sizeof(result) };
    int rc = door_call(service, &arg);
    ATF_REQUIRE_MSG(rc == 0, "door_call rc=%d errno=%d (%s) mode=%u", rc,
        errno, strerror(errno), mode);
    ATF_REQUIRE_MSG(arg.data_size == sizeof(result) && arg.desc_num == 0,
        "reply size=%zu descriptors=%u mode=%u", arg.data_size, arg.desc_num, mode);
    memcpy(&result, arg.data_ptr, sizeof(result)); free(arg.desc_ptr);
    if (arg.rbuf != (char *)&result)
        ATF_REQUIRE(munmap(arg.rbuf, arg.rsize) == 0);
    ATF_REQUIRE(fcntl(fd, F_GETFD) >= 0 && fcntl(second, F_GETFD) >= 0 && fcntl(signal[1], F_GETFD) >= 0);
    if (result.error == 0 && mode != ZERO_VECTOR) {
        char byte;
        wait_ready(signal[0]);
        ATF_REQUIRE(read(signal[0], &byte, 1) == 1 && byte == 'V');
    }
    close(second); close(signal[0]); close(signal[1]);
    return (result);
}
static void
sync_case(unsigned mode, int policy, int forged)
{
    unsigned base = BASE_MODE(mode);
    alarm(30);
    struct endpoint back = start(-1, policy), relay = start(back.fd, 0), front = start(relay.fd, 0);
    size_t size = 2 * 1024 * 1024 + (forged == 2 ? 0 : 37);
    int fd;
    if (forged == 1) {
        fd = memfd_create("forged-forward-ool", MFD_CLOEXEC | MFD_ALLOW_SEALING);
        ATF_REQUIRE(fd >= 0 && ftruncate(fd, (off_t)size) == 0);
        ATF_REQUIRE(fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL) == 0);
    } else
        fd = forged == 2 ? snapshot_cow(size) : snapshot(size);
    if (base == RESTRICTED) {
        cap_rights_t rights;
        cap_rights_init(&rights, CAP_FSTAT);
        ATF_REQUIRE(cap_rights_limit(fd, &rights) == 0);
    }
    struct message m = call(front.fd, fd, mode, size);
    if (forged == 1)
        ATF_REQUIRE(m.error == EINVAL);
    else if (policy)
        ATF_REQUIRE_MSG(m.error == (policy == 1 ? ENOTSUP : ENFILE),
            "policy=%d error=%d (%s) hops=%u caller=%ld", policy,
            m.error, strerror(m.error), m.hops, (long)m.caller);
    else {
        ATF_REQUIRE_MSG(m.error == 0 && m.hops == 2 && m.caller == getpid(),
            "mode=%u error=%d (%s) hops=%u caller=%ld expected=%ld observed=%d",
            mode, m.error, strerror(m.error), m.hops, (long)m.caller,
            (long)getpid(), m.observed);
        ATF_REQUIRE(m.observed == ((base == BAD_METADATA || base == BAD_VECTOR) ? EFAULT :
            (base == RESTRICTED ? ENOTCAPABLE : (base == BAD_RESOURCE || base == BAD_TYPE || base == DUPLICATE_MOVE || base == BAD_FLAGS) ? EINVAL : 0)));
    }
    close(fd); stop(front); stop(relay); stop(back);
}
struct completed { unsigned calls; int status; struct message message; };
static void
complete(uint64_t id, int status, const void *data, size_t size,
    door_desc_t *fds, uint_t count, void *cookie)
{
    (void)fds;
    struct completed *c = cookie;
    ATF_REQUIRE(id != 0 && ++c->calls == 1 && count == 0);
    c->status = status;
    if (status == 0) {
        ATF_REQUIRE(size == sizeof(c->message));
        memcpy(&c->message, data, size);
    }
}
static void
async_case(int cancel, bool cow, unsigned flags)
{
    alarm(30);
    struct endpoint back = start(-1, 0), relay = start(back.fd, 0), front = start(relay.fd, 0);
    door_async_t *ctx;
    ATF_REQUIRE(door_async_open_poll(front.fd, 1, &ctx) == 0);
    size_t size = 2 * 1024 * 1024 + (cow ? 0 : 37);
    int fd = cow ? snapshot_cow(size) : snapshot(size);
    struct message m = { .size = size, .mode = (cancel ? HOLD : NORMAL) | flags };
    int signal[2]; ATF_REQUIRE(pipe(signal) == 0);
    int second = snapshot_cow(SECOND_SIZE);
    door_desc_t desc[3] = {
        { .d_attributes = DOOR_DESCRIPTOR | DOOR_RELEASE, .d_descriptor = fd },
        { .d_attributes = DOOR_DESCRIPTOR | DOOR_RELEASE, .d_descriptor = signal[1] },
        { .d_attributes = DOOR_DESCRIPTOR, .d_descriptor = second }
    };
    struct completed c = {0}; uint64_t id;
    ATF_REQUIRE(door_async_submit_fds(ctx, &m, sizeof(m), desc, 3, complete, &c, &id) == 0);
    ATF_REQUIRE(fcntl(fd, F_GETFD) == -1 && errno == EBADF);
    ATF_REQUIRE(fcntl(signal[1], F_GETFD) == -1 && errno == EBADF);
    ATF_REQUIRE(close(second) == 0);
    if (cancel) {
        char ready;
        wait_ready(back.control);
        ATF_REQUIRE(read(back.control, &ready, 1) == 1 && ready == 'A');
        ATF_REQUIRE(door_async_cancel(ctx, id) == 0);
    }
    while (c.calls == 0) {
        int dispatched = door_async_dispatch(ctx, 1);
        ATF_REQUIRE_MSG(dispatched >= 0, "dispatch=%d errno=%d (%s)",
            dispatched, errno, strerror(errno));
        if (c.calls == 0) wait_ready(door_async_poll_fd(ctx));
    }
    ATF_REQUIRE_MSG(c.status == (cancel ? ECANCELED : 0),
        "cancel=%d completion status=%d (%s)", cancel, c.status, strerror(c.status));
    if (!cancel)
        ATF_REQUIRE_MSG(c.message.error == 0 && c.message.hops == 2 && c.message.caller == getpid(),
            "async error=%d (%s) hops=%u caller=%ld expected=%ld",
            c.message.error, strerror(c.message.error), c.message.hops,
            (long)c.message.caller, (long)getpid());
    else {
        char release = 'R'; ATF_REQUIRE(write(back.control, &release, 1) == 1);
    }
    char byte;
    wait_ready(signal[0]);
    ATF_REQUIRE(read(signal[0], &byte, 1) == 1 && byte == 'V');
    close(signal[0]);
    ATF_REQUIRE(door_async_close(ctx) == 0);
    stop(front); stop(relay); stop(back);
}
#define CASE(name, action) ATF_TC_WITHOUT_HEAD(name); \
ATF_TC_BODY(name, tc) { (void)tc; action; }
CASE(sync_chain, sync_case(NORMAL, 0, 0))
CASE(zero_vector, sync_case(ZERO_VECTOR, 0, 0))
CASE(sync_cow_chain, sync_case(NORMAL, 0, 2))
CASE(async_cow_chain, async_case(0, true, 0))
CASE(cancel_cow_chain, async_case(1, true, 0))
CASE(async_chain, async_case(0, false, 0))
CASE(cancel_chain, async_case(1, false, 0))
CASE(fault_preserves_callback, sync_case(BAD_METADATA, 0, 0))
CASE(partial_capture_retry, sync_case(BAD_RESOURCE, 0, 0))
CASE(vector_fault_retry, sync_case(BAD_VECTOR, 0, 0))
CASE(typed_object_retry, sync_case(BAD_TYPE, 0, 0))
CASE(forged_sealed_rejected, sync_case(NORMAL, 0, 1))
CASE(receiver_limits_preserve_callback, sync_case(NORMAL, 1, 0); sync_case(NORMAL, 2, 0))
CASE(capsicum_rights_preserved, sync_case(RESTRICTED, 0, 0))
CASE(move_sync_mixed, sync_case(NORMAL | MOVE_MIXED, 0, 0))
CASE(move_sync_all, sync_case(NORMAL | MOVE_ALL, 0, 0))
CASE(move_cow_chain, sync_case(NORMAL | MOVE_ALL, 0, 2))
CASE(move_async_mixed, async_case(0, false, MOVE_MIXED))
CASE(move_async_all, async_case(0, false, MOVE_ALL))
CASE(move_cancel_chain, async_case(1, false, MOVE_ALL))
CASE(move_cancel_cow_chain, async_case(1, true, MOVE_MIXED))
CASE(move_metadata_retry, sync_case(BAD_METADATA | MOVE_ALL, 0, 0))
CASE(move_partial_capture_retry, sync_case(BAD_RESOURCE | MOVE_ALL, 0, 0))
CASE(move_vector_retry, sync_case(BAD_VECTOR | MOVE_ALL, 0, 0))
CASE(move_typed_retry, sync_case(BAD_TYPE | MOVE_ALL, 0, 0))
CASE(move_duplicate_retry, sync_case(DUPLICATE_MOVE | MOVE_ALL, 0, 0))
CASE(move_bad_flags_retry, sync_case(BAD_FLAGS | MOVE_ALL, 0, 0))
CASE(move_limits_preserve_sources, sync_case(NORMAL | MOVE_ALL, 1, 0); sync_case(NORMAL | MOVE_ALL, 2, 0))
CASE(move_forged_preserves_sources, sync_case(NORMAL | MOVE_ALL, 0, 1))
CASE(move_capsicum_preserved, sync_case(RESTRICTED | MOVE_ALL, 0, 0))
ATF_TC_WITHOUT_HEAD(raw_validation);
ATF_TC_BODY(raw_validation, tc)
{
    (void)tc;
    alarm(30);
    struct endpoint e = start(-1, 0);
    struct door_ioc_forward_resources a = {
        .difr_forward = { .dif_version = DOOR_ABI_VERSION, .dif_call_id = 1,
            .dif_target_fd = e.fd }
    };
    a.difr_reserved = 1;
    ATF_REQUIRE(raw_op(DOOR_SC_FORWARD_RESOURCES, (long)(uintptr_t)&a, 0, 0, 0, 0) == -1 && errno == EINVAL);
    a.difr_reserved = 0;
    a.difr_forward.dif_flags = DOOR_FORWARD_F_OOL;
    ATF_REQUIRE(raw_op(DOOR_SC_FORWARD_RESOURCES, (long)(uintptr_t)&a, 0, 0, 0, 0) == -1 && errno == EINVAL);
    a.difr_forward.dif_flags = 0;
    a.difr_count = DOOR_RECEIVE_MAX_DESC + 1;
    ATF_REQUIRE(raw_op(DOOR_SC_FORWARD_RESOURCES, (long)(uintptr_t)&a, 0, 0, 0, 0) == -1 && errno == E2BIG);
    a.difr_count = 0;
    ATF_REQUIRE(raw_op(DOOR_SC_FORWARD_RESOURCES, (long)(uintptr_t)&a, 0, 0, 0, 0) == -1 && errno == EPERM);
    ATF_REQUIRE(door_forward_resources(-1, NULL, 0, NULL, 0) == -1 && errno == EINVAL);
    stop(e);
}
ATF_TP_ADD_TCS(tp)
{
    ATF_TP_ADD_TC(tp, sync_chain);
    ATF_TP_ADD_TC(tp, zero_vector);
    ATF_TP_ADD_TC(tp, sync_cow_chain);
    ATF_TP_ADD_TC(tp, async_cow_chain);
    ATF_TP_ADD_TC(tp, cancel_cow_chain);
    ATF_TP_ADD_TC(tp, async_chain);
    ATF_TP_ADD_TC(tp, cancel_chain);
    ATF_TP_ADD_TC(tp, fault_preserves_callback);
    ATF_TP_ADD_TC(tp, partial_capture_retry);
    ATF_TP_ADD_TC(tp, vector_fault_retry);
    ATF_TP_ADD_TC(tp, typed_object_retry);
    ATF_TP_ADD_TC(tp, forged_sealed_rejected);
    ATF_TP_ADD_TC(tp, receiver_limits_preserve_callback);
    ATF_TP_ADD_TC(tp, capsicum_rights_preserved);
    ATF_TP_ADD_TC(tp, raw_validation);
    ATF_TP_ADD_TC(tp, move_sync_mixed);
    ATF_TP_ADD_TC(tp, move_sync_all);
    ATF_TP_ADD_TC(tp, move_cow_chain);
    ATF_TP_ADD_TC(tp, move_async_mixed);
    ATF_TP_ADD_TC(tp, move_async_all);
    ATF_TP_ADD_TC(tp, move_cancel_chain);
    ATF_TP_ADD_TC(tp, move_cancel_cow_chain);
    ATF_TP_ADD_TC(tp, move_metadata_retry);
    ATF_TP_ADD_TC(tp, move_partial_capture_retry);
    ATF_TP_ADD_TC(tp, move_vector_retry);
    ATF_TP_ADD_TC(tp, move_typed_retry);
    ATF_TP_ADD_TC(tp, move_duplicate_retry);
    ATF_TP_ADD_TC(tp, move_bad_flags_retry);
    ATF_TP_ADD_TC(tp, move_limits_preserve_sources);
    ATF_TP_ADD_TC(tp, move_forged_preserves_sources);
    ATF_TP_ADD_TC(tp, move_capsicum_preserved);
    return (atf_no_error());
}
