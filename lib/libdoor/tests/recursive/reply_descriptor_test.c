/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include "door_raw.h"
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct completion {
    unsigned calls, count;
    int status, fds[2];
};
static void
completed(uint64_t id, int status, const void *data, size_t size,
    door_desc_t *fds, uint_t count, void *cookie)
{
    struct completion *c = cookie;
    ATF_REQUIRE(id != 0 && ++c->calls == 1 && count <= 2);
    c->status = status;
    c->count = count;
    if (status == 0)
        ATF_REQUIRE(size == 2 && memcmp(data, "ok", 2) == 0);
    for (unsigned i = 0; i < count; i++) {
        c->fds[i] = fds[i].d_descriptor;
        ATF_REQUIRE((fcntl(c->fds[i], F_GETFD) & FD_CLOEXEC) != 0);
    }
}
static void
completed_data(uint64_t id, int status, const void *data, size_t size, void *cookie)
{
    completed(id, status, data, size, NULL, 0, cookie);
}
static void
collect(door_async_t *ctx, struct completion *c)
{
    struct pollfd event = { .fd = door_async_poll_fd(ctx), .events = POLLIN };
    while (c->calls == 0) {
        ATF_REQUIRE(door_async_dispatch(ctx, 4) >= 0);
        if (c->calls == 0)
            ATF_REQUIRE(poll(&event, 1, 5000) > 0);
    }
}
static int
receive_cap(int service)
{
    door_received_t r;
    char data[8];
    struct pollfd event = { .fd = service, .events = POLLIN };
    while (door_receive(service, data, sizeof(data), &r, DOOR_RECEIVE_NONBLOCK) < 0) {
        ATF_REQUIRE(errno == EAGAIN || errno == EINTR);
        ATF_REQUIRE(poll(&event, 1, 5000) > 0);
    }
    return (r.dr_reply_fd);
}
static void
exercise(unsigned mode)
{
    struct completion c = {0};
    door_async_t *ctx;
    door_desc_t fds[2];
    uint64_t id;
    int service, cap, copied, moved, alias;

    alarm(20);
    service = door_receive_create_desc(0);
    ATF_REQUIRE(service >= 0);
    ATF_REQUIRE(door_async_open_poll(service, 4, &ctx) == 0);
    if (mode == 4)
        ATF_REQUIRE(door_async_submit(ctx, "q", 1, completed_data, &c, &id) == 0);
    else
        ATF_REQUIRE(door_async_submit_desc(ctx, "q", 1, completed, &c, &id) == 0);
    cap = receive_cap(service);
    copied = open("/dev/null", O_RDONLY | O_CLOEXEC);
    moved = dup(copied);
    ATF_REQUIRE(copied >= 0 && moved >= 0);
    fds[0] = (door_desc_t){ .d_attributes = DOOR_DESCRIPTOR, .d_descriptor = copied };
    fds[1] = (door_desc_t){ .d_attributes = DOOR_DESCRIPTOR | DOOR_RELEASE,
        .d_descriptor = moved };
    if (mode == 1) {
        ATF_REQUIRE(door_reply_send_fds(cap, 0, (void *)1, 2, fds, 2) == -1);
        ATF_REQUIRE(errno == EFAULT && fcntl(moved, F_GETFD) >= 0);
    }
    if (mode == 2) {
        int save = fds[0].d_descriptor;
        fds[0].d_descriptor = 1000000;
        ATF_REQUIRE(door_reply_send_fds(cap, 0, "ok", 2, fds, 2) == -1);
        ATF_REQUIRE(errno == EBADF && fcntl(moved, F_GETFD) >= 0);
        fds[0].d_descriptor = save;
    }
    if (mode == 3) {
        ATF_REQUIRE(door_async_cancel(ctx, id) == 0);
        ATF_REQUIRE(door_reply_send_fds(cap, 0, "ok", 2, fds, 2) == -1);
        ATF_REQUIRE(errno == EALREADY && fcntl(moved, F_GETFD) >= 0);
    } else if (mode == 4) {
        ATF_REQUIRE(door_reply_send_fds(cap, 0, "ok", 2, fds, 2) == -1);
        ATF_REQUIRE(errno == ENOTSUP && fcntl(moved, F_GETFD) >= 0);
        ATF_REQUIRE(door_reply_send(cap, 0, "ok", 2) == 0);
    } else if (mode == 5) {
        ATF_REQUIRE(door_async_close(ctx) == 0);
        ctx = NULL;
        /* The lost completion does not undo an admitted MOVE. */
        ATF_REQUIRE(door_reply_send_fds(cap, 0, "ok", 2, fds, 2) == 0);
        ATF_REQUIRE(fcntl(moved, F_GETFD) == -1 && errno == EBADF);
    } else {
        if (mode == 6)
            ATF_REQUIRE(door_revoke(service) == 0);
        alias = dup(cap);
        ATF_REQUIRE(alias >= 0);
        ATF_REQUIRE(door_reply_send_fds(cap, 0, "ok", 2, fds, 2) == 0);
        /* No client dispatch yet: send must not wait for collection. */
        ATF_REQUIRE(fcntl(moved, F_GETFD) == -1 && errno == EBADF);
        ATF_REQUIRE(fcntl(copied, F_GETFD) >= 0);
        if (mode == 7 || mode == 8) {
            struct door_kdesc received[2];
            struct door_ioc_async_recv_desc r = {
                .diard_version = DOOR_ABI_VERSION,
                .diard_capacity = mode == 7 ? 1 : 2,
                .diard_call_id = id,
                .diard_desc_ptr = mode == 7 ? (uintptr_t)received : 1,
                .diard_completion_fd = door_async_poll_fd(ctx)
            };
            ATF_REQUIRE(r.diard_completion_fd >= 0);
            int result = (int)raw_op(DOOR_SC_ASYNC_RECV_DESC, service,
                (long)(uintptr_t)&r, 0, 0, 0);
            int error = errno;
            int expected = mode == 7 ? EMSGSIZE : EFAULT;
            ATF_REQUIRE_MSG(result == -1 && error == expected,
                "descriptor receive: result=%d errno=%d (%s), expected %d (%s)",
                result, error, strerror(error), expected, strerror(expected));
            /* The retained bundle must still be collectable by libdoor. */
        }
        ATF_REQUIRE(door_reply_send_fds(alias, 0, NULL, 0, NULL, 0) == -1);
        ATF_REQUIRE(errno == EALREADY);
        close(alias);
    }
    if (ctx != NULL) {
        collect(ctx, &c);
        ATF_REQUIRE_EQ(c.status, mode == 3 ? ECANCELED : 0);
        ATF_REQUIRE_EQ(c.count, mode == 3 || mode == 4 ? 0 : 2);
        for (unsigned i = 0; i < c.count; i++) {
            char byte;
            ATF_REQUIRE(read(c.fds[i], &byte, 1) == 0);
            close(c.fds[i]);
        }
        ATF_REQUIRE(door_async_close(ctx) == 0);
    }
    if (mode == 3 || mode == 4)
        close(moved);
    close(copied);
    close(cap);
    if (mode != 6)
        ATF_REQUIRE(door_revoke(service) == 0);
    close(service);
}
#define CASE(name, mode) \
ATF_TC_WITHOUT_HEAD(name); \
ATF_TC_BODY(name, tc) { (void)tc; exercise(mode); }
CASE(async_copy_move, 0)
CASE(data_fault_preserves_right, 1)
CASE(bad_fd_preserves_right, 2)
CASE(cancel_preserves_source, 3)
CASE(data_only_rejects_fds, 4)
CASE(completion_close_discards_bundle, 5)
CASE(revoke_preserves_detached_reply, 6)
CASE(capacity_retry, 7)
CASE(copyout_retry, 8)

struct sync_client { int fd, result; door_arg_t arg; char data[8]; };
static void *
sync_call(void *cookie)
{
    struct sync_client *c = cookie;
    char request[] = "q";

    c->arg = (door_arg_t){ .data_ptr = request, .data_size = 1,
        .rbuf = c->data, .rsize = sizeof(c->data) };
    c->result = door_call(c->fd, &c->arg);
    return (NULL);
}
ATF_TC_WITHOUT_HEAD(sync_copy_move);
ATF_TC_BODY(sync_copy_move, tc)
{
    (void)tc;
    alarm(20);
    struct sync_client c = { .fd = door_receive_create_desc(0) };
    pthread_t thread;
    ATF_REQUIRE(c.fd >= 0 && pthread_create(&thread, NULL, sync_call, &c) == 0);
    int cap = receive_cap(c.fd);
    int source = open("/dev/null", O_RDONLY);
    ATF_REQUIRE(source >= 0);
    door_desc_t fd = { .d_attributes = DOOR_DESCRIPTOR | DOOR_RELEASE,
        .d_descriptor = source };
    ATF_REQUIRE(door_reply_send_fds(cap, 0, "ok", 2, &fd, 1) == 0);
    ATF_REQUIRE(pthread_join(thread, NULL) == 0 && c.result == 0);
    ATF_REQUIRE(c.arg.desc_num == 1 && c.arg.data_size == 2);
    int received = c.arg.desc_ptr[0].d_descriptor;
    ATF_REQUIRE((fcntl(received, F_GETFD) & FD_CLOEXEC) != 0);
    close(received);
    free(c.arg.desc_ptr);
    close(cap);
    ATF_REQUIRE(door_revoke(c.fd) == 0);
    close(c.fd);
}
ATF_TC_WITHOUT_HEAD(raw_validation);
ATF_TC_BODY(raw_validation, tc)
{
    (void)tc;
    struct door_ioc_reply_send_desc r = { .dirsd_reply = { .dirs_version = DOOR_ABI_VERSION } };
    /* Header validation precedes fget; the FD need not be a reply capability. */
    r.dirsd_reserved = 1;
    ATF_REQUIRE(raw_op(DOOR_SC_REPLY_SEND_DESC, -1, (long)(uintptr_t)&r, 0, 0, 0) == -1);
    ATF_REQUIRE(errno == EINVAL);
    r.dirsd_reserved = 0;
    r.dirsd_count = DOOR_RECEIVE_MAX_DESC + 1;
    ATF_REQUIRE(raw_op(DOOR_SC_REPLY_SEND_DESC, -1, (long)(uintptr_t)&r, 0, 0, 0) == -1);
    ATF_REQUIRE(errno == E2BIG);
}
ATF_TP_ADD_TCS(tp)
{
    ATF_TP_ADD_TC(tp, async_copy_move);
    ATF_TP_ADD_TC(tp, data_fault_preserves_right);
    ATF_TP_ADD_TC(tp, bad_fd_preserves_right);
    ATF_TP_ADD_TC(tp, cancel_preserves_source);
    ATF_TP_ADD_TC(tp, data_only_rejects_fds);
    ATF_TP_ADD_TC(tp, completion_close_discards_bundle);
    ATF_TP_ADD_TC(tp, revoke_preserves_detached_reply);
    ATF_TP_ADD_TC(tp, capacity_retry);
    ATF_TP_ADD_TC(tp, copyout_retry);
    ATF_TP_ADD_TC(tp, sync_copy_move);
    ATF_TP_ADD_TC(tp, raw_validation);
    return (atf_no_error());
}
