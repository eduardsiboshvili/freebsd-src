/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include "door_raw.h"
#include <poll.h>
#include <sys/resource.h>
#include <stdlib.h>
#define OOL_REQUIRE(x) ATF_REQUIRE(x)
#include "ool_checks.h"

#define MEMORY_CASE(name, fn) \
ATF_TC_WITHOUT_HEAD(name); \
ATF_TC_BODY(name, tc) { (void)tc; fn(); }
MEMORY_CASE(snapshot_immutable, ool_check_snapshot)
MEMORY_CASE(empty_and_validation, ool_check_empty_and_errors)
MEMORY_CASE(unsealed_rejected, ool_check_unsealed)
MEMORY_CASE(fork_mapping_lifetime, ool_check_fork_lifetime)
MEMORY_CASE(fault_cleanup, ool_check_fault_cleanup)

struct completion { unsigned calls, count; int status, fd; };
static void
completed(uint64_t id, int status, const void *data, size_t size,
    door_desc_t *fds, uint_t count, void *cookie)
{
    struct completion *c = cookie;
    ATF_REQUIRE(id != 0 && ++c->calls == 1 && count <= 1);
    c->status = status; c->count = count;
    if (status == 0)
        ATF_REQUIRE(size == 2 && memcmp(data, "ok", 2) == 0);
    if (count != 0)
        c->fd = fds[0].d_descriptor;
}
static void
collect(door_async_t *ctx, struct completion *c)
{
    struct pollfd p = { .fd = door_async_poll_fd(ctx), .events = POLLIN };
    while (c->calls == 0) {
        ATF_REQUIRE(door_async_dispatch(ctx, 1) >= 0);
        if (c->calls == 0)
            ATF_REQUIRE(poll(&p, 1, 5000) > 0);
    }
}
static int
receive(int service, door_received_t *r)
{
    char data[8];
    door_desc_t fd;
    uint_t count;
    struct pollfd p = { .fd = service, .events = POLLIN };
    while (door_receive_desc(service, data, sizeof(data), r, &fd, 1,
        &count, DOOR_RECEIVE_NONBLOCK) < 0) {
        ATF_REQUIRE(errno == EAGAIN || errno == EINTR);
        ATF_REQUIRE(poll(&p, 1, 5000) > 0);
    }
    ATF_REQUIRE(count == 1 && r->dr_size == 3 && memcmp(data, "req", 3) == 0);
    return (fd.d_descriptor);
}
ATF_TC_WITHOUT_HEAD(async_request_reply_snapshots);
ATF_TC_BODY(async_request_reply_snapshots, tc)
{
    (void)tc; alarm(30);
    size_t size = 2 * 1024 * 1024 + 37;
    unsigned char *source = malloc(size);
    ATF_REQUIRE(source != NULL); memset(source, 0x73, size);
    int service = door_receive_create_desc(0);
    door_async_t *ctx; struct completion c = {0}; uint64_t id;
    ATF_REQUIRE(service >= 0 && door_async_open_poll(service, 1, &ctx) == 0);
    int snapshot = door_ool_create(source, size);
    ATF_REQUIRE(snapshot >= 0);
    door_desc_t descriptor = { .d_attributes = DOOR_DESCRIPTOR | DOOR_RELEASE,
        .d_descriptor = snapshot };
    ATF_REQUIRE(door_async_submit_fds(ctx, "req", 3, &descriptor, 1, completed, &c, &id) == 0);
    ATF_REQUIRE(fcntl(snapshot, F_GETFD) == -1 && errno == EBADF);
    memset(source, 0x19, size);
    door_received_t r; int imported = receive(service, &r);
    door_ool_t view;
    ATF_REQUIRE(door_ool_map(imported, &view) == 0 && view.dol_size == size);
    close(imported);
    for (size_t i = 0; i < size; i++)
        ATF_REQUIRE(((const unsigned char *)view.dol_addr)[i] == 0x73);
    ATF_REQUIRE(door_ool_release(&view) == 0);
    memset(source, 0x5e, size);
    snapshot = door_ool_create(source, size);
    ATF_REQUIRE(snapshot >= 0); descriptor.d_descriptor = snapshot;
    ATF_REQUIRE(door_reply_send_fds(r.dr_reply_fd, 0, "ok", 2, &descriptor, 1) == 0);
    memset(source, 0x22, size); free(source);
    collect(ctx, &c);
    ATF_REQUIRE(c.status == 0 && c.count == 1);
    ATF_REQUIRE(door_ool_map(c.fd, &view) == 0 && view.dol_size == size);
    close(c.fd);
    for (size_t i = 0; i < size; i++)
        ATF_REQUIRE(((const unsigned char *)view.dol_addr)[i] == 0x5e);
    ATF_REQUIRE(door_ool_release(&view) == 0);
    close(r.dr_reply_fd); ATF_REQUIRE(door_async_close(ctx) == 0);
    ATF_REQUIRE(door_revoke(service) == 0); close(service);
}
ATF_TC_WITHOUT_HEAD(cancel_pending_snapshot);
ATF_TC_BODY(cancel_pending_snapshot, tc)
{
    (void)tc; alarm(20);
    int service = door_receive_create_desc(0);
    door_async_t *ctx; struct completion c = {0}; uint64_t id;
    ATF_REQUIRE(service >= 0 && door_async_open_poll(service, 1, &ctx) == 0);
    int snapshot = door_ool_create("retained", 8);
    ATF_REQUIRE(snapshot >= 0);
    door_desc_t descriptor = { .d_attributes = DOOR_DESCRIPTOR | DOOR_RELEASE,
        .d_descriptor = snapshot };
    ATF_REQUIRE(door_async_submit_fds(ctx, "req", 3, &descriptor, 1, completed, &c, &id) == 0);
    ATF_REQUIRE(door_async_cancel(ctx, id) == 0);
    collect(ctx, &c); ATF_REQUIRE(c.status == ECANCELED && c.count == 0);
    char data[8]; door_received_t r; uint_t count;
    ATF_REQUIRE(door_receive_desc(service, data, sizeof(data), &r, &descriptor, 1,
        &count, DOOR_RECEIVE_NONBLOCK) == -1 && errno == EAGAIN);
    ATF_REQUIRE(door_async_close(ctx) == 0);
    ATF_REQUIRE(door_revoke(service) == 0); close(service);
}
ATF_TC_WITHOUT_HEAD(sender_exit_preserves_admitted_snapshot);
ATF_TC_BODY(sender_exit_preserves_admitted_snapshot, tc)
{
    (void)tc; alarm(25);
    int service = door_receive_create_desc(0), status;
    ATF_REQUIRE(service >= 0);
    pid_t child = fork(); ATF_REQUIRE(child >= 0);
    if (child == 0) {
        door_async_t *ctx; uint64_t id; struct completion c = {0};
        int snapshot = door_ool_create("survives sender", 15);
        ATF_REQUIRE(snapshot >= 0 && door_async_open_poll(service, 1, &ctx) == 0);
        door_desc_t fd = { .d_attributes = DOOR_DESCRIPTOR | DOOR_RELEASE,
            .d_descriptor = snapshot };
        ATF_REQUIRE(door_async_submit_fds(ctx, "req", 3, &fd, 1, completed, &c, &id) == 0);
        _exit(0);
    }
    ATF_REQUIRE(waitpid(child, &status, 0) == child);
    ATF_REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    door_received_t r; int imported = receive(service, &r);
    door_ool_t view;
    ATF_REQUIRE(door_ool_map(imported, &view) == 0); close(imported);
    ATF_REQUIRE(view.dol_size == 15 && memcmp(view.dol_addr, "survives sender", 15) == 0);
    door_reply_status_t reply;
    ATF_REQUIRE(door_reply_watch(r.dr_reply_fd, &reply) == 0);
    ATF_REQUIRE(reply.drs_state == DOOR_REPLY_CLIENT_GONE);
    ATF_REQUIRE(door_ool_release(&view) == 0);
    close(r.dr_reply_fd); ATF_REQUIRE(door_revoke(service) == 0); close(service);
}
ATF_TC_WITHOUT_HEAD(fd_limit_cleanup);
ATF_TC_BODY(fd_limit_cleanup, tc)
{
    (void)tc;
    struct rlimit original, limited;
    unsigned before = ool_open_count();
    ATF_REQUIRE(getrlimit(RLIMIT_NOFILE, &original) == 0);
    limited = original;
    limited.rlim_cur = 0;
    ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &limited) == 0);
    int fd = door_ool_create("limit", 5);
    int saved = errno;
    ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &original) == 0);
    ATF_REQUIRE(fd == -1 && saved == EMFILE);
    fd = door_ool_create("retry", 5);
    ATF_REQUIRE(fd >= 0);
    door_ool_t view;
    ATF_REQUIRE(door_ool_map(fd, &view) == 0);
    ATF_REQUIRE(view.dol_size == 5 && memcmp(view.dol_addr, "retry", 5) == 0);
    close(fd);
    ATF_REQUIRE(door_ool_release(&view) == 0);
    ATF_REQUIRE(ool_open_count() == before);
}
ATF_TC_WITHOUT_HEAD(raw_validation);
ATF_TC_BODY(raw_validation, tc)
{
    (void)tc;
    struct door_ioc_ool_create create = { .dioc_version = DOOR_ABI_VERSION };
    struct door_ioc_ool_info info = { .dioi_version = DOOR_ABI_VERSION };
    create.dioc_flags = UINT32_C(0x80000000);
    ATF_REQUIRE(raw_op(DOOR_SC_OOL_CREATE, (long)(uintptr_t)&create, 0, 0, 0, 0) == -1 && errno == EINVAL);
    create.dioc_flags = 0;
    create.dioc_version++;
    ATF_REQUIRE(raw_op(DOOR_SC_OOL_CREATE, (long)(uintptr_t)&create, 0, 0, 0, 0) == -1 && errno == EINVAL);
    create.dioc_version = DOOR_ABI_VERSION;
    create.dioc_size = (uint64_t)DOOR_OOL_MAX_SIZE + 1;
    ATF_REQUIRE(raw_op(DOOR_SC_OOL_CREATE, (long)(uintptr_t)&create, 0, 0, 0, 0) == -1 && errno == EMSGSIZE);
    create.dioc_size = 1;
    ATF_REQUIRE(raw_op(DOOR_SC_OOL_CREATE, (long)(uintptr_t)&create, 0, 0, 0, 0) == -1 && errno == EINVAL);
    int fd = door_ool_create("raw", 3);
    ATF_REQUIRE(fd >= 0);
    info.dioi_flags = 1;
    ATF_REQUIRE(raw_op(DOOR_SC_OOL_INFO, fd, (long)(uintptr_t)&info, 0, 0, 0) == -1 && errno == EINVAL);
    info.dioi_flags = 0;
    info.dioi_size = 1;
    ATF_REQUIRE(raw_op(DOOR_SC_OOL_INFO, fd, (long)(uintptr_t)&info, 0, 0, 0) == -1 && errno == EINVAL);
    ATF_REQUIRE(raw_op(DOOR_SC_OOL_INFO, fd, 1, 0, 0, 0) == -1 && errno == EFAULT);
    info.dioi_size = 0;
    ATF_REQUIRE(raw_op(DOOR_SC_OOL_INFO, fd, (long)(uintptr_t)&info, 0, 0, 0) == 0);
    ATF_REQUIRE(info.dioi_flags == DOOR_OOL_F_IMMUTABLE && info.dioi_size == 3);
    close(fd);
}
ATF_TP_ADD_TCS(tp)
{
    ATF_TP_ADD_TC(tp, fd_limit_cleanup);
    ATF_TP_ADD_TC(tp, raw_validation);
    ATF_TP_ADD_TC(tp, snapshot_immutable);
    ATF_TP_ADD_TC(tp, empty_and_validation);
    ATF_TP_ADD_TC(tp, unsealed_rejected);
    ATF_TP_ADD_TC(tp, fork_mapping_lifetime);
    ATF_TP_ADD_TC(tp, fault_cleanup);
    ATF_TP_ADD_TC(tp, async_request_reply_snapshots);
    ATF_TP_ADD_TC(tp, cancel_pending_snapshot);
    ATF_TP_ADD_TC(tp, sender_exit_preserves_admitted_snapshot);
    return (atf_no_error());
}
