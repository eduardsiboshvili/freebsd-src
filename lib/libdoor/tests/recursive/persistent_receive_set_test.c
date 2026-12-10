/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include "door_raw.h"
#include <sys/capsicum.h>
#include <sys/event.h>
#include <sys/resource.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct completion { door_async_t *ctx; uint64_t id; unsigned done; int status; };
static void
completed(uint64_t id, int status, const void *data, size_t size, void *cookie)
{
    struct completion *c = cookie;
    (void)data; (void)size;
    ATF_REQUIRE(id == c->id && c->done++ == 0);
    c->status = status;
}
static void
completed_fds(uint64_t id, int status, const void *data, size_t size,
    door_desc_t *fds, uint_t count, void *cookie)
{
    ATF_REQUIRE(count == 0); (void)fds;
    completed(id, status, data, size, cookie);
}
static int
endpoint(void)
{
    int fd = door_receive_create_desc(0);
    alarm(30);
    ATF_REQUIRE_MSG(fd >= 0, "receive create errno=%d", errno);
    return (fd);
}
static void
start(int fd, struct completion *c, const door_desc_t *descs, uint_t count)
{
    memset(c, 0, sizeof(*c));
    ATF_REQUIRE(door_async_open_poll(fd, 2, &c->ctx) == 0);
    if (count != 0)
        ATF_REQUIRE(door_async_submit_fds(c->ctx, "hello", 5, descs, count,
            completed_fds, c, &c->id) == 0);
    else
        ATF_REQUIRE(door_async_submit(c->ctx, "hello", 5, completed, c, &c->id) == 0);
}
static void
finish(struct completion *c, int status)
{
    struct pollfd p = { .fd = door_async_poll_fd(c->ctx), .events = POLLIN };
    while (c->done == 0) {
        ATF_REQUIRE(door_async_dispatch(c->ctx, 4) >= 0);
        if (c->done == 0) ATF_REQUIRE(poll(&p, 1, 5000) == 1);
    }
    ATF_REQUIRE_EQ(c->status, status);
    ATF_REQUIRE(door_async_close(c->ctx) == 0);
}
static void
answer(door_received_t *request)
{
    ATF_REQUIRE((fcntl(request->dr_reply_fd, F_GETFD) & FD_CLOEXEC) != 0);
    ATF_REQUIRE(door_reply_send(request->dr_reply_fd, 0, "ok", 2) == 0);
    close(request->dr_reply_fd);
}
static void
close_set(int *fds)
{
    for (unsigned i = 0; i < 2; i++) { ATF_REQUIRE(door_revoke(fds[i]) == 0); close(fds[i]); }
}

static int
make_set(const int *fds)
{
    int set = door_receive_set_create(0);
    ATF_REQUIRE_MSG(set >= 0, "set create errno=%d", errno);
    ATF_REQUIRE((fcntl(set, F_GETFD) & FD_CLOEXEC) != 0);
    if (fds != NULL) for (unsigned i = 0; i < 2; i++)
        ATF_REQUIRE(door_receive_set_add(set, fds[i], 1001 + i) == 0);
    return (set);
}
static void
raw_init(struct door_ioc_receive_set_wait *arg, void *data, size_t size)
{
    memset(arg, 0, sizeof(*arg));
    arg->dirsw_receive.dird_receive.direc_version = DOOR_ABI_VERSION;
    arg->dirsw_receive.dird_receive.direc_flags = DOOR_RECEIVE_NONBLOCK;
    arg->dirsw_receive.dird_receive.direc_ptr = (uintptr_t)data;
    arg->dirsw_receive.dird_receive.direc_capacity = size;
}
static long
raw_wait(int set, struct door_ioc_receive_set_wait *arg)
{
    return (raw_op(DOOR_SC_RECEIVE_SET_WAIT, set, (long)(uintptr_t)arg, 0, 0, 0));
}
static void
wait_child(pid_t pid)
{
    int status;
    ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
    ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0, "child status=%d", status);
}
ATF_TC_WITHOUT_HEAD(empty_and_membership);
ATF_TC_BODY(empty_and_membership, tc)
{
    int set = make_set(NULL), fd = endpoint(), alias = dup(fd); char data[32];
    door_received_t request; door_receive_set_source_t source; door_receive_set_info_t info;
    (void)tc; ATF_REQUIRE(alias >= 0);
    ATF_REQUIRE(door_receive_set_info(set, &info) == 0 && info.drsi_count == 0 && info.drsi_generation == 1);
    ATF_REQUIRE_ERRNO(EAGAIN, door_receive_set_wait(set, data, sizeof(data), &request, &source, DOOR_RECEIVE_NONBLOCK) == -1);
    ATF_REQUIRE(source.drss_cookie == 0 && request.dr_reply_fd == -1);
    ATF_REQUIRE(door_receive_set_add(set, fd, 99) == 0);
    ATF_REQUIRE_ERRNO(EEXIST, door_receive_set_add(set, alias, 100) == -1);
    ATF_REQUIRE_ERRNO(EINVAL, door_receive_set_add(set, alias, 0) == -1);
    ATF_REQUIRE_ERRNO(ENOENT, door_receive_set_remove(set, 88) == -1);
    ATF_REQUIRE(door_receive_set_info(set, &info) == 0 && info.drsi_count == 1 && info.drsi_generation == 2);
    ATF_REQUIRE(door_receive_set_remove(set, 99) == 0);
    ATF_REQUIRE(door_receive_set_info(set, &info) == 0 && info.drsi_count == 0 && info.drsi_generation == 3);
    close(alias); ATF_REQUIRE(door_revoke(fd) == 0); close(fd); close(set);
}
ATF_TC_WITHOUT_HEAD(round_robin_and_aliases);
ATF_TC_BODY(round_robin_and_aliases, tc)
{
    int fds[2] = {endpoint(), endpoint()}, set = make_set(fds), alias = dup(set);
    char data[32]; door_received_t request; door_receive_set_source_t source;
    struct completion c[2];
    (void)tc; ATF_REQUIRE(alias >= 0);
    for (unsigned i = 0; i < 2; i++) start(fds[i], &c[i], NULL, 0);
    for (unsigned i = 0; i < 2; i++) {
        door_info_t info; ATF_REQUIRE(door_info(fds[i], &info) == 0);
        ATF_REQUIRE(door_receive_set_wait(i ? alias : set, data, sizeof(data), &request, &source, 0) == 0);
        ATF_REQUIRE(source.drss_cookie == 1001 + i && source.drss_endpoint_id == info.di_uniquifier);
        ATF_REQUIRE(request.dr_size == 5 && memcmp(data, "hello", 5) == 0 && request.dr_cred.dc_pid == getpid());
        answer(&request); finish(&c[i], 0);
    }
    close(alias); close(set); close_set(fds);
}
static void
retry_case(unsigned fault)
{
    int fds[2] = {endpoint(), endpoint()}, set = make_set(fds); struct completion c[2];
    door_received_t request; door_receive_set_source_t source; char data[32];
    for (unsigned i = 0; i < 2; i++) start(fds[i], &c[i], NULL, 0);
    if (fault == 0) {
        ATF_REQUIRE_ERRNO(EMSGSIZE, door_receive_set_wait(set, data, 1, &request, &source, 0) == -1);
        ATF_REQUIRE(source.drss_cookie == 1001 && request.dr_size == 5 && request.dr_reply_fd == -1);
    } else {
        size_t page = (size_t)getpagesize();
        struct door_ioc_receive_set_wait *arg = mmap(NULL, page, PROT_READ | PROT_WRITE,
            MAP_ANON | MAP_PRIVATE, -1, 0);
        ATF_REQUIRE(arg != MAP_FAILED); raw_init(arg, data, sizeof(data));
        if (fault == 1) arg->dirsw_receive.dird_receive.direc_ptr = 1;
        if (fault == 2) ATF_REQUIRE(mprotect(arg, page, PROT_READ) == 0);
        ATF_REQUIRE_ERRNO(EFAULT, raw_wait(set, arg) == -1);
        ATF_REQUIRE(munmap(arg, page) == 0);
    }
    for (unsigned i = 0; i < 2; i++) raw_wait_pending(fds[i], 1);
    for (unsigned i = 0; i < 2; i++) {
        ATF_REQUIRE(door_receive_set_wait(set, data, sizeof(data), &request, &source, 0) == 0);
        ATF_REQUIRE_EQ(source.drss_cookie, 1001 + i); answer(&request); finish(&c[i], 0);
    }
    close(set); close_set(fds);
}
ATF_TC_WITHOUT_HEAD(capacity_retry);
ATF_TC_BODY(capacity_retry, tc) { (void)tc; retry_case(0); }
ATF_TC_WITHOUT_HEAD(data_fault_retry);
ATF_TC_BODY(data_fault_retry, tc) { (void)tc; retry_case(1); }
ATF_TC_WITHOUT_HEAD(metadata_fault_retry);
ATF_TC_BODY(metadata_fault_retry, tc) { (void)tc; retry_case(2); }
static void
resources(unsigned mode)
{
    int fds[2] = { endpoint(), endpoint() }, originals[2];
    int set = make_set(fds);
    struct completion c; door_desc_t sent[2], received[2];
    door_received_t request; door_receive_set_source_t selection = {0};
    char data[32]; uint_t count; door_ool_t map;
    originals[0] = door_ool_create("snapshot", 8);
    originals[1] = test_make_regular_fd();
    ATF_REQUIRE(originals[0] >= 0 && originals[1] >= 0);
    for (unsigned i = 0; i < 2; i++) test_init_desc(&sent[i], originals[i],
        DOOR_DESCRIPTOR | (mode == 1 ? DOOR_RELEASE : 0));
    start(fds[1], &c, sent, 2);
    if (mode == 1) for (unsigned i = 0; i < 2; i++)
        ATF_REQUIRE_ERRNO(EBADF, fcntl(originals[i], F_GETFD) == -1);
    ATF_REQUIRE_ERRNO(EMSGSIZE, door_receive_set_wait_desc(set, data, sizeof(data),
        &request, received, 1, &count, &selection, 0) == -1);
    ATF_REQUIRE(count == 2 && selection.drss_cookie == 1002);
    if (mode == 2) {
        struct door_ioc_receive_set_wait arg;
        raw_init(&arg, data, sizeof(data));
        arg.dirsw_receive.dird_capacity = 2; arg.dirsw_receive.dird_desc_ptr = 1;
        ATF_REQUIRE_ERRNO(EFAULT, raw_wait(set, &arg) == -1);
        raw_wait_pending(fds[1], 1);
    }
    if (mode == 3) {
        struct rlimit saved, limit; int extras[128], used = 0;
        ATF_REQUIRE(getrlimit(RLIMIT_NOFILE, &saved) == 0); limit = saved;
        if (limit.rlim_cur > 64) limit.rlim_cur = 64;
        ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &limit) == 0);
        while (used < 128) { int fd = open("/dev/null", O_RDONLY); if (fd < 0) break; extras[used++] = fd; }
        ATF_REQUIRE(used > 2 && used < 128 && errno == EMFILE);
        close(extras[--used]); close(extras[--used]);
        ATF_REQUIRE_ERRNO(EMFILE, door_receive_set_wait_desc(set, data, sizeof(data),
            &request, received, 2, &count, &selection, 0) == -1);
        while (used != 0) close(extras[--used]);
        ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &saved) == 0);
        raw_wait_pending(fds[1], 1);
    }
    ATF_REQUIRE(door_receive_set_wait_desc(set, data, sizeof(data), &request,
        received, 2, &count, &selection, 0) == 0);
    ATF_REQUIRE(count == 2 && selection.drss_cookie == 1002);
    ATF_REQUIRE(door_ool_map(received[0].d_descriptor, &map) == 0);
    ATF_REQUIRE(memcmp(map.dol_addr, "snapshot", 8) == 0);
    ATF_REQUIRE(door_ool_release(&map) == 0);
    for (unsigned i = 0; i < 2; i++) {
        ATF_REQUIRE((fcntl(received[i].d_descriptor, F_GETFD) & FD_CLOEXEC) != 0);
        close(received[i].d_descriptor);
        if (mode != 1) close(originals[i]);
    }
    answer(&request); finish(&c, 0); close(set); close_set(fds);
}
ATF_TC_WITHOUT_HEAD(ool_and_fd_copy);
ATF_TC_BODY(ool_and_fd_copy, tc) { (void)tc; resources(0); }
ATF_TC_WITHOUT_HEAD(ool_and_fd_move);
ATF_TC_BODY(ool_and_fd_move, tc) { (void)tc; resources(1); }
ATF_TC_WITHOUT_HEAD(descriptor_fault_retry);
ATF_TC_BODY(descriptor_fault_retry, tc) { (void)tc; resources(2); }
ATF_TC_WITHOUT_HEAD(partial_fd_limit_retry);
ATF_TC_BODY(partial_fd_limit_retry, tc) { (void)tc; resources(3); }

struct receiving { int set, result, error; atomic_int entered, done;
    door_received_t request; door_receive_set_source_t source; };
static void *
receive_thread(void *cookie)
{
    struct receiving *r = cookie; char data[32]; atomic_store(&r->entered, 1);
    r->result = door_receive_set_wait(r->set, data, sizeof(data), &r->request, &r->source, 0);
    r->error = errno; atomic_store(&r->done, 1); return (NULL);
}
static void
launch(struct receiving *r, pthread_t *thread, int set)
{
    memset(r, 0, sizeof(*r)); r->set = set; atomic_init(&r->entered, 0); atomic_init(&r->done, 0);
    ATF_REQUIRE(pthread_create(thread, NULL, receive_thread, r) == 0);
    while (!atomic_load(&r->entered)) usleep(1000);
}
ATF_TC_WITHOUT_HEAD(blocking_add_and_remove);
ATF_TC_BODY(blocking_add_and_remove, tc)
{
    int fds[2] = {endpoint(), endpoint()}, set = make_set(NULL); struct completion c[2];
    struct receiving r; pthread_t thread; char data[32]; door_received_t request;
    (void)tc; launch(&r, &thread, set); start(fds[1], &c[1], NULL, 0);
    ATF_REQUIRE(door_receive_set_add(set, fds[1], 1002) == 0);
    ATF_REQUIRE(pthread_join(thread, NULL) == 0 && r.result == 0 && r.source.drss_cookie == 1002);
    answer(&r.request); finish(&c[1], 0);
    ATF_REQUIRE(door_receive_set_add(set, fds[0], 1001) == 0);
    start(fds[0], &c[0], NULL, 0); ATF_REQUIRE(door_receive_set_remove(set, 1001) == 0);
    raw_wait_pending(fds[0], 1);
    ATF_REQUIRE(door_receive(fds[0], data, sizeof(data), &request, 0) == 0);
    answer(&request); finish(&c[0], 0); close(set); close_set(fds);
}
ATF_TC_WITHOUT_HEAD(revoke_wakes_and_reply_survives);
ATF_TC_BODY(revoke_wakes_and_reply_survives, tc)
{
    int fds[2] = {endpoint(), endpoint()}, set = make_set(fds); struct receiving r;
    pthread_t thread; struct completion c; char data[32]; door_received_t request;
    door_receive_set_source_t source;
    (void)tc; start(fds[0], &c, NULL, 0);
    ATF_REQUIRE(door_receive_set_wait(set, data, sizeof(data), &request, &source, 0) == 0);
    ATF_REQUIRE(door_receive_set_remove(set, 1001) == 0);
    ATF_REQUIRE(door_receive_set_remove(set, 1002) == 0);
    launch(&r, &thread, set); ATF_REQUIRE(door_receive_set_revoke(set) == 0);
    ATF_REQUIRE(pthread_join(thread, NULL) == 0 && r.result == -1 && r.error == EBADF);
    answer(&request); finish(&c, 0); close(set); close_set(fds);
}
ATF_TC_WITHOUT_HEAD(member_revoke_reports_cookie);
ATF_TC_BODY(member_revoke_reports_cookie, tc)
{
    int fds[2] = {endpoint(), endpoint()}, set = make_set(fds); char data[32];
    door_received_t request; door_receive_set_source_t source; struct completion c;
    (void)tc; ATF_REQUIRE(door_revoke(fds[0]) == 0);
    ATF_REQUIRE_ERRNO(EBADF, door_receive_set_wait(set, data, sizeof(data), &request, &source, 0) == -1);
    ATF_REQUIRE(source.drss_cookie == 1001 && source.drss_endpoint_id != 0 && request.dr_reply_fd == -1);
    ATF_REQUIRE(door_receive_set_remove(set, 1001) == 0); start(fds[1], &c, NULL, 0);
    ATF_REQUIRE(door_receive_set_wait(set, data, sizeof(data), &request, &source, 0) == 0);
    ATF_REQUIRE_EQ(source.drss_cookie, 1002); answer(&request); finish(&c, 0);
    close(set); close(fds[0]); ATF_REQUIRE(door_revoke(fds[1]) == 0); close(fds[1]);
}
ATF_TC_WITHOUT_HEAD(set_does_not_pin_service);
ATF_TC_BODY(set_does_not_pin_service, tc)
{
    int service = endpoint(), set = make_set(NULL); char data[32]; door_received_t request;
    door_receive_set_source_t source;
    (void)tc; ATF_REQUIRE(door_receive_set_add(set, service, 91) == 0); close(service);
    ATF_REQUIRE_ERRNO(EBADF, door_receive_set_wait(set, data, sizeof(data), &request, &source, 0) == -1);
    ATF_REQUIRE_EQ(source.drss_cookie, 91); close(set);
}
ATF_TC_WITHOUT_HEAD(poll_and_kqueue_level);
ATF_TC_BODY(poll_and_kqueue_level, tc)
{
    int fds[2] = {endpoint(), endpoint()}, set = make_set(fds), queue = kqueue();
    struct pollfd pollfd = {.fd = set, .events = POLLIN}; struct kevent change, event;
    struct timespec zero = {0}; struct completion c; char data[32];
    door_received_t request; door_receive_set_source_t source;
    (void)tc; ATF_REQUIRE(queue >= 0); ATF_REQUIRE(poll(&pollfd, 1, 0) == 0);
    start(fds[1], &c, NULL, 0);
    EV_SET(&change, (uintptr_t)set, EVFILT_READ, EV_ADD, 0, 0, NULL);
    ATF_REQUIRE(kevent(queue, &change, 1, &event, 1, &zero) == 1);
    ATF_REQUIRE(kevent(queue, NULL, 0, &event, 1, &zero) == 1);
    ATF_REQUIRE(poll(&pollfd, 1, 0) == 1 && (pollfd.revents & POLLIN));
    ATF_REQUIRE(door_receive_set_wait(set, data, sizeof(data), &request, &source, 0) == 0);
    ATF_REQUIRE(kevent(queue, NULL, 0, &event, 1, &zero) == 0);
    answer(&request); finish(&c, 0); ATF_REQUIRE(door_receive_set_revoke(set) == 0);
    ATF_REQUIRE(kevent(queue, NULL, 0, &event, 1, &zero) == 1 && (event.flags & EV_EOF));
    close(set); close(queue); close_set(fds);
}
ATF_TC_WITHOUT_HEAD(fork_owner_isolation);
ATF_TC_BODY(fork_owner_isolation, tc)
{
    int fds[2] = {endpoint(), endpoint()}, set = make_set(fds); pid_t child;
    (void)tc; child = fork(); ATF_REQUIRE(child >= 0);
    if (child == 0) {
        char data[16]; door_received_t request; door_receive_set_source_t source;
        ATF_REQUIRE(fcntl(set, F_GETFD) >= 0);
        ATF_REQUIRE_ERRNO(EPERM, door_receive_set_remove(set, 1001) == -1);
        ATF_REQUIRE_ERRNO(EPERM, door_receive_set_wait(set, data, sizeof(data), &request, &source, DOOR_RECEIVE_NONBLOCK) == -1);
        close(set); _exit(0);
    }
    wait_child(child); door_receive_set_info_t info;
    ATF_REQUIRE(door_receive_set_info(set, &info) == 0 && info.drsi_count == 2);
    close(set); close_set(fds);
}
ATF_TC_WITHOUT_HEAD(owner_exit_notifies_inherited_fd);
ATF_TC_BODY(owner_exit_notifies_inherited_fd, tc)
{
    int channel[2]; pid_t owner; char c;
    (void)tc; alarm(30); ATF_REQUIRE(pipe(channel) == 0); owner = fork(); ATF_REQUIRE(owner >= 0);
    if (owner == 0) {
        int set = make_set(NULL), barrier[2]; pid_t observer;
        ATF_REQUIRE(pipe(barrier) == 0); observer = fork(); ATF_REQUIRE(observer >= 0);
        if (observer == 0) {
            close(barrier[0]); ATF_REQUIRE(write(barrier[1], "r", 1) == 1);
            struct pollfd p = {.fd = set, .events = POLLIN};
            /* While the owner is live, foreign polling is POLLERR. Wait for
             * the terminal HUP predicate rather than mistaking that for death. */
            for (unsigned i = 0; i < 10000; i++) {
                ATF_REQUIRE(poll(&p, 1, 0) >= 0);
                if (p.revents & POLLHUP) {ATF_REQUIRE(write(channel[1], "d", 1) == 1); close(set); _exit(0);}
                usleep(1000);
            }
            _exit(1);
        }
        close(barrier[1]); ATF_REQUIRE(read(barrier[0], &c, 1) == 1); _exit(0);
    }
    close(channel[1]); wait_child(owner); struct pollfd p = {.fd = channel[0], .events = POLLIN};
    ATF_REQUIRE(poll(&p, 1, 15000) == 1 && read(channel[0], &c, 1) == 1 && c == 'd'); close(channel[0]);
}
ATF_TC_WITHOUT_HEAD(capacity_and_rights);
ATF_TC_BODY(capacity_and_rights, tc)
{
    int set = make_set(NULL), fds[DOOR_RECEIVE_SET_MAX + 1], limited;
    cap_rights_t rights; door_receive_set_info_t info; char data[16];
    door_received_t request; door_receive_set_source_t source;
    (void)tc;
    for (unsigned i = 0; i <= DOOR_RECEIVE_SET_MAX; i++) fds[i] = endpoint();
    for (unsigned i = 0; i < DOOR_RECEIVE_SET_MAX; i++) ATF_REQUIRE(door_receive_set_add(set, fds[i], i + 1) == 0);
    ATF_REQUIRE_ERRNO(ENOSPC, door_receive_set_add(set, fds[DOOR_RECEIVE_SET_MAX], 99) == -1);
    ATF_REQUIRE(door_receive_set_info(set, &info) == 0 && info.drsi_count == DOOR_RECEIVE_SET_MAX);
    limited = dup(set); ATF_REQUIRE(limited >= 0); cap_rights_init(&rights, CAP_DOOR_INFO);
    ATF_REQUIRE(cap_rights_limit(limited, &rights) == 0);
    ATF_REQUIRE(door_receive_set_info(limited, &info) == 0);
    ATF_REQUIRE_ERRNO(ENOTCAPABLE, door_receive_set_remove(limited, 1) == -1);
    ATF_REQUIRE_ERRNO(ENOTCAPABLE, door_receive_set_wait(limited, data, sizeof(data), &request, &source, DOOR_RECEIVE_NONBLOCK) == -1);
    close(limited); close(set);
    for (unsigned i = 0; i <= DOOR_RECEIVE_SET_MAX; i++) {ATF_REQUIRE(door_revoke(fds[i]) == 0); close(fds[i]);}
}
ATF_TC_WITHOUT_HEAD(raw_validation_and_readonly_query);
ATF_TC_BODY(raw_validation_and_readonly_query, tc)
{
    int set = make_set(NULL), endpointfd = endpoint(); size_t page = (size_t)getpagesize();
    struct door_ioc_receive_set_ctl *arg = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
    (void)tc; ATF_REQUIRE(arg != MAP_FAILED); memset(arg, 0, sizeof(*arg));
    arg->dirsc_version = DOOR_ABI_VERSION; arg->dirsc_op = DOOR_RECEIVE_SET_QUERY; arg->dirsc_endpoint = -1;
    ATF_REQUIRE(mprotect(arg, page, PROT_READ) == 0);
    ATF_REQUIRE_ERRNO(EFAULT, raw_op(DOOR_SC_RECEIVE_SET_CTL, set, (long)(uintptr_t)arg, 0, 0, 0) == -1);
    ATF_REQUIRE_ERRNO(EINVAL, raw_op(DOOR_SC_RECEIVE_SET_CTL, endpointfd, (long)(uintptr_t)arg, 0, 0, 0) == -1);
    ATF_REQUIRE_ERRNO(EINVAL, door_receive_set_create(1) == -1);
    ATF_REQUIRE(mprotect(arg, page, PROT_READ | PROT_WRITE) == 0);
    arg->dirsc_op = DOOR_RECEIVE_SET_ADD; arg->dirsc_endpoint = endpointfd; arg->dirsc_cookie = 1;
    ATF_REQUIRE(mprotect(arg, page, PROT_READ) == 0);
    ATF_REQUIRE(raw_op(DOOR_SC_RECEIVE_SET_CTL, set, (long)(uintptr_t)arg, 0, 0, 0) == 0);
    door_receive_set_info_t info;
    ATF_REQUIRE(door_receive_set_info(set, &info) == 0 && info.drsi_count == 1);

    ATF_REQUIRE(munmap(arg, page) == 0); close(set); ATF_REQUIRE(door_revoke(endpointfd) == 0); close(endpointfd);
}
static void signal_handler(int signo) {(void)signo;}
ATF_TC_WITHOUT_HEAD(signal_interrupts_wait);
ATF_TC_BODY(signal_interrupts_wait, tc)
{
    int set = make_set(NULL); struct receiving r; pthread_t thread; struct sigaction action, previous;
    (void)tc; alarm(30); memset(&action, 0, sizeof(action)); action.sa_handler = signal_handler;
    sigemptyset(&action.sa_mask); ATF_REQUIRE(sigaction(SIGUSR1, &action, &previous) == 0); launch(&r, &thread, set);
    for (unsigned i = 0; i < 100 && !atomic_load(&r.done); i++) {(void)pthread_kill(thread, SIGUSR1); usleep(10000);}
    ATF_REQUIRE(atomic_load(&r.done) && pthread_join(thread, NULL) == 0 && r.result == -1 && r.error == EINTR);
    ATF_REQUIRE(sigaction(SIGUSR1, &previous, NULL) == 0); close(set);
}

ATF_TC_WITHOUT_HEAD(member_claim_preserves_set_identity);
ATF_TC_BODY(member_claim_preserves_set_identity, tc)
{
    int fds[2] = {endpoint(), endpoint()}, set = make_set(fds), offer = door_receive_offer(fds[0]);
    int ready[2], release[2]; char c, data[16]; door_received_t request; door_receive_set_source_t source;
    (void)tc; ATF_REQUIRE(offer >= 0 && pipe(ready) == 0 && pipe(release) == 0);
    pid_t child = fork(); ATF_REQUIRE(child >= 0);
    if (child == 0) {
        close(ready[0]); close(release[1]); int claimed = door_receive_claim(offer);
        ATF_REQUIRE(claimed >= 0 && write(ready[1], "r", 1) == 1);
        ATF_REQUIRE(read(release[0], &c, 1) == 1); ATF_REQUIRE(door_revoke(claimed) == 0); _exit(0);
    }
    close(ready[1]); close(release[0]); ATF_REQUIRE(read(ready[0], &c, 1) == 1);
    ATF_REQUIRE_ERRNO(EPERM, door_receive_set_wait(set, data, sizeof(data), &request, &source, DOOR_RECEIVE_NONBLOCK) == -1);
    ATF_REQUIRE_EQ(source.drss_cookie, 1001); ATF_REQUIRE(door_receive_set_remove(set, 1001) == 0);
    ATF_REQUIRE(write(release[1], "x", 1) == 1); wait_child(child);
    close(offer); close(ready[0]); close(release[1]); close(set); close(fds[0]);
    ATF_REQUIRE(door_revoke(fds[1]) == 0); close(fds[1]);
}
ATF_TC_WITHOUT_HEAD(competing_persistent_receivers);
ATF_TC_BODY(competing_persistent_receivers, tc)
{
    int fds[2] = {endpoint(), endpoint()}, set = make_set(fds); struct receiving r[2];
    pthread_t threads[2]; struct completion c[2];
    (void)tc; for (unsigned i = 0; i < 2; i++) launch(&r[i], &threads[i], set);
    for (unsigned i = 0; i < 2; i++) start(fds[i], &c[i], NULL, 0);
    for (unsigned i = 0; i < 2; i++) ATF_REQUIRE(pthread_join(threads[i], NULL) == 0 && r[i].result == 0);
    ATF_REQUIRE(r[0].source.drss_cookie != r[1].source.drss_cookie);
    for (unsigned i = 0; i < 2; i++) answer(&r[i].request);
    for (unsigned i = 0; i < 2; i++) finish(&c[i], 0);
    close(set); close_set(fds);
}
ATF_TC_WITHOUT_HEAD(create_fd_limit_cleanup);
ATF_TC_BODY(create_fd_limit_cleanup, tc)
{
    struct rlimit saved, limit; int extras[128], used = 0; door_receive_set_info_t info;
    (void)tc; alarm(30); ATF_REQUIRE(getrlimit(RLIMIT_NOFILE, &saved) == 0); limit = saved;
    if (limit.rlim_cur > 64) limit.rlim_cur = 64;
    ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &limit) == 0);
    while (used < 128) {int fd = open("/dev/null", O_RDONLY); if (fd < 0) break; extras[used++] = fd;}
    ATF_REQUIRE(used > 0 && used < 128 && errno == EMFILE);
    ATF_REQUIRE_ERRNO(EMFILE, door_receive_set_create(0) == -1);
    while (used)
        close(extras[--used]);
    ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &saved) == 0);
    int set = make_set(NULL); ATF_REQUIRE(door_receive_set_info(set, &info) == 0 && info.drsi_count == 0); close(set);
}
ATF_TC_WITHOUT_HEAD(set_cannot_be_passed_as_fd);
ATF_TC_BODY(set_cannot_be_passed_as_fd, tc)
{
    int set = make_set(NULL), sockets[2]; char c = 'x';
    union {struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))];} control;
    struct iovec iov = {.iov_base = &c, .iov_len = 1};
    struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = control.bytes, .msg_controllen = sizeof(control.bytes)};
    (void)tc; alarm(30); ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    memset(&control, 0, sizeof(control)); struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = SOL_SOCKET; cm->cmsg_type = SCM_RIGHTS; cm->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cm), &set, sizeof(set));
    ATF_REQUIRE_ERRNO(EOPNOTSUPP, sendmsg(sockets[0], &msg, 0) == -1);
    close(sockets[0]); close(sockets[1]); close(set);
}
ATF_TC_WITHOUT_HEAD(cancel_then_recover);
ATF_TC_BODY(cancel_then_recover, tc)
{
    int fds[2] = {endpoint(), endpoint()}, set = make_set(fds); struct completion c;
    char data[32]; door_received_t request; door_receive_set_source_t source;
    (void)tc; start(fds[0], &c, NULL, 0); ATF_REQUIRE(door_async_cancel(c.ctx, c.id) == 0);
    finish(&c, ECANCELED); raw_wait_pending(fds[0], 0); start(fds[1], &c, NULL, 0);
    ATF_REQUIRE(door_receive_set_wait(set, data, sizeof(data), &request, &source, 0) == 0);
    ATF_REQUIRE_EQ(source.drss_cookie, 1002); answer(&request); finish(&c, 0); close(set); close_set(fds);
}
ATF_TC_WITHOUT_HEAD(exec_invalidates_surviving_set_fd);
ATF_TC_BODY(exec_invalidates_surviving_set_fd, tc)
{
    char helper[PATH_MAX];
    const char *directory = atf_tc_get_config_var(tc, "srcdir");
    int length = snprintf(helper, sizeof(helper), "%s/receive_set_exec_helper", directory);
    ATF_REQUIRE(length > 0 && (size_t)length < sizeof(helper));
    alarm(30); pid_t child = fork(); ATF_REQUIRE(child >= 0);
    if (child == 0) {
        int set = make_set(NULL); char number[32];
        ATF_REQUIRE(fcntl(set, F_SETFD, 0) == 0);
        snprintf(number, sizeof(number), "%d", set);
        execl(helper, helper, number, (char *)NULL); _exit(127);
    }
    wait_child(child);
}
ATF_TP_ADD_TCS(tp)
{
    ATF_TP_ADD_TC(tp, empty_and_membership);
    ATF_TP_ADD_TC(tp, round_robin_and_aliases);
    ATF_TP_ADD_TC(tp, capacity_retry);
    ATF_TP_ADD_TC(tp, data_fault_retry);
    ATF_TP_ADD_TC(tp, metadata_fault_retry);
    ATF_TP_ADD_TC(tp, ool_and_fd_copy);
    ATF_TP_ADD_TC(tp, ool_and_fd_move);
    ATF_TP_ADD_TC(tp, descriptor_fault_retry);
    ATF_TP_ADD_TC(tp, partial_fd_limit_retry);
    ATF_TP_ADD_TC(tp, blocking_add_and_remove);
    ATF_TP_ADD_TC(tp, revoke_wakes_and_reply_survives);
    ATF_TP_ADD_TC(tp, member_revoke_reports_cookie);
    ATF_TP_ADD_TC(tp, set_does_not_pin_service);
    ATF_TP_ADD_TC(tp, poll_and_kqueue_level);
    ATF_TP_ADD_TC(tp, fork_owner_isolation);
    ATF_TP_ADD_TC(tp, owner_exit_notifies_inherited_fd);
    ATF_TP_ADD_TC(tp, capacity_and_rights);
    ATF_TP_ADD_TC(tp, raw_validation_and_readonly_query);
    ATF_TP_ADD_TC(tp, signal_interrupts_wait);
    ATF_TP_ADD_TC(tp, member_claim_preserves_set_identity);
    ATF_TP_ADD_TC(tp, competing_persistent_receivers);
    ATF_TP_ADD_TC(tp, create_fd_limit_cleanup);
    ATF_TP_ADD_TC(tp, set_cannot_be_passed_as_fd);
    ATF_TP_ADD_TC(tp, cancel_then_recover);
    ATF_TP_ADD_TC(tp, exec_invalidates_surviving_set_fd);
    return (atf_no_error());
}
