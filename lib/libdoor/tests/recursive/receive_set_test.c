/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include "door_raw.h"
#include <sys/capsicum.h>
#include <sys/resource.h>
#include <fcntl.h>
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
static void
raw_init(struct door_ioc_receive_set *arg, int *fds, void *data, size_t size)
{
    memset(arg, 0, sizeof(*arg));
    arg->dirs_receive.dird_receive.direc_version = DOOR_ABI_VERSION;
    arg->dirs_receive.dird_receive.direc_flags = DOOR_RECEIVE_NONBLOCK;
    arg->dirs_receive.dird_receive.direc_ptr = (uintptr_t)data;
    arg->dirs_receive.dird_receive.direc_capacity = size;
    arg->dirs_fds = (uintptr_t)fds;
    arg->dirs_count = 2;
}
static long
raw_receive(struct door_ioc_receive_set *arg)
{
    return (raw_op(DOOR_SC_RECEIVE_SET, (long)(uintptr_t)arg, 0, 0, 0, 0));
}

ATF_TC_WITHOUT_HEAD(round_robin_and_identity);
ATF_TC_BODY(round_robin_and_identity, tc)
{
    int fds[2] = { endpoint(), endpoint() };
    struct completion c[2]; door_received_t request;
    door_receive_selection_t selection = { .drs_start = 1 }; char data[32];
    (void)tc;
    for (unsigned i = 0; i < 2; i++) start(fds[i], &c[i], NULL, 0);
    for (unsigned i = 0; i < 2; i++) {
        unsigned index = 1 - i; door_info_t info;
        ATF_REQUIRE(door_info(fds[index], &info) == 0);
        ATF_REQUIRE(door_receive_set(fds, 2, data, sizeof(data), &request, &selection, 0) == 0);
        ATF_REQUIRE(selection.drs_index == index && selection.drs_start == i);
        ATF_REQUIRE_EQ(selection.drs_endpoint_id, info.di_uniquifier);
        ATF_REQUIRE(request.dr_size == 5 && memcmp(data, "hello", 5) == 0);
        ATF_REQUIRE_EQ(request.dr_cred.dc_pid, getpid());
        answer(&request); finish(&c[index], 0);
    }
    ATF_REQUIRE_ERRNO(EAGAIN, door_receive_set(fds, 2, data, sizeof(data),
        &request, &selection, DOOR_RECEIVE_NONBLOCK) == -1);
    ATF_REQUIRE(selection.drs_index == (uint_t)-1 && selection.drs_endpoint_id == 0);
    close_set(fds);
}

static void
retry_case(unsigned fault)
{
    int fds[2] = { endpoint(), endpoint() }; struct completion c[2];
    door_received_t request; door_receive_selection_t selection = {0};
    struct door_ioc_receive_set arg; char data[32];
    start(fds[0], &c[0], NULL, 0); start(fds[1], &c[1], NULL, 0);
    if (fault == 0) {
        ATF_REQUIRE_ERRNO(EMSGSIZE, door_receive_set(fds, 2, data, 1, &request, &selection, 0) == -1);
        ATF_REQUIRE(selection.drs_index == 0 && selection.drs_start == 0 && request.dr_size == 5);
    } else {
        size_t page = (size_t)getpagesize();
        struct door_ioc_receive_set *mapped = mmap(NULL, page, PROT_READ | PROT_WRITE,
            MAP_ANON | MAP_PRIVATE, -1, 0);
        ATF_REQUIRE(mapped != MAP_FAILED);
        raw_init(&arg, fds, data, sizeof(data));
        if (fault == 1) arg.dirs_receive.dird_receive.direc_ptr = 1;
        *mapped = arg;
        if (fault == 2) ATF_REQUIRE(mprotect(mapped, page, PROT_READ) == 0);
        ATF_REQUIRE_ERRNO(EFAULT, raw_receive(mapped) == -1);
        ATF_REQUIRE(munmap(mapped, page) == 0);
    }
    raw_wait_pending(fds[0], 1); raw_wait_pending(fds[1], 1);
    for (unsigned i = 0; i < 2; i++) {
        ATF_REQUIRE(door_receive_set(fds, 2, data, sizeof(data), &request, &selection, 0) == 0);
        ATF_REQUIRE_EQ(selection.drs_index, i); answer(&request); finish(&c[i], 0);
    }
    close_set(fds);
}
ATF_TC_WITHOUT_HEAD(capacity_preserves_queues);
ATF_TC_BODY(capacity_preserves_queues, tc) { (void)tc; retry_case(0); }
ATF_TC_WITHOUT_HEAD(data_fault_retry);
ATF_TC_BODY(data_fault_retry, tc) { (void)tc; retry_case(1); }
ATF_TC_WITHOUT_HEAD(selection_copyout_retry);
ATF_TC_BODY(selection_copyout_retry, tc) { (void)tc; retry_case(2); }

static void
resources(unsigned mode)
{
    int fds[2] = { endpoint(), endpoint() }, originals[2];
    struct completion c; door_desc_t sent[2], received[2];
    door_received_t request; door_receive_selection_t selection = {0};
    char data[32]; uint_t count; door_ool_t map;
    originals[0] = door_ool_create("snapshot", 8);
    originals[1] = test_make_regular_fd();
    ATF_REQUIRE(originals[0] >= 0 && originals[1] >= 0);
    for (unsigned i = 0; i < 2; i++) test_init_desc(&sent[i], originals[i],
        DOOR_DESCRIPTOR | (mode == 1 ? DOOR_RELEASE : 0));
    start(fds[1], &c, sent, 2);
    if (mode == 1) for (unsigned i = 0; i < 2; i++)
        ATF_REQUIRE_ERRNO(EBADF, fcntl(originals[i], F_GETFD) == -1);
    ATF_REQUIRE_ERRNO(EMSGSIZE, door_receive_set_desc(fds, 2, data, sizeof(data),
        &request, received, 1, &count, &selection, 0) == -1);
    ATF_REQUIRE(count == 2 && selection.drs_index == 1 && selection.drs_start == 0);
    if (mode == 2) {
        struct door_ioc_receive_set arg;
        raw_init(&arg, fds, data, sizeof(data));
        arg.dirs_receive.dird_capacity = 2; arg.dirs_receive.dird_desc_ptr = 1;
        ATF_REQUIRE_ERRNO(EFAULT, raw_receive(&arg) == -1);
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
        ATF_REQUIRE_ERRNO(EMFILE, door_receive_set_desc(fds, 2, data, sizeof(data),
            &request, received, 2, &count, &selection, 0) == -1);
        while (used != 0) close(extras[--used]);
        ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &saved) == 0);
        raw_wait_pending(fds[1], 1);
    }
    ATF_REQUIRE(door_receive_set_desc(fds, 2, data, sizeof(data), &request,
        received, 2, &count, &selection, 0) == 0);
    ATF_REQUIRE(count == 2 && selection.drs_index == 1);
    ATF_REQUIRE(door_ool_map(received[0].d_descriptor, &map) == 0);
    ATF_REQUIRE(memcmp(map.dol_addr, "snapshot", 8) == 0);
    ATF_REQUIRE(door_ool_release(&map) == 0);
    for (unsigned i = 0; i < 2; i++) {
        ATF_REQUIRE((fcntl(received[i].d_descriptor, F_GETFD) & FD_CLOEXEC) != 0);
        close(received[i].d_descriptor);
        if (mode != 1) close(originals[i]);
    }
    answer(&request); finish(&c, 0); close_set(fds);
}
ATF_TC_WITHOUT_HEAD(ool_and_fd_copy);
ATF_TC_BODY(ool_and_fd_copy, tc) { (void)tc; resources(0); }
ATF_TC_WITHOUT_HEAD(ool_and_fd_move);
ATF_TC_BODY(ool_and_fd_move, tc) { (void)tc; resources(1); }
ATF_TC_WITHOUT_HEAD(descriptor_fault_retry);
ATF_TC_BODY(descriptor_fault_retry, tc) { (void)tc; resources(2); }
ATF_TC_WITHOUT_HEAD(partial_fd_limit_retry);
ATF_TC_BODY(partial_fd_limit_retry, tc) { (void)tc; resources(3); }

ATF_TC_WITHOUT_HEAD(validation_and_aliases);
ATF_TC_BODY(validation_and_aliases, tc)
{
    int fds[2] = { endpoint(), endpoint() }, alias = dup(fds[0]);
    int vector[2] = { fds[0], alias }; char data[32]; door_received_t request;
    door_receive_selection_t selection = {0}; struct door_ioc_receive_set arg;
    (void)tc; ATF_REQUIRE(alias >= 0);
    ATF_REQUIRE_ERRNO(EINVAL, door_receive_set(vector, 2, data, sizeof(data), &request, &selection, 0) == -1);
    ATF_REQUIRE_ERRNO(EINVAL, door_receive_set(fds, 0, data, sizeof(data), &request, &selection, 0) == -1);
    ATF_REQUIRE_ERRNO(E2BIG, door_receive_set(fds, DOOR_RECEIVE_SET_MAX + 1, data, sizeof(data), &request, &selection, 0) == -1);
    raw_init(&arg, fds, data, sizeof(data)); arg.dirs_reserved = 1;
    ATF_REQUIRE_ERRNO(EINVAL, raw_receive(&arg) == -1);
    arg.dirs_reserved = 0; arg.dirs_fds = 1;
    ATF_REQUIRE_ERRNO(EFAULT, raw_receive(&arg) == -1);
    close(alias); close_set(fds);
}

ATF_TC_WITHOUT_HEAD(all_members_validated_before_receive);
ATF_TC_BODY(all_members_validated_before_receive, tc)
{
    int fds[2] = { endpoint(), endpoint() }, vector[2] = { fds[0], -1 };
    struct completion c; char data[32]; door_received_t request; door_receive_selection_t selection = {0};
    (void)tc; start(fds[0], &c, NULL, 0);
    ATF_REQUIRE_ERRNO(EBADF, door_receive_set(vector, 2, data, sizeof(data), &request, &selection, 0) == -1);
    raw_wait_pending(fds[0], 1);
    ATF_REQUIRE(door_receive(fds[0], data, sizeof(data), &request, 0) == 0);
    answer(&request); finish(&c, 0); close_set(fds);
}

ATF_TC_WITHOUT_HEAD(service_authority_required);
ATF_TC_BODY(service_authority_required, tc)
{
    int fds[2] = { endpoint(), endpoint() }, limited = dup(fds[1]); cap_rights_t rights;
    char data[32]; door_received_t request; door_receive_selection_t selection = {0};
    int vector[2] = { fds[0], limited };
    (void)tc; ATF_REQUIRE(limited >= 0);
    cap_rights_init(&rights, CAP_EVENT);
    ATF_REQUIRE(cap_rights_limit(limited, &rights) == 0);
    ATF_REQUIRE(door_receive_set(vector, 2, data, sizeof(data), &request, &selection,
        DOOR_RECEIVE_NONBLOCK) == -1);
    ATF_REQUIRE(errno == ENOTCAPABLE);
    close(limited); close_set(fds);
}

struct receiving { int fds[2]; bool single; int result, error; door_received_t request;
    door_receive_selection_t selection; atomic_int entered, done; };
static void *
receive_thread(void *cookie)
{
    struct receiving *r = cookie; char data[32];
    atomic_store(&r->entered, 1);
    r->result = r->single ? door_receive(r->fds[1], data, sizeof(data), &r->request, 0) :
        door_receive_set(r->fds, 2, data, sizeof(data), &r->request, &r->selection, 0);
    r->error = errno;
    atomic_store(&r->done, 1);
    return (NULL);
}
static void
launch(struct receiving *r, pthread_t *thread, int *fds, bool single)
{
    memset(r, 0, sizeof(*r)); memcpy(r->fds, fds, sizeof(r->fds)); r->single = single;
    atomic_init(&r->entered, 0); atomic_init(&r->done, 0);
    ATF_REQUIRE(pthread_create(thread, NULL, receive_thread, r) == 0);
    while (!atomic_load(&r->entered)) usleep(1000);
}
ATF_TC_WITHOUT_HEAD(blocking_later_member);
ATF_TC_BODY(blocking_later_member, tc)
{
    int fds[2] = { endpoint(), endpoint() }; struct receiving r; pthread_t thread; struct completion c;
    (void)tc; launch(&r, &thread, fds, false); start(fds[1], &c, NULL, 0);
    ATF_REQUIRE(pthread_join(thread, NULL) == 0 && r.result == 0);
    ATF_REQUIRE_EQ(r.selection.drs_index, 1); answer(&r.request); finish(&c, 0); close_set(fds);
}
ATF_TC_WITHOUT_HEAD(competes_with_single_receive);
ATF_TC_BODY(competes_with_single_receive, tc)
{
    int fds[2] = { endpoint(), endpoint() }; struct receiving r[2]; pthread_t threads[2];
    struct completion c, second = {0}; door_async_t *ctx;
    (void)tc; launch(&r[0], &threads[0], fds, false); launch(&r[1], &threads[1], fds, true);
    start(fds[1], &c, NULL, 0); ctx = c.ctx;
    /* Two requests to one queue: each competing receiver must get a distinct call. */
    ATF_REQUIRE(door_async_submit(ctx, "again", 5, completed, &second, &second.id) == 0);
    for (unsigned i = 0; i < 2; i++) ATF_REQUIRE(pthread_join(threads[i], NULL) == 0 && r[i].result == 0);
    ATF_REQUIRE(r[0].request.dr_id != r[1].request.dr_id);
    for (unsigned i = 0; i < 2; i++) answer(&r[i].request);
    while (!c.done || !second.done) {
        struct pollfd p = { .fd = door_async_poll_fd(ctx), .events = POLLIN };
        ATF_REQUIRE(door_async_dispatch(ctx, 4) >= 0);
        if (!c.done || !second.done) ATF_REQUIRE(poll(&p, 1, 5000) == 1);
    }
    ATF_REQUIRE(c.status == 0 && second.status == 0);
    ATF_REQUIRE(door_async_close(ctx) == 0); close_set(fds);
}
ATF_TC_WITHOUT_HEAD(revoke_wakes_set);
ATF_TC_BODY(revoke_wakes_set, tc)
{
    int fds[2] = { endpoint(), endpoint() }; struct receiving r; pthread_t thread;
    (void)tc; launch(&r, &thread, fds, false); ATF_REQUIRE(door_revoke(fds[1]) == 0);
    ATF_REQUIRE(pthread_join(thread, NULL) == 0 && r.result == -1 && r.error == EBADF);
    ATF_REQUIRE(door_revoke(fds[0]) == 0); close(fds[0]); close(fds[1]);
}
ATF_TC_WITHOUT_HEAD(cancel_then_recover);
ATF_TC_BODY(cancel_then_recover, tc)
{
    int fds[2] = { endpoint(), endpoint() }; struct completion c; char data[32];
    door_received_t request; door_receive_selection_t selection = {0};
    (void)tc; start(fds[0], &c, NULL, 0); ATF_REQUIRE(door_async_cancel(c.ctx, c.id) == 0);
    finish(&c, ECANCELED); raw_wait_pending(fds[0], 0);
    start(fds[1], &c, NULL, 0);
    ATF_REQUIRE(door_receive_set(fds, 2, data, sizeof(data), &request, &selection, 0) == 0);
    ATF_REQUIRE_EQ(selection.drs_index, 1); answer(&request); finish(&c, 0); close_set(fds);
}

static void
signal_handler(int number) { (void)number; }
ATF_TC_WITHOUT_HEAD(signal_interrupts_wait);
ATF_TC_BODY(signal_interrupts_wait, tc)
{
    int fds[2] = { endpoint(), endpoint() }; struct receiving r; pthread_t thread;
    struct sigaction action, previous;
    (void)tc; memset(&action, 0, sizeof(action)); action.sa_handler = signal_handler;
    sigemptyset(&action.sa_mask); ATF_REQUIRE(sigaction(SIGUSR1, &action, &previous) == 0);
    launch(&r, &thread, fds, false);
    for (unsigned i = 0; i < 100 && !atomic_load(&r.done); i++) {
        (void)pthread_kill(thread, SIGUSR1); usleep(10000);
    }
    ATF_REQUIRE_MSG(atomic_load(&r.done), "receive set did not leave interruptible wait");
    ATF_REQUIRE(pthread_join(thread, NULL) == 0 && r.result == -1 && r.error == EINTR);
    ATF_REQUIRE(sigaction(SIGUSR1, &previous, NULL) == 0); close_set(fds);
}
ATF_TC_WITHOUT_HEAD(foreign_owner_and_callback_rejected);
ATF_TC_BODY(foreign_owner_and_callback_rejected, tc)
{
    int fds[2] = { endpoint(), endpoint() }, status; pid_t child;
    char data[32]; door_received_t request; door_receive_selection_t selection = {0};
    (void)tc; child = fork(); ATF_REQUIRE(child >= 0);
    if (child == 0) {
        ATF_REQUIRE_ERRNO(EPERM, door_receive_set(fds, 2, data, sizeof(data),
            &request, &selection, DOOR_RECEIVE_NONBLOCK) == -1); _exit(0);
    }
    ATF_REQUIRE(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    int callback = raw_create(0), vector[2] = { fds[0], callback };
    ATF_REQUIRE_ERRNO(EOPNOTSUPP, door_receive_set(vector, 2, data, sizeof(data),
        &request, &selection, DOOR_RECEIVE_NONBLOCK) == -1);
    ATF_REQUIRE(door_revoke(callback) == 0); close(callback); close_set(fds);
}
ATF_TC_WITHOUT_HEAD(claim_wakes_old_owner);
ATF_TC_BODY(claim_wakes_old_owner, tc)
{
    int fds[2] = { endpoint(), endpoint() }, offer = door_receive_offer(fds[1]);
    int ready[2], release[2], status; char c; pid_t child;
    struct receiving r; pthread_t thread;
    (void)tc; ATF_REQUIRE(offer >= 0 && pipe(ready) == 0 && pipe(release) == 0);
    child = fork(); ATF_REQUIRE(child >= 0);
    if (child == 0) {
        int claimed;
        close(ready[0]); close(release[1]);
        ATF_REQUIRE(read(release[0], &c, 1) == 1);
        claimed = door_receive_claim(offer); ATF_REQUIRE(claimed >= 0);
        ATF_REQUIRE(write(ready[1], "x", 1) == 1);
        ATF_REQUIRE(read(release[0], &c, 1) == 1);
        ATF_REQUIRE(door_revoke(claimed) == 0); close(claimed); _exit(0);
    }
    close(ready[1]); close(release[0]); launch(&r, &thread, fds, false);
    ATF_REQUIRE(write(release[1], "x", 1) == 1 && read(ready[0], &c, 1) == 1);
    ATF_REQUIRE(pthread_join(thread, NULL) == 0 && r.result == -1 && r.error == EPERM);
    ATF_REQUIRE(write(release[1], "x", 1) == 1);
    ATF_REQUIRE(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    close(offer); close(ready[0]); close(release[1]);
    ATF_REQUIRE(door_revoke(fds[0]) == 0); close(fds[0]); close(fds[1]);
}
ATF_TP_ADD_TCS(tp)
{
    ATF_TP_ADD_TC(tp, round_robin_and_identity);
    ATF_TP_ADD_TC(tp, capacity_preserves_queues);
    ATF_TP_ADD_TC(tp, data_fault_retry);
    ATF_TP_ADD_TC(tp, selection_copyout_retry);
    ATF_TP_ADD_TC(tp, ool_and_fd_copy);
    ATF_TP_ADD_TC(tp, ool_and_fd_move);
    ATF_TP_ADD_TC(tp, descriptor_fault_retry);
    ATF_TP_ADD_TC(tp, partial_fd_limit_retry);
    ATF_TP_ADD_TC(tp, validation_and_aliases);
    ATF_TP_ADD_TC(tp, all_members_validated_before_receive);
    ATF_TP_ADD_TC(tp, service_authority_required);
    ATF_TP_ADD_TC(tp, blocking_later_member);
    ATF_TP_ADD_TC(tp, competes_with_single_receive);
    ATF_TP_ADD_TC(tp, revoke_wakes_set);
    ATF_TP_ADD_TC(tp, cancel_then_recover);
    ATF_TP_ADD_TC(tp, signal_interrupts_wait);
    ATF_TP_ADD_TC(tp, foreign_owner_and_callback_rejected);
    ATF_TP_ADD_TC(tp, claim_wakes_old_owner);
    return (atf_no_error());
}
