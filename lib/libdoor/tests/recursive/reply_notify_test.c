/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include <sys/capsicum.h>
#include <sys/event.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <string.h>
#include <unistd.h>

static void
completed(uint64_t id, int status, const void *data, size_t size, void *cookie)
{
    (void)id; (void)status; (void)data; (void)size; (void)cookie;
}
static void
byte_write(int fd)
{
    char c = 'x';
    ATF_REQUIRE(write(fd, &c, 1) == 1);
}
static void
byte_read(int fd)
{
    char c;
    ATF_REQUIRE(read(fd, &c, 1) == 1);
}
static int
receive_cap(int service)
{
    door_received_t r;
    char data[8];
    struct pollfd p = { .fd = service, .events = POLLIN };
    for (;;) {
        if (door_receive(service, data, sizeof(data), &r, DOOR_RECEIVE_NONBLOCK) == 0)
            return (r.dr_reply_fd);
        ATF_REQUIRE(errno == EAGAIN || errno == EINTR);
        ATF_REQUIRE(poll(&p, 1, 5000) > 0);
    }
}
/* Modes: cancel, close-live-client, death, late registration, reply wins,
 * service revoke, alias, direct poll registration, direct kqueue registration. */
static void
exercise(unsigned mode)
{
    int command[2], ack[2], service, cap, queue, status;
    struct kevent event;
    struct timespec timeout = {5, 0}, zero = {0, 0};
    door_reply_status_t state;
    pid_t child;
    alarm(25);
    ATF_REQUIRE(pipe(command) == 0 && pipe(ack) == 0);
    service = door_receive_create(0);
    ATF_REQUIRE(service >= 0);
    child = fork();
    ATF_REQUIRE(child >= 0);
    if (child == 0) {
        door_async_t *ctx;
        uint64_t id;
        close(command[1]); close(ack[0]);
        ATF_REQUIRE(door_async_open_poll(service, 1, &ctx) == 0);
        ATF_REQUIRE(door_async_submit(ctx, "q", 1, completed, NULL, &id) == 0);
        byte_read(command[0]);
        if (mode == 2)
            _exit(0);
        if (mode == 0 || mode == 6)
            ATF_REQUIRE(door_async_cancel(ctx, id) == 0);
        if (mode != 4 && mode != 5)
            ATF_REQUIRE(door_async_close(ctx) == 0);
        byte_write(ack[1]);
        byte_read(command[0]); /* Keep process alive after endpoint close. */
        if (mode == 4 || mode == 5)
            ATF_REQUIRE(door_async_close(ctx) == 0);
        _exit(0);
    }
    close(command[0]); close(ack[1]);
    cap = receive_cap(service);
    if (mode == 6) {
        int alias = dup(cap);
        ATF_REQUIRE(alias >= 0 && close(cap) == 0);
        cap = alias;
    }
    queue = kqueue();
    ATF_REQUIRE(queue >= 0);
    if (mode != 3) {
        if (mode != 7 && mode != 8) {
            ATF_REQUIRE(door_reply_watch(cap, &state) == 0);
            ATF_REQUIRE_EQ(state.drs_state, DOOR_REPLY_PENDING);
        }
        if (mode == 7) {
            struct pollfd p = { .fd = cap, .events = POLLIN };
            ATF_REQUIRE(poll(&p, 1, 0) == 0); /* Poll itself arms observation. */
        }
        EV_SET(&event, cap, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, NULL);
        ATF_REQUIRE(kevent(queue, &event, 1, NULL, 0, NULL) == 0);
        ATF_REQUIRE(kevent(queue, NULL, 0, &event, 1, &zero) == 0);
    }
    if (mode == 5) {
        ATF_REQUIRE(door_revoke(service) == 0);
        ATF_REQUIRE(door_reply_watch(cap, &state) == 0);
        ATF_REQUIRE_EQ(state.drs_state, DOOR_REPLY_PENDING);
    }
    if (mode == 4 || mode == 5)
        ATF_REQUIRE(door_reply_send(cap, 0, "ok", 2) == 0);
    byte_write(command[1]);
    if (mode == 2) {
        ATF_REQUIRE(waitpid(child, &status, 0) == child);
        ATF_REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    } else
        byte_read(ack[0]);
    if (mode == 3) {
        /* A dead completion endpoint must be detected at registration. */
        ATF_REQUIRE(door_reply_watch(cap, &state) == 0);
        EV_SET(&event, cap, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, NULL);
        ATF_REQUIRE(kevent(queue, &event, 1, NULL, 0, NULL) == 0);
    }
    ATF_REQUIRE(kevent(queue, NULL, 0, &event, 1, &timeout) == 1);
    ATF_REQUIRE(event.filter == EVFILT_READ && event.ident == (uintptr_t)cap);
    ATF_REQUIRE((event.flags & EV_ERROR) == 0 && event.data == 1);
    ATF_REQUIRE(door_reply_watch(cap, &state) == 0);
    if (mode == 4 || mode == 5) {
        ATF_REQUIRE_EQ(state.drs_state, DOOR_REPLY_COMPLETED);
        ATF_REQUIRE_EQ(state.drs_error, 0);
        ATF_REQUIRE((event.flags & EV_EOF) == 0);
    } else {
        ATF_REQUIRE_EQ(state.drs_state, DOOR_REPLY_CLIENT_GONE);
        ATF_REQUIRE_EQ(state.drs_error, mode == 0 || mode == 6 ? ECANCELED : ECONNRESET);
        ATF_REQUIRE((event.flags & EV_EOF) != 0);
    }
    struct pollfd p = { .fd = cap, .events = POLLIN };
    ATF_REQUIRE(poll(&p, 1, 0) == 1 && (p.revents & POLLIN) != 0);
    ATF_REQUIRE(door_reply_send(cap, 0, NULL, 0) == -1 && errno == EALREADY);
    door_reply_status_t again;
    ATF_REQUIRE(door_reply_watch(cap, &again) == 0);
    ATF_REQUIRE(again.drs_state == state.drs_state && again.drs_error == state.drs_error);
    close(queue); close(cap);
    if (mode != 2) {
        byte_write(command[1]);
        ATF_REQUIRE(waitpid(child, &status, 0) == child);
        ATF_REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }
    if (mode != 5)
        ATF_REQUIRE(door_revoke(service) == 0);
    close(service); close(command[1]); close(ack[0]);
}
#define CASE(name, mode) \
ATF_TC_WITHOUT_HEAD(name); \
ATF_TC_BODY(name, tc) { (void)tc; exercise(mode); }
CASE(async_cancel, 0)
CASE(completion_close_live_client, 1)
CASE(async_owner_exit, 2)
CASE(register_after_receiver_loss, 3)
CASE(reply_wins_before_receiver_loss, 4)
CASE(service_revoke_preserves_reply, 5)
CASE(alias_preserves_watch, 6)
CASE(poll_registers_watch, 7)
CASE(kqueue_registers_watch, 8)

ATF_TC_WITHOUT_HEAD(sync_client_sigkill);
ATF_TC_BODY(sync_client_sigkill, tc)
{
    (void)tc;
    alarm(20);
    int service = door_receive_create(0), status;
    ATF_REQUIRE(service >= 0);
    pid_t child = fork();
    ATF_REQUIRE(child >= 0);
    if (child == 0) {
        char request[] = "q", response[8];
        door_arg_t arg = { .data_ptr = request, .data_size = 1,
            .rbuf = response, .rsize = sizeof(response) };
        (void)door_call(service, &arg);
        _exit(99);
    }
    int cap = receive_cap(service);
    door_reply_status_t state;
    ATF_REQUIRE(door_reply_watch(cap, &state) == 0 && state.drs_state == DOOR_REPLY_PENDING);
    struct pollfd p = { .fd = cap, .events = POLLIN };
    ATF_REQUIRE(kill(child, SIGKILL) == 0);
    ATF_REQUIRE(poll(&p, 1, 5000) == 1 && (p.revents & POLLHUP) != 0);
    ATF_REQUIRE(door_reply_watch(cap, &state) == 0);
    ATF_REQUIRE(state.drs_state == DOOR_REPLY_CLIENT_GONE && state.drs_error == EINTR);
    ATF_REQUIRE(waitpid(child, &status, 0) == child && WIFSIGNALED(status));
    ATF_REQUIRE(door_reply_send(cap, 0, NULL, 0) == -1 && errno == EALREADY);
    close(cap); ATF_REQUIRE(door_revoke(service) == 0); close(service);
}
struct cancel_race {
    pthread_barrier_t barrier;
    door_async_t *ctx;
    uint64_t id;
    int result, error;
};
static void *
race_cancel(void *cookie)
{
    struct cancel_race *r = cookie;
    (void)pthread_barrier_wait(&r->barrier);
    r->result = door_async_cancel(r->ctx, r->id);
    r->error = errno;
    return (NULL);
}
ATF_TC_WITHOUT_HEAD(reply_cancel_single_winner);
ATF_TC_BODY(reply_cancel_single_winner, tc)
{
    (void)tc;
    alarm(30);
    for (unsigned i = 0; i < 64; i++) {
        struct cancel_race r;
        pthread_t thread;
        door_reply_status_t state;
        int service = door_receive_create(0);
        ATF_REQUIRE(service >= 0 && door_async_open_poll(service, 1, &r.ctx) == 0);
        ATF_REQUIRE(door_async_submit(r.ctx, "q", 1, completed, NULL, &r.id) == 0);
        int cap = receive_cap(service);
        ATF_REQUIRE(door_reply_watch(cap, &state) == 0);
        ATF_REQUIRE(pthread_barrier_init(&r.barrier, NULL, 2) == 0);
        ATF_REQUIRE(pthread_create(&thread, NULL, race_cancel, &r) == 0);
        (void)pthread_barrier_wait(&r.barrier);
        int result = door_reply_send(cap, 0, "ok", 2), error = errno;
        ATF_REQUIRE(pthread_join(thread, NULL) == 0);
        ATF_REQUIRE(door_reply_watch(cap, &state) == 0);
        if (result == 0) {
            ATF_REQUIRE(r.result == -1 && (r.error == EALREADY || r.error == ESRCH));
            ATF_REQUIRE(state.drs_state == DOOR_REPLY_COMPLETED && state.drs_error == 0);
        } else {
            ATF_REQUIRE(error == EALREADY && r.result == 0);
            ATF_REQUIRE(state.drs_state == DOOR_REPLY_CLIENT_GONE && state.drs_error == ECANCELED);
        }
        ATF_REQUIRE(pthread_barrier_destroy(&r.barrier) == 0);
        close(cap);
        ATF_REQUIRE(door_async_close(r.ctx) == 0);
        ATF_REQUIRE(door_revoke(service) == 0);
        close(service);
    }
}
ATF_TC_WITHOUT_HEAD(event_right_required);
ATF_TC_BODY(event_right_required, tc)
{
    (void)tc;
    int fd = open("/dev/null", O_WRONLY);
    door_reply_status_t state;
    cap_rights_t rights;
    ATF_REQUIRE(fd >= 0);
    cap_rights_init(&rights, CAP_WRITE);
    ATF_REQUIRE(cap_rights_limit(fd, &rights) == 0);
    ATF_REQUIRE(door_reply_watch(fd, &state) == -1 && errno == ENOTCAPABLE);
    close(fd);
}
ATF_TP_ADD_TCS(tp)
{
    ATF_TP_ADD_TC(tp, async_cancel);
    ATF_TP_ADD_TC(tp, completion_close_live_client);
    ATF_TP_ADD_TC(tp, async_owner_exit);
    ATF_TP_ADD_TC(tp, register_after_receiver_loss);
    ATF_TP_ADD_TC(tp, reply_wins_before_receiver_loss);
    ATF_TP_ADD_TC(tp, service_revoke_preserves_reply);
    ATF_TP_ADD_TC(tp, alias_preserves_watch);
    ATF_TP_ADD_TC(tp, poll_registers_watch);
    ATF_TP_ADD_TC(tp, kqueue_registers_watch);
    ATF_TP_ADD_TC(tp, sync_client_sigkill);
    ATF_TP_ADD_TC(tp, event_right_required);
    ATF_TP_ADD_TC(tp, reply_cancel_single_winner);
    return (atf_no_error());
}
