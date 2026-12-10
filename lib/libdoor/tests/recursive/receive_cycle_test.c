/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <unistd.h>

struct endpoint {
    int service, alias, once, array, token;
};

static struct endpoint
endpoint(void)
{
    struct endpoint e = {-1, -1, -1, -1, -1};
    alarm(30);
    e.service = door_receive_create_desc(DOOR_ALLOW_FORWARD);
    ATF_REQUIRE(e.service >= 0);
    e.alias = dup(e.service);
    e.once = door_send_once_create(e.service, 0);
    ATF_REQUIRE(e.alias >= 0 && e.once >= 0);
    return (e);
}

static void
move_receive(struct endpoint *e)
{
    door_cap_array_entry_t in = {e->service, DOOR_CAP_MOVE_RECEIVE}, out;
    uint_t count;
    e->array = door_cap_array_create(&in, 1);
    ATF_REQUIRE_MSG(e->array >= 0, "create errno=%d", errno);
    e->service = -1;
    ATF_REQUIRE(door_cap_array_unpack(e->array, &out, 1, &count) == 0);
    ATF_REQUIRE(count == 1 && out.dca_disposition == DOOR_CAP_MOVE_RECEIVE);
    e->token = out.dca_fd;
}

static void
claim(struct endpoint *e)
{
    e->service = door_receive_backup_claim(e->token);
    ATF_REQUIRE_MSG(e->service >= 0, "claim errno=%d", errno);
}

static void
stop(struct endpoint *e)
{
    if (e->service >= 0) {
        ATF_REQUIRE(door_revoke(e->service) == 0);
        close(e->service);
    }
    if (e->array >= 0)
        close(e->array);
    if (e->token >= 0)
        close(e->token);
    close(e->once);
    close(e->alias);
}

static int
send_resource(struct endpoint *target, struct endpoint *source, bool direct,
    bool move, bool duplicate)
{
    door_desc_t fds[2];
    int fd = direct ? source->token : source->array;
    test_init_desc(&fds[0], fd, DOOR_DESCRIPTOR | (move ? DOOR_RELEASE : 0));
    fds[1] = fds[0];
    return (door_send_once_send_desc(target->once, NULL, 0, fds,
        duplicate ? 2 : 1));
}

static void
receive_resource(struct endpoint *e, uint_t expected)
{
    door_received_t request;
    door_desc_t fds[4];
    uint_t count;
    ATF_REQUIRE(door_receive_desc(e->service, NULL, 0, &request,
        fds, 4, &count, 0) == 0);
    ATF_REQUIRE(count == expected && request.dr_reply_fd == -1);
    for (uint_t i = 0; i < count; i++)
        close(fds[i].d_descriptor);
}

static void
unspent(struct endpoint *e)
{
    door_send_once_info_t info;
    ATF_REQUIRE(door_send_once_info(e->once, &info) == 0);
    ATF_REQUIRE(info.dsoi_state == DOOR_SEND_ONCE_READY);
}

static void
completed(uint64_t id, int status, const void *data, size_t size,
    door_desc_t *fds, uint_t count, void *cookie)
{
    (void)id; (void)status; (void)data; (void)size;
    (void)fds; (void)count;
    unsigned *calls = cookie;
    (*calls)++;
}

enum mode {
    TWO_ARRAY, TWO_TOKEN, THREE_ARRAY, THREE_TOKEN, SELF_ARRAY, SELF_TOKEN,
    MOVE_ARRAY, MOVE_TOKEN, DUP_ARRAY, DUP_TOKEN, RECEIVE_RETRY, REVOKE_RELEASE,
    CAPACITY_RELEASE, FRESH_SEND, FRESH_CALL, FRESH_ASYNC, ACYCLIC_ARRAY,
    ACYCLIC_TOKEN, EMPTY_ARRAY, MIXED_MOVE, REPEATED
};

static void
local(enum mode mode)
{
    struct endpoint a = endpoint(), b = endpoint(), c = endpoint();
    bool direct = mode == TWO_TOKEN || mode == THREE_TOKEN || mode == SELF_TOKEN ||
        mode == MOVE_TOKEN || mode == DUP_TOKEN || mode == ACYCLIC_TOKEN;
    bool moving = mode == MOVE_ARRAY || mode == MOVE_TOKEN;
    bool duplicate = mode == DUP_ARRAY || mode == DUP_TOKEN;
    unsigned calls = 0;
    door_async_t *ctx = NULL;
    if (mode == FRESH_ASYNC)
        ATF_REQUIRE(door_async_open_poll(a.alias, 4, &ctx) == 0);
    move_receive(&a);
    if (mode == EMPTY_ARRAY) {
        int array = door_cap_array_create(NULL, 0);
        ATF_REQUIRE(array >= 0);
        door_desc_t fd;
        test_init_desc(&fd, array, DOOR_DESCRIPTOR);
        ATF_REQUIRE(door_send_once_send_desc(a.once, NULL, 0, &fd, 1) == 0);
        claim(&a);
        receive_resource(&a, 1);
        close(array);
        goto done;
    }
    if (mode == SELF_ARRAY || mode == SELF_TOKEN) {
        ATF_REQUIRE_ERRNO(ELOOP, send_resource(&a, &a, direct, false, false) == -1);
        unspent(&a);
        claim(&a);
        goto done;
    }
    if (mode == ACYCLIC_ARRAY || mode == ACYCLIC_TOKEN) {
        ATF_REQUIRE(send_resource(&b, &a, direct, false, false) == 0);
        receive_resource(&b, 1);
        claim(&a);
        goto done;
    }
    if (mode == CAPACITY_RELEASE) {
        ATF_REQUIRE(door_setparam(b.service, DOOR_PARAM_DESC_MAX, 0) == 0);
        ATF_REQUIRE_ERRNO(ENFILE, send_resource(&b, &a, direct, false, false) == -1);
        unspent(&b);
        move_receive(&b);
        ATF_REQUIRE(send_resource(&a, &b, direct, false, false) == 0);
        claim(&a);
        receive_resource(&a, 1);
        claim(&b);
        goto done;
    }
    ATF_REQUIRE(send_resource(&b, &a, direct, false, duplicate) == 0);
    if (mode == FRESH_SEND || mode == FRESH_CALL || mode == FRESH_ASYNC) {
        door_cap_array_entry_t entry = {b.service, DOOR_CAP_MOVE_RECEIVE};
        int rc, error, admitted = -1;
        uint64_t id = 99;
        if (mode == FRESH_SEND)
            rc = door_send_once_send_cap_array(a.once, NULL, 0, &entry, 1);
        else if (mode == FRESH_CALL) {
            char reply[8];
            door_arg_t arg = {.rbuf = reply, .rsize = sizeof(reply)};
            rc = door_call_cap_array(a.alias, &arg, &entry, 1, &admitted);
        } else
            rc = door_async_submit_cap_array(ctx, NULL, 0, &entry, 1,
                completed, &calls, &id);
        error = errno;
        ATF_REQUIRE_MSG(rc == -1 && error == ELOOP,
            "fresh mode=%d result=%d errno=%d", mode, rc, error);
        ATF_REQUIRE(fcntl(b.service, F_GETFD) >= 0);
        if (mode == FRESH_CALL)
            ATF_REQUIRE(admitted == 0);
        if (mode == FRESH_ASYNC) {
            ATF_REQUIRE(id == 0 && door_async_dispatch(ctx, 4) == 0 && calls == 0);
            ATF_REQUIRE(door_async_close(ctx) == 0);
        }
        unspent(&a);
        receive_resource(&b, 1);
        claim(&a);
        goto done;
    }
    move_receive(&b);
    struct endpoint *source = &b;
    if (mode == THREE_ARRAY || mode == THREE_TOKEN) {
        ATF_REQUIRE(send_resource(&c, &b, direct, false, false) == 0);
        move_receive(&c);
        source = &c;
    }
    if (mode == MIXED_MOVE) {
        int fd = test_make_regular_fd();
        door_desc_t fds[2];
        test_init_desc(&fds[0], b.array, DOOR_DESCRIPTOR | DOOR_RELEASE);
        test_init_desc(&fds[1], fd, DOOR_DESCRIPTOR | DOOR_RELEASE);
        ATF_REQUIRE_ERRNO(ELOOP,
            door_send_once_send_desc(a.once, NULL, 0, fds, 2) == -1);
        ATF_REQUIRE(fcntl(fd, F_GETFD) >= 0 && fcntl(b.array, F_GETFD) >= 0);
        close(fd);
    } else {
        unsigned repeats = mode == REPEATED ? 50 : 1;
        for (unsigned i = 0; i < repeats; i++) {
            ATF_REQUIRE_ERRNO(ELOOP,
                send_resource(&a, source, direct, moving, false) == -1);
            unspent(&a);
            ATF_REQUIRE(fcntl(direct ? source->token : source->array, F_GETFD) >= 0);
        }
    }
    unspent(&a);
    if (mode == REVOKE_RELEASE) {
        claim(&b);
        ATF_REQUIRE(door_revoke(b.service) == 0);
        close(b.service);
        b.service = -1;
        /* Revocation drains the queued bundle; stale token is still a file. */
        ATF_REQUIRE(send_resource(&a, &b, direct, false, false) == 0);
        claim(&a);
        receive_resource(&a, 1);
        goto done;
    }
    claim(&b);
    receive_resource(&b, duplicate ? 2 : 1);
    if (mode == THREE_ARRAY || mode == THREE_TOKEN) {
        claim(&c);
        receive_resource(&c, 1);
    }
    /* Draining removes the edge even if sender aliases/arrays remain open. */
    ATF_REQUIRE(send_resource(&a, source, direct, false, false) == 0);
    claim(&a);
    receive_resource(&a, 1);
done:
    stop(&c); stop(&b); stop(&a);
}

struct forwarding {
    struct endpoint *a, *b;
    unsigned kind;
};

static void
relay(void *cookie, char *data, size_t size, door_desc_t *fds, uint_t count)
{
    struct forwarding *f = cookie;
    (void)data; (void)size; (void)fds; (void)count;
    int rc, result[3];
    if (f->kind == 2) {
        door_cap_array_entry_t entry = {f->b->service, DOOR_CAP_MOVE_RECEIVE};
        rc = door_forward_cap_array(f->a->alias, NULL, 0, &entry, 1);
    } else {
        door_forward_resource_t resource = {
            .dfr_fd = f->kind == 1 ? f->b->token : f->b->array,
            .dfr_flags = f->kind == 1 ? 0 : DOOR_FORWARD_RESOURCE_CAP_ARRAY
        };
        if (f->kind == 3)
            resource.dfr_flags |= DOOR_FORWARD_RESOURCE_MOVE;
        rc = door_forward_resources(f->a->alias, NULL, 0, &resource, 1);
    }
    result[0] = rc;
    result[1] = errno;
    result[2] = fcntl(f->kind == 2 ? f->b->service :
        f->kind == 1 ? f->b->token : f->b->array, F_GETFD);
    /* Failed forward leaves the callback able to reply normally. */
    (void)door_return((char *)result, sizeof(result), NULL, 0);
}

static void
forwarding(unsigned kind)
{
    struct endpoint a = endpoint(), b = endpoint();
    move_receive(&a);
    ATF_REQUIRE(send_resource(&b, &a, false, false, false) == 0);
    if (kind != 2)
        move_receive(&b);
    struct forwarding f = {&a, &b, kind};
    int service = door_create(relay, &f, DOOR_ALLOW_FORWARD);
    ATF_REQUIRE(service >= 0);
    int result[3] = {0};
    door_arg_t arg = {.rbuf = (char *)result, .rsize = sizeof(result)};
    ATF_REQUIRE(door_call(service, &arg) == 0 && arg.data_size == sizeof(result));
    ATF_REQUIRE(result[0] == -1 && result[1] == ELOOP && result[2] >= 0);
    ATF_REQUIRE(door_revoke(service) == 0);
    close(service);
    if (kind != 2)
        claim(&b);
    receive_resource(&b, 1);
    claim(&a);
    stop(&b); stop(&a);
}

static void
ordinary_call(bool async)
{
    struct endpoint a = endpoint(), b = endpoint();
    move_receive(&a);
    ATF_REQUIRE(send_resource(&b, &a, false, false, false) == 0);
    move_receive(&b);
    door_desc_t fd;
    test_init_desc(&fd, b.array, DOOR_DESCRIPTOR | DOOR_RELEASE);
    if (async) {
        door_async_t *ctx;
        unsigned calls = 0;
        uint64_t id = 99;
        ATF_REQUIRE(door_async_open_poll(a.alias, 4, &ctx) == 0);
        ATF_REQUIRE_ERRNO(ELOOP, door_async_submit_fds(ctx, NULL, 0,
            &fd, 1, completed, &calls, &id) == -1);
        ATF_REQUIRE(id == 0 && door_async_dispatch(ctx, 4) == 0 && calls == 0);
        ATF_REQUIRE(door_async_close(ctx) == 0);
    } else {
        char reply[8];
        door_arg_t arg = {.desc_ptr = &fd, .desc_num = 1,
            .rbuf = reply, .rsize = sizeof(reply)};
        ATF_REQUIRE_ERRNO(ELOOP, door_call(a.alias, &arg) == -1);
    }
    ATF_REQUIRE(fcntl(b.array, F_GETFD) >= 0);
    claim(&b); receive_resource(&b, 1); claim(&a);
    stop(&b); stop(&a);
}

struct job {
    struct endpoint *target, *source;
    pthread_barrier_t *barrier;
    int result, error;
};

static void *
submit(void *arg)
{
    struct job *j = arg;
    int rc = pthread_barrier_wait(j->barrier);
    ATF_REQUIRE(rc == 0 || rc == PTHREAD_BARRIER_SERIAL_THREAD);
    j->result = send_resource(j->target, j->source, false, false, false);
    j->error = errno;
    return (NULL);
}

static void
opposite(void)
{
    struct endpoint a = endpoint(), b = endpoint();
    move_receive(&a); move_receive(&b);
    pthread_barrier_t barrier;
    ATF_REQUIRE(pthread_barrier_init(&barrier, NULL, 2) == 0);
    struct job x = {&a, &b, &barrier, -2, 0};
    struct job y = {&b, &a, &barrier, -2, 0};
    pthread_t tx, ty;
    ATF_REQUIRE(pthread_create(&tx, NULL, submit, &x) == 0);
    ATF_REQUIRE(pthread_create(&ty, NULL, submit, &y) == 0);
    ATF_REQUIRE(pthread_join(tx, NULL) == 0 && pthread_join(ty, NULL) == 0);
    ATF_REQUIRE((x.result == 0) != (y.result == 0));
    ATF_REQUIRE((x.result == -1 && x.error == ELOOP) ||
        (y.result == -1 && y.error == ELOOP));
    claim(&a); claim(&b);
    receive_resource(x.result == 0 ? &a : &b, 1);
    ATF_REQUIRE(pthread_barrier_destroy(&barrier) == 0);
    stop(&b); stop(&a);
}

#define CASE(name, value) \
ATF_TC_WITHOUT_HEAD(name); \
ATF_TC_BODY(name, tc) { (void)tc; local(value); }
CASE(two_arrays, TWO_ARRAY)
CASE(two_tokens, TWO_TOKEN)
CASE(three_arrays, THREE_ARRAY)
CASE(three_tokens, THREE_TOKEN)
CASE(self_array, SELF_ARRAY)
CASE(self_token, SELF_TOKEN)
CASE(move_array_preserved, MOVE_ARRAY)
CASE(move_token_preserved, MOVE_TOKEN)
CASE(duplicate_arrays, DUP_ARRAY)
CASE(duplicate_tokens, DUP_TOKEN)
CASE(receive_releases_reservation, RECEIVE_RETRY)
CASE(revoke_releases_reservation, REVOKE_RELEASE)
CASE(failed_capacity_releases_reservation, CAPACITY_RELEASE)
CASE(fresh_send_preserves_owner, FRESH_SEND)
CASE(fresh_call_preserves_owner, FRESH_CALL)
CASE(fresh_async_preserves_owner, FRESH_ASYNC)
CASE(acyclic_array, ACYCLIC_ARRAY)
CASE(acyclic_token, ACYCLIC_TOKEN)
CASE(empty_array, EMPTY_ARRAY)
CASE(mixed_move_preserved, MIXED_MOVE)
CASE(repeated_rejection, REPEATED)
ATF_TC_WITHOUT_HEAD(opposite_admission_race);
ATF_TC_BODY(opposite_admission_race, tc) { (void)tc; opposite(); }
#define FORWARD_CASE(name, value) \
ATF_TC_WITHOUT_HEAD(name); \
ATF_TC_BODY(name, tc) { (void)tc; forwarding(value); }
FORWARD_CASE(forward_array, 0)
FORWARD_CASE(forward_token, 1)
FORWARD_CASE(forward_fresh_owner_preserved, 2)
FORWARD_CASE(forward_move_preserved, 3)
ATF_TC_WITHOUT_HEAD(sync_call_preserved);
ATF_TC_BODY(sync_call_preserved, tc) { (void)tc; ordinary_call(false); }
ATF_TC_WITHOUT_HEAD(async_call_preserved);
ATF_TC_BODY(async_call_preserved, tc) { (void)tc; ordinary_call(true); }
ATF_TP_ADD_TCS(tp)
{
#define ADD(name) ATF_TP_ADD_TC(tp, name)
    ADD(two_arrays); ADD(two_tokens); ADD(three_arrays); ADD(three_tokens);
    ADD(self_array); ADD(self_token); ADD(move_array_preserved);
    ADD(move_token_preserved); ADD(duplicate_arrays); ADD(duplicate_tokens);
    ADD(receive_releases_reservation); ADD(revoke_releases_reservation);
    ADD(failed_capacity_releases_reservation); ADD(fresh_send_preserves_owner);
    ADD(fresh_call_preserves_owner); ADD(fresh_async_preserves_owner);
    ADD(acyclic_array); ADD(acyclic_token); ADD(empty_array);
    ADD(mixed_move_preserved); ADD(repeated_rejection); ADD(opposite_admission_race);
    ADD(forward_array); ADD(forward_token); ADD(forward_fresh_owner_preserved);
    ADD(forward_move_preserved); ADD(sync_call_preserved); ADD(async_call_preserved);
    return (atf_no_error());
}
