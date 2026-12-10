/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include "door_raw.h"
#include <sys/event.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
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

struct result {unsigned calls;int status;uint_t count;};
static void
completed(uint64_t id, int status, const void *data, size_t size,
    door_desc_t *fds, uint_t count, void *cookie)
{
    struct result *r = cookie;
    (void)id; (void)data; (void)size;
    r->calls++; r->status = status; r->count = count;
    for (uint_t i = 0; i < count; i++)
        close(fds[i].d_descriptor);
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

static void
collect(door_async_t *ctx, struct result *r, int status)
{
    while (r->calls == 0) {
        ATF_REQUIRE(door_async_dispatch(ctx, 8) >= 0);
        if (r->calls == 0)
            ready(door_async_poll_fd(ctx));
    }
    ATF_REQUIRE(r->calls == 1 && r->status == status);
}

static int
request_reply(int service)
{
    door_received_t request;
    ATF_REQUIRE(door_receive(service, NULL, 0, &request, 0) == 0);
    ATF_REQUIRE(request.dr_reply_fd >= 0);
    return (request.dr_reply_fd);
}

static void
queue_file(struct endpoint *e, int fd)
{
    door_desc_t desc;
    test_init_desc(&desc, fd, DOOR_DESCRIPTOR);
    ATF_REQUIRE(door_send_once_send_desc(e->once, NULL, 0, &desc, 1) == 0);
}

static void
drain(struct endpoint *e)
{
    door_received_t request;
    door_desc_t fd;
    uint_t count;
    ATF_REQUIRE(door_receive_desc(e->service, NULL, 0, &request,
        &fd, 1, &count, 0) == 0);
    ATF_REQUIRE(count == 1 && request.dr_reply_fd == -1);
    close(fd.d_descriptor);
}

/* Queue visibility precedes the async task's final origin reference drop.
 * Wait for that real lifetime boundary, without hiding any non-cycle error. */
static void
queue_after_release(struct endpoint *e, door_desc_t *desc)
{
    struct timespec pause = {0, 1000000};
    for (unsigned i = 0; i < 10000; i++) {
        if (door_send_once_send_desc(e->once, NULL, 0, desc, 1) == 0)
            return;
        ATF_REQUIRE_MSG(errno == ELOOP, "post-release send errno=%d", errno);
        (void)nanosleep(&pause, NULL);
    }
    atf_tc_fail("retained reply graph did not drain after completion release");
}

enum mode {ARRAY_COPY, ARRAY_MOVE, TOKEN_COPY, TOKEN_MOVE, THREE_ARRAY,
    THREE_TOKEN, MIXED_MOVE, FRESH_ARRAY, CONSUME, CONSUMEV, RETAIN_COLLECT,
    RETAIN_CLOSE, REPLY_SELF, REPEATED, EMPTY_REPLY};

static void
manual(enum mode mode)
{
    struct endpoint a = endpoint(), b = endpoint(), c = endpoint();
    struct result result = {0};
    door_async_t *ctx;
    uint64_t id;
    ATF_REQUIRE(door_async_open_poll(a.alias, 4, &ctx) == 0);
    ATF_REQUIRE(door_async_submit_desc(ctx, NULL, 0, completed, &result, &id) == 0);
    int reply = request_reply(a.service);
    if (mode == REPLY_SELF) {
        door_desc_t fd;
        test_init_desc(&fd, reply, DOOR_DESCRIPTOR | DOOR_RELEASE);
        ATF_REQUIRE_ERRNO(ELOOP,
            door_send_once_send_desc(a.once, NULL, 0, &fd, 1) == -1);
        ATF_REQUIRE(fcntl(reply, F_GETFD) >= 0);
        ATF_REQUIRE(door_reply_send(reply, 0, NULL, 0) == 0);
        collect(ctx, &result, 0);
        goto done;
    }
    if (mode == EMPTY_REPLY) {
        ATF_REQUIRE(door_reply_send_cap_array(reply, NULL, 0, NULL, 0) == 0);
        collect(ctx, &result, 0);
        ATF_REQUIRE(result.count == 1);
        goto done;
    }
    bool retained = mode == RETAIN_COLLECT || mode == RETAIN_CLOSE;
    if (!retained)
        queue_file(&b, reply);
    if (mode != FRESH_ARRAY)
        move_receive(&b);
    struct endpoint *source = &b;
    if (mode == THREE_ARRAY || mode == THREE_TOKEN) {
        queue_file(&c, mode == THREE_TOKEN ? b.token : b.array);
        move_receive(&c);
        source = &c;
    }
    int source_fd = mode == TOKEN_COPY || mode == TOKEN_MOVE || mode == THREE_TOKEN ?
        source->token : source->array;
    door_desc_t fds[2];
    bool move = mode == ARRAY_MOVE || mode == TOKEN_MOVE || mode == MIXED_MOVE;
    test_init_desc(&fds[0], source_fd, DOOR_DESCRIPTOR | (move ? DOOR_RELEASE : 0));
    int extra = -1;
    if (mode == MIXED_MOVE) {
        extra = test_make_regular_fd();
        test_init_desc(&fds[1], extra, DOOR_DESCRIPTOR | DOOR_RELEASE);
    }
    if (retained) {
        ATF_REQUIRE(door_reply_send_fds(reply, 0, NULL, 0, fds, 1) == 0);
        ready(door_async_poll_fd(ctx)); /* Task has published the held event. */
        door_desc_t back;
        test_init_desc(&back, reply, DOOR_DESCRIPTOR);
        ATF_REQUIRE_ERRNO(ELOOP,
            door_send_once_send_desc(b.once, NULL, 0, &back, 1) == -1);
        if (mode == RETAIN_COLLECT) {
            collect(ctx, &result, 0);
            ATF_REQUIRE(door_async_dispatch(ctx, 8) == 0);
        } else {
            ATF_REQUIRE(door_async_close(ctx) == 0);
            ctx = NULL;
        }
        queue_after_release(&b, &back);
        claim(&b); drain(&b);
        goto done;
    }
    unsigned repeats = mode == REPEATED ? 20 : 1;
    for (unsigned n = 0; n < repeats; n++) {
        int rc, error;
        if (mode == FRESH_ARRAY) {
            door_cap_array_entry_t entry = {b.service, DOOR_CAP_MOVE_RECEIVE};
            rc = door_reply_send_cap_array(reply, NULL, 0, &entry, 1);
        } else if (mode == CONSUME || mode == CONSUMEV) {
            size_t page = (size_t)getpagesize();
            void *areas[2]; door_ool_source_t sources[2];
            unsigned count = mode == CONSUMEV ? 2 : 1;
            for (unsigned i = 0; i < count; i++) {
                areas[i] = mmap(NULL, page, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANON, -1, 0);
                ATF_REQUIRE(areas[i] != MAP_FAILED);
                memset(areas[i], 0x51, page);
                sources[i] = (door_ool_source_t){areas[i], page};
            }
            rc = mode == CONSUME ? door_reply_send_ool_consume(reply, NULL, 0,
                areas[0], page, fds, 1) : door_reply_send_ool_consumev(reply,
                NULL, 0, sources, count, fds, 1);
            error = errno;
            for (unsigned i = 0; i < count; i++) {
                char resident;
                ATF_REQUIRE(mincore(areas[i], page, &resident) == 0);
                ATF_REQUIRE(((unsigned char *)areas[i])[0] == 0x51);
                ATF_REQUIRE(munmap(areas[i], page) == 0);
            }
            errno = error;
        } else
            rc = door_reply_send_fds(reply, 0, NULL, 0, fds,
                mode == MIXED_MOVE ? 2 : 1);
        error = errno;
        ATF_REQUIRE_MSG(rc == -1 && error == ELOOP,
            "mode=%d reply result=%d errno=%d", mode, rc, error);
        ATF_REQUIRE(fcntl(mode == FRESH_ARRAY ? b.service : source_fd, F_GETFD) >= 0);
        ATF_REQUIRE(door_async_dispatch(ctx, 8) == 0 && result.calls == 0);
    }
    if (extra >= 0) {
        ATF_REQUIRE(fcntl(extra, F_GETFD) >= 0);
        close(extra);
    }
    if (mode != FRESH_ARRAY)
        claim(&b);
    drain(&b);
    if (mode == THREE_ARRAY || mode == THREE_TOKEN) {
        claim(&c); drain(&c);
    }
    ATF_REQUIRE(door_reply_send(reply, 0, NULL, 0) == 0);
    collect(ctx, &result, 0);
done:
    close(reply);
    if (ctx != NULL)
        ATF_REQUIRE(door_async_close(ctx) == 0);
    stop(&c); stop(&b); stop(&a);
}

/* A second service uses the same native completion endpoint. Only its
 * completion anchor closes the first reply's cycle, not its source service. */
static void
shared_completion(bool fresh)
{
    struct endpoint a = endpoint(), b = endpoint(), other = endpoint();
    int completion = (int)raw_op(DOOR_SC_CREATE,
        DOOR_ONEWAY | DOOR_PRIVATE | DOOR_NO_DEPLETION_CB,
        0, DOOR_CREATE_F_COMPLETION, 0, 0);
    ATF_REQUIRE(completion >= 0);
    struct door_ioc_async_call_desc arg = {.diacd_call = {
        .diac_version = DOOR_ABI_VERSION, .diac_flags = DOOR_ASYNC_F_REPLY_DESC,
        .diac_call_id = 11, .diac_completion_fd = completion}};
    ATF_REQUIRE(raw_op(DOOR_SC_ASYNC_CALL_DESC, a.alias,
        (long)(uintptr_t)&arg, 0, 0, 0) == 0);
    arg.diacd_call.diac_call_id = 12;
    ATF_REQUIRE(raw_op(DOOR_SC_ASYNC_CALL_DESC, other.alias,
        (long)(uintptr_t)&arg, 0, 0, 0) == 0);
    int first = request_reply(a.service), second = request_reply(other.service);
    queue_file(&b, second);
    if (!fresh)
        move_receive(&b);
    for (unsigned n = 0; n < 10; n++) {
        int rc;
        if (fresh) {
            door_cap_array_entry_t entry = {b.service, DOOR_CAP_MOVE_RECEIVE};
            rc = door_reply_send_cap_array(first, NULL, 0, &entry, 1);
        } else {
            door_desc_t fd;
            test_init_desc(&fd, b.array, DOOR_DESCRIPTOR | DOOR_RELEASE);
            rc = door_reply_send_fds(first, 0, NULL, 0, &fd, 1);
        }
        int error = errno;
        ATF_REQUIRE_MSG(rc == -1 && error == ELOOP,
            "completion-only cycle: result=%d errno=%d", rc, error);
        ATF_REQUIRE(fcntl(fresh ? b.service : b.array, F_GETFD) >= 0);
    }
    if (!fresh)
        claim(&b);
    drain(&b);
    ATF_REQUIRE(door_reply_send(first, 0, NULL, 0) == 0);
    ATF_REQUIRE(door_reply_send(second, 0, NULL, 0) == 0);
    unsigned seen = 0;
    while (seen != 3) {
        struct door_async_completion result;
        ready(completion);
        ATF_REQUIRE(read(completion, &result, sizeof(result)) == (ssize_t)sizeof(result));
        ATF_REQUIRE(result.dac_status == 0 && result.dac_data_size == 0);
        unsigned bit = result.dac_call_id == 11 ? 1 : result.dac_call_id == 12 ? 2 : 0;
        ATF_REQUIRE(bit != 0 && (seen & bit) == 0);
        seen |= bit;
    }
    close(first); close(second);
    ATF_REQUIRE(door_revoke(completion) == 0); close(completion);
    stop(&other); stop(&b); stop(&a);
}

enum callback_kind {LEGACY_SYNC, LEGACY_ASYNC, RETURN_ARRAY, RETURN_CONSUME,
    RETURN_CONSUMEV, FORWARDED_LEGACY, FORWARDED_ARRAY, FORWARDED_CONSUMEV};
struct callback_state {
    struct endpoint *b;
    enum callback_kind kind;
    int pipe[2], backend;
};
static void
write_record(int fd, const int *record)
{
    ATF_REQUIRE(write(fd, record, 3 * sizeof(*record)) == 3 * (ssize_t)sizeof(*record));
}
static void
read_record(int fd, int *record)
{
    ATF_REQUIRE(read(fd, record, 3 * sizeof(*record)) == 3 * (ssize_t)sizeof(*record));
}
static void
callback(void *cookie, char *data, size_t size, door_desc_t *fds, uint_t count)
{
    struct callback_state *s = cookie;
    (void)fds; (void)count;
    ATF_REQUIRE(size == 1);
    if (data[0] == 'e') {
        int fd = door_reply_export();
        ATF_REQUIRE(fd >= 0);
        int record[3] = {fd, 0, 0};
        write_record(s->pipe[1], record);
        return;
    }
    if (s->backend >= 0) {
        ATF_REQUIRE(door_forward(s->backend, data, size) == 0);
        return;
    }
    if (data[0] == 'p') {
        (void)door_return(NULL, 0, NULL, 0);
        return;
    }
    int rc, error, record[3];
    bool fresh = s->kind == RETURN_ARRAY || s->kind == FORWARDED_ARRAY;
    bool consume = s->kind == RETURN_CONSUME || s->kind == RETURN_CONSUMEV ||
        s->kind == FORWARDED_CONSUMEV;
    door_desc_t fd;
    test_init_desc(&fd, s->b->array, DOOR_DESCRIPTOR | DOOR_RELEASE);
    if (fresh) {
        door_cap_array_entry_t entry = {s->b->service, DOOR_CAP_MOVE_RECEIVE};
        rc = door_return_cap_array(NULL, 0, &entry, 1);
    } else if (consume) {
        size_t page = (size_t)getpagesize();
        void *areas[2]; door_ool_source_t sources[2];
        unsigned n = s->kind == RETURN_CONSUME ? 1 : 2;
        for (unsigned i = 0; i < n; i++) {
            areas[i] = mmap(NULL, page, PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANON, -1, 0);
            ATF_REQUIRE(areas[i] != MAP_FAILED);
            memset(areas[i], 0x51, page);
            sources[i] = (door_ool_source_t){areas[i], page};
        }
        rc = n == 1 ? door_return_ool_consume(NULL, 0, areas[0], page, &fd, 1) :
            door_return_ool_consumev(NULL, 0, sources, n, &fd, 1);
        error = errno;
        for (unsigned i = 0; i < n; i++) {
            char resident;
            ATF_REQUIRE(mincore(areas[i], page, &resident) == 0);
            ATF_REQUIRE(((unsigned char *)areas[i])[0] == 0x51);
            ATF_REQUIRE(munmap(areas[i], page) == 0);
        }
        errno = error;
    } else
        rc = door_return(NULL, 0, &fd, 1);
    error = errno;
    record[0] = rc; record[1] = error;
    record[2] = fcntl(fresh ? s->b->service : s->b->array, F_GETFD);
    write_record(s->pipe[1], record);
    if (fresh || consume) {
        ATF_REQUIRE_MSG(rc == -1 && error == ELOOP,
            "bound kind=%d result=%d errno=%d", s->kind, rc, error);
        /* Explicit RETURN rejection preserves TLS and the current callback. */
        (void)door_return(NULL, 0, NULL, 0);
    }
}

static void
bound(enum callback_kind kind)
{
    struct endpoint b = endpoint();
    struct callback_state root = {.b = &b, .kind = kind, .backend = -1};
    ATF_REQUIRE(pipe(root.pipe) == 0);
    struct callback_state back = root;
    bool forwarded = kind >= FORWARDED_LEGACY;
    if (forwarded) {
        root.backend = door_create(callback, &back, DOOR_ALLOW_FORWARD | DOOR_ALLOW_DEFER);
        ATF_REQUIRE(root.backend >= 0);
    }
    int service = door_create(callback, &root, DOOR_ALLOW_FORWARD | DOOR_ALLOW_DEFER);
    ATF_REQUIRE(service >= 0);
    door_async_t *ctx;
    ATF_REQUIRE(door_async_open_poll(service, 4, &ctx) == 0);
    struct result first_result = {0}, second_result = {0};
    uint64_t id;
    ATF_REQUIRE(door_async_submit_desc(ctx, "e", 1, completed, &first_result, &id) == 0);
    int record[3]; read_record(root.pipe[0], record);
    int exported = record[0];
    queue_file(&b, exported);
    bool fresh = kind == RETURN_ARRAY || kind == FORWARDED_ARRAY;
    if (!fresh)
        move_receive(&b);
    int expected = kind == LEGACY_SYNC || kind == LEGACY_ASYNC || kind == FORWARDED_LEGACY ? ELOOP : 0;
    if (kind == LEGACY_SYNC) {
        char metadata = 'r', reply[8];
        door_arg_t arg = {.data_ptr = &metadata, .data_size = 1,
            .rbuf = reply, .rsize = sizeof(reply)};
        ATF_REQUIRE_ERRNO(ELOOP, door_call(service, &arg) == -1);
    } else {
        ATF_REQUIRE(door_async_submit_desc(ctx, "r", 1, completed, &second_result, &id) == 0);
        collect(ctx, &second_result, expected);
    }
    read_record(root.pipe[0], record);
    ATF_REQUIRE(record[2] >= 0);
    if (kind == LEGACY_SYNC)
        ATF_REQUIRE(record[0] == -1 && record[1] == ELOOP);
    if (!fresh)
        claim(&b);
    drain(&b);
    ATF_REQUIRE(door_reply_send(exported, 0, NULL, 0) == 0);
    collect(ctx, &first_result, 0);
    struct result recovery = {0};
    ATF_REQUIRE(door_async_submit_desc(ctx, "p", 1, completed, &recovery, &id) == 0);
    collect(ctx, &recovery, 0);
    close(exported);
    ATF_REQUIRE(door_async_close(ctx) == 0);
    ATF_REQUIRE(door_revoke(service) == 0); close(service);
    if (root.backend >= 0) {
        ATF_REQUIRE(door_revoke(root.backend) == 0); close(root.backend);
    }
    close(root.pipe[0]); close(root.pipe[1]); stop(&b);
}

#define CASE(name, value) \
ATF_TC_WITHOUT_HEAD(name); \
ATF_TC_BODY(name, tc) { (void)tc; manual(value); }
CASE(detached_array_copy, ARRAY_COPY)
CASE(detached_array_move, ARRAY_MOVE)
CASE(detached_token_copy, TOKEN_COPY)
CASE(detached_token_move, TOKEN_MOVE)
CASE(detached_three_arrays, THREE_ARRAY)
CASE(detached_three_tokens, THREE_TOKEN)
CASE(detached_mixed_move, MIXED_MOVE)
CASE(detached_fresh_owner_preserved, FRESH_ARRAY)
CASE(detached_consume_preserved, CONSUME)
CASE(detached_consumev_preserved, CONSUMEV)
CASE(retained_completion_collect, RETAIN_COLLECT)
CASE(retained_completion_close, RETAIN_CLOSE)
CASE(reply_fd_self_cycle, REPLY_SELF)
CASE(repeated_detached_rejection, REPEATED)
CASE(empty_array_reply, EMPTY_REPLY)
#define BOUND_CASE(name, value) \
ATF_TC_WITHOUT_HEAD(name); \
ATF_TC_BODY(name, tc) { (void)tc; bound(value); }
BOUND_CASE(legacy_sync_return, LEGACY_SYNC)
BOUND_CASE(legacy_async_return, LEGACY_ASYNC)
BOUND_CASE(bound_array_preserves_callback, RETURN_ARRAY)
BOUND_CASE(bound_consume_preserves_callback, RETURN_CONSUME)
BOUND_CASE(bound_consumev_preserves_callback, RETURN_CONSUMEV)
BOUND_CASE(forwarded_legacy_return, FORWARDED_LEGACY)
BOUND_CASE(forwarded_array_preserves_callback, FORWARDED_ARRAY)
BOUND_CASE(forwarded_consumev_preserves_callback, FORWARDED_CONSUMEV)
ATF_TC_WITHOUT_HEAD(shared_completion_partial_rollback);
ATF_TC_BODY(shared_completion_partial_rollback, tc) { (void)tc; shared_completion(false); }
ATF_TC_WITHOUT_HEAD(shared_completion_fresh_owner);
ATF_TC_BODY(shared_completion_fresh_owner, tc) { (void)tc; shared_completion(true); }
ATF_TP_ADD_TCS(tp)
{
#define ADD(name) ATF_TP_ADD_TC(tp, name)
    ADD(detached_array_copy); ADD(detached_array_move);
    ADD(detached_token_copy); ADD(detached_token_move);
    ADD(detached_three_arrays); ADD(detached_three_tokens);
    ADD(detached_mixed_move); ADD(detached_fresh_owner_preserved);
    ADD(detached_consume_preserved); ADD(detached_consumev_preserved);
    ADD(retained_completion_collect); ADD(retained_completion_close);
    ADD(reply_fd_self_cycle); ADD(repeated_detached_rejection); ADD(empty_array_reply);
    ADD(legacy_sync_return); ADD(legacy_async_return);
    ADD(bound_array_preserves_callback); ADD(bound_consume_preserves_callback);
    ADD(bound_consumev_preserves_callback); ADD(forwarded_legacy_return);
    ADD(forwarded_array_preserves_callback); ADD(forwarded_consumev_preserves_callback);
    ADD(shared_completion_partial_rollback); ADD(shared_completion_fresh_owner);
    return (atf_no_error());
}
