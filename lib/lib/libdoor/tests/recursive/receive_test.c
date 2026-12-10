/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include "door_raw.h"

#include <sys/event.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct result {
	uint64_t id;
	unsigned count;
	int status;
	size_t size;
	char data[64];
};

static void
complete(uint64_t id, int status, const void *data, size_t size, void *cookie)
{
	struct result *r = cookie;

	ATF_REQUIRE_EQ(id, r->id);
	ATF_REQUIRE_EQ(r->count++, 0);
	ATF_REQUIRE(size <= sizeof(r->data));
	r->status = status;
	r->size = size;
	if (size != 0)
		memcpy(r->data, data, size);
}

static int
receiver(void)
{
	int fd;

	alarm(20);
	fd = door_receive_create(0);
	ATF_REQUIRE_MSG(fd >= 0, "receive create: %s", strerror(errno));
	return (fd);
}

static void
start(int fd, door_async_t **ctx, struct result *r)
{
	memset(r, 0, sizeof(*r));
	ATF_REQUIRE(door_async_open_poll(fd, 1, ctx) == 0);
	ATF_REQUIRE(door_async_submit(*ctx, "hello", 5, complete, r, &r->id) == 0);
}

static void
wait_result(door_async_t *ctx, struct result *r)
{
	struct pollfd p = { .fd = door_async_poll_fd(ctx), .events = POLLIN };

	while (r->count == 0) {
		ATF_REQUIRE(door_async_dispatch(ctx, 64) >= 0);
		if (r->count == 0)
			ATF_REQUIRE(poll(&p, 1, 5000) == 1);
	}
}

static void
cleanup(int fd, door_async_t *ctx)
{
	if (ctx != NULL)
		ATF_REQUIRE(door_async_close(ctx) == 0);
	ATF_REQUIRE(door_revoke(fd) == 0);
	ATF_REQUIRE(close(fd) == 0);
}

static void
answer(door_received_t *request, const void *data, size_t size)
{
	ATF_REQUIRE((fcntl(request->dr_reply_fd, F_GETFD) & FD_CLOEXEC) != 0);
	ATF_REQUIRE(door_reply_send(request->dr_reply_fd, 0, data, size) == 0);
	ATF_REQUIRE(close(request->dr_reply_fd) == 0);
}

ATF_TC_WITHOUT_HEAD(nonblocking_and_binding);
ATF_TC_BODY(nonblocking_and_binding, tc)
{
	int fd = receiver();
	door_received_t request;
	char data[64];

	(void)tc;
	ATF_REQUIRE_ERRNO(EAGAIN,
	    door_receive(fd, data, sizeof(data), &request, DOOR_RECEIVE_NONBLOCK) == -1);
	ATF_REQUIRE_EQ(request.dr_reply_fd, -1);
	/* Manual receivers have no callback entry in libdoor. */
	ATF_REQUIRE_ERRNO(EBADF, door_bind(fd) == -1);

	/* The kernel must independently reject a worker binding. */
	ATF_REQUIRE_ERRNO(EOPNOTSUPP,
	    raw_op(DOOR_SC_BIND, fd, 0, 0, 0, 0) == -1);
	ATF_REQUIRE_ERRNO(EINVAL, door_receive_create(DOOR_ONEWAY) == -1);
	cleanup(fd, NULL);
}

ATF_TC_WITHOUT_HEAD(native_async_and_credentials);
ATF_TC_BODY(native_async_and_credentials, tc)
{
	int fd = receiver();
	door_async_t *ctx;
	struct result result;
	door_received_t request;
	char data[64];

	(void)tc;
	start(fd, &ctx, &result);
	ATF_REQUIRE(door_receive(fd, data, sizeof(data), &request, 0) == 0);
	ATF_REQUIRE_EQ(request.dr_size, 5);
	ATF_REQUIRE(memcmp(data, "hello", 5) == 0);
	ATF_REQUIRE_EQ(request.dr_cred.dc_pid, getpid());
	ATF_REQUIRE_EQ(request.dr_cred.dc_euid, geteuid());
	answer(&request, data, request.dr_size);
	wait_result(ctx, &result);
	ATF_REQUIRE_EQ(result.status, 0);
	ATF_REQUIRE_EQ(result.size, 5);
	ATF_REQUIRE(memcmp(result.data, "hello", 5) == 0);
	cleanup(fd, ctx);
}

struct caller { int fd, result, error; char data[64]; size_t size; };

static void *
call_sync(void *cookie)
{
	struct caller *caller = cookie;
	char data[] = "sync";
	door_arg_t arg = { .data_ptr = data, .data_size = 4,
	    .rbuf = caller->data, .rsize = sizeof(caller->data) };

	caller->result = door_call(caller->fd, &arg);
	caller->error = errno;
	caller->size = arg.data_size;
	return (NULL);
}

ATF_TC_WITHOUT_HEAD(sync_without_worker);
ATF_TC_BODY(sync_without_worker, tc)
{
	struct caller caller = { .fd = receiver() };
	pthread_t thread;
	door_received_t request;
	char data[64];

	(void)tc;
	ATF_REQUIRE(pthread_create(&thread, NULL, call_sync, &caller) == 0);
	ATF_REQUIRE(door_receive(caller.fd, data, sizeof(data), &request, 0) == 0);
	ATF_REQUIRE_EQ(request.dr_size, 4);
	answer(&request, "reply", 5);
	ATF_REQUIRE(pthread_join(thread, NULL) == 0);
	ATF_REQUIRE_MSG(caller.result == 0, "sync: %s", strerror(caller.error));
	ATF_REQUIRE_EQ(caller.size, 5);
	ATF_REQUIRE(memcmp(caller.data, "reply", 5) == 0);
	cleanup(caller.fd, NULL);
}

ATF_TC_WITHOUT_HEAD(buffer_and_copyout_rollback);
ATF_TC_BODY(buffer_and_copyout_rollback, tc)
{
	int fd = receiver();
	door_async_t *ctx;
	struct result result;
	door_received_t request;
	char data[64];

	(void)tc;
	start(fd, &ctx, &result);
	ATF_REQUIRE_ERRNO(EMSGSIZE,
	    door_receive(fd, data, 1, &request, DOOR_RECEIVE_NONBLOCK) == -1);
	ATF_REQUIRE_EQ(request.dr_size, 5);
	ATF_REQUIRE_EQ(request.dr_reply_fd, -1);
	ATF_REQUIRE_ERRNO(EFAULT,
	    door_receive(fd, (void *)1, sizeof(data), &request, 0) == -1);
	ATF_REQUIRE(door_receive(fd, data, sizeof(data), &request, 0) == 0);
	answer(&request, data, request.dr_size);
	wait_result(ctx, &result);
	ATF_REQUIRE_EQ(result.status, 0);
	cleanup(fd, ctx);
}

ATF_TC_WITHOUT_HEAD(metadata_copyout_rollback);
ATF_TC_BODY(metadata_copyout_rollback, tc)
{
	int fd = receiver();
	door_async_t *ctx;
	struct result result;
	struct door_ioc_receive *arg;
	door_received_t request;
	char data[64];
	size_t page = (size_t)getpagesize();

	(void)tc;
	start(fd, &ctx, &result);
	arg = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
	ATF_REQUIRE(arg != MAP_FAILED);
	memset(arg, 0, sizeof(*arg));
	arg->direc_version = DOOR_ABI_VERSION;
	arg->direc_ptr = (uintptr_t)data;
	arg->direc_capacity = sizeof(data);
	ATF_REQUIRE(mprotect(arg, page, PROT_READ) == 0);
	ATF_REQUIRE_ERRNO(EFAULT, __syscall((quad_t)SYS_door, DOOR_SC_RECEIVE,
	    (long)fd, (long)(uintptr_t)arg, 0, 0, 0) == -1);
	ATF_REQUIRE(munmap(arg, page) == 0);
	ATF_REQUIRE(door_receive(fd, data, sizeof(data), &request, 0) == 0);
	answer(&request, data, request.dr_size);
	wait_result(ctx, &result);
	ATF_REQUIRE_EQ(result.status, 0);
	cleanup(fd, ctx);
}

ATF_TC_WITHOUT_HEAD(emfile_rollback);
ATF_TC_BODY(emfile_rollback, tc)
{
	int fd = receiver(), files[128], count = 0;
	door_async_t *ctx;
	struct result result;
	struct rlimit saved, limit;
	door_received_t request;
	char data[64];

	(void)tc;
	start(fd, &ctx, &result);
	ATF_REQUIRE(getrlimit(RLIMIT_NOFILE, &saved) == 0);
	limit = saved;
	if (limit.rlim_cur > 64)
		limit.rlim_cur = 64;
	ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &limit) == 0);
	while (count < 128) {
		int extra = open("/dev/null", O_RDONLY);

		if (extra == -1)
			break;
		files[count++] = extra;
	}
	ATF_REQUIRE(count < 128 && errno == EMFILE);
	ATF_REQUIRE_ERRNO(EMFILE,
	    door_receive(fd, data, sizeof(data), &request, 0) == -1);
	while (count != 0)
		close(files[--count]);
	ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &saved) == 0);
	ATF_REQUIRE(door_receive(fd, data, sizeof(data), &request, 0) == 0);
	answer(&request, data, request.dr_size);
	wait_result(ctx, &result);
	ATF_REQUIRE_EQ(result.status, 0);
	cleanup(fd, ctx);
}

ATF_TC_WITHOUT_HEAD(cancel_pending);
ATF_TC_BODY(cancel_pending, tc)
{
	int fd = receiver();
	door_async_t *ctx;
	struct result result;
	door_received_t request;
	char data[64];

	(void)tc;
	start(fd, &ctx, &result);
	ATF_REQUIRE(door_async_cancel(ctx, result.id) == 0);
	wait_result(ctx, &result);
	ATF_REQUIRE_EQ(result.status, ECANCELED);
	ATF_REQUIRE_ERRNO(EAGAIN,
	    door_receive(fd, data, sizeof(data), &request, DOOR_RECEIVE_NONBLOCK) == -1);
	cleanup(fd, ctx);
}

ATF_TC_WITHOUT_HEAD(revoke_before_receive);
ATF_TC_BODY(revoke_before_receive, tc)
{
	int fd = receiver();
	door_async_t *ctx;
	struct result result;
	door_received_t request;
	char data[64];

	(void)tc;
	start(fd, &ctx, &result);
	ATF_REQUIRE(door_revoke(fd) == 0);
	wait_result(ctx, &result);
	ATF_REQUIRE_EQ(result.status, EBADF);
	ATF_REQUIRE_ERRNO(EBADF, door_receive(fd, data, sizeof(data), &request, 0) == -1);
	ATF_REQUIRE(door_async_close(ctx) == 0);
	close(fd);
}

ATF_TC_WITHOUT_HEAD(revoke_after_receive);
ATF_TC_BODY(revoke_after_receive, tc)
{
	int fd = receiver();
	door_async_t *ctx;
	struct result result;
	door_received_t request;
	char data[64];

	(void)tc;
	start(fd, &ctx, &result);
	ATF_REQUIRE(door_receive(fd, data, sizeof(data), &request, 0) == 0);
	ATF_REQUIRE(door_revoke(fd) == 0);
	answer(&request, data, request.dr_size);
	wait_result(ctx, &result);
	ATF_REQUIRE_EQ(result.status, 0);
	ATF_REQUIRE(door_async_close(ctx) == 0);
	close(fd);
}

ATF_TC_WITHOUT_HEAD(readiness_and_eof);
ATF_TC_BODY(readiness_and_eof, tc)
{
	int fd = receiver(), kq = kqueue();
	door_async_t *ctx;
	struct result result;
	door_received_t request;
	struct pollfd p = { .fd = fd, .events = POLLIN };
	struct kevent change, event;
	struct timespec zero = {0};
	char data[64];

	(void)tc;
	ATF_REQUIRE(kq >= 0);
	EV_SET(&change, fd, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, NULL);
	ATF_REQUIRE(kevent(kq, &change, 1, NULL, 0, NULL) == 0);
	ATF_REQUIRE(poll(&p, 1, 0) == 0);
	start(fd, &ctx, &result);
	ATF_REQUIRE(poll(&p, 1, 5000) == 1 && (p.revents & POLLIN) != 0);
	ATF_REQUIRE(kevent(kq, NULL, 0, &event, 1, &zero) == 1);
	ATF_REQUIRE(event.data >= 1);
	ATF_REQUIRE_ERRNO(EMSGSIZE,
	    door_receive(fd, data, 1, &request, DOOR_RECEIVE_NONBLOCK) == -1);
	ATF_REQUIRE(kevent(kq, NULL, 0, &event, 1, &zero) == 1);
	ATF_REQUIRE(event.data >= 1);
	ATF_REQUIRE(door_receive(fd, data, sizeof(data), &request, 0) == 0);
	ATF_REQUIRE(poll(&p, 1, 0) == 0);
	answer(&request, data, request.dr_size);
	wait_result(ctx, &result);
	ATF_REQUIRE(door_revoke(fd) == 0);
	ATF_REQUIRE(poll(&p, 1, 5000) == 1 && (p.revents & POLLHUP) != 0);
	ATF_REQUIRE(kevent(kq, NULL, 0, &event, 1, &zero) == 1);
	ATF_REQUIRE((event.flags & EV_EOF) != 0);
	close(kq);
	ATF_REQUIRE(door_async_close(ctx) == 0);
	close(fd);
}

ATF_TC_WITHOUT_HEAD(owner_process_only);
ATF_TC_BODY(owner_process_only, tc)
{
	int fd = receiver(), status;
	pid_t pid;

	(void)tc;
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		door_received_t request;
		char data[16];

		ATF_REQUIRE_ERRNO(EPERM, door_receive(fd, data, sizeof(data),
		    &request, DOOR_RECEIVE_NONBLOCK) == -1);
		_exit(0);
	}
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	cleanup(fd, NULL);
}

ATF_TC_WITHOUT_HEAD(window_and_reverse_replies);
ATF_TC_BODY(window_and_reverse_replies, tc)
{
	int fd = receiver();
	door_async_t *ctx;
	struct result results[64] = {0};
	door_received_t requests[64];
	uint64_t data;

	(void)tc;
	ATF_REQUIRE(door_async_open_poll(fd, 64, &ctx) == 0);
	for (uint64_t i = 0; i < 64; i++) {
		data = i;
		ATF_REQUIRE(door_async_submit(ctx, &data, sizeof(data), complete,
		    &results[i], &results[i].id) == 0);
		data = UINT64_MAX; /* Submit is a snapshot. */
	}
	for (uint64_t i = 0; i < 64; i++) {
		ATF_REQUIRE(door_receive(fd, &data, sizeof(data), &requests[i], 0) == 0);
		ATF_REQUIRE_EQ(data, i);
	}
	for (unsigned i = 64; i-- != 0;) {
		data = i;
		answer(&requests[i], &data, sizeof(data));
	}
	for (uint64_t i = 0; i < 64; i++) {
		wait_result(ctx, &results[i]);
		ATF_REQUIRE_EQ(results[i].status, 0);
		ATF_REQUIRE_EQ(results[i].size, sizeof(data));
		memcpy(&data, results[i].data, sizeof(data));
		ATF_REQUIRE_EQ(data, i);
	}
	cleanup(fd, ctx);
}

static void *
consume_one(void *cookie)
{
	int fd = *(int *)cookie;
	door_received_t request;
	char data[64];

	ATF_REQUIRE(door_receive(fd, data, sizeof(data), &request, 0) == 0);
	answer(&request, data, request.dr_size);
	return (NULL);
}

ATF_TC_WITHOUT_HEAD(concurrent_receivers);
ATF_TC_BODY(concurrent_receivers, tc)
{
	int fd = receiver();
	door_async_t *ctx;
	struct result results[2] = {0};
	pthread_t threads[2];

	(void)tc;
	ATF_REQUIRE(door_async_open_poll(fd, 2, &ctx) == 0);
	for (unsigned i = 0; i < 2; i++)
		ATF_REQUIRE(pthread_create(&threads[i], NULL, consume_one, &fd) == 0);
	for (unsigned i = 0; i < 2; i++)
		ATF_REQUIRE(door_async_submit(ctx, &i, sizeof(i), complete,
		    &results[i], &results[i].id) == 0);
	for (unsigned i = 0; i < 2; i++) {
		ATF_REQUIRE(pthread_join(threads[i], NULL) == 0);
		wait_result(ctx, &results[i]);
		ATF_REQUIRE_EQ(results[i].status, 0);
		unsigned data;
		memcpy(&data, results[i].data, sizeof(data));
		ATF_REQUIRE_EQ(data, i);
	}
	cleanup(fd, ctx);
}

static void
complete_large(uint64_t id, int status, const void *data, size_t size, void *cookie)
{
	struct result *result = cookie;

	ATF_REQUIRE_EQ(id, result->id);
	ATF_REQUIRE_EQ(result->count++, 0);
	ATF_REQUIRE_EQ(status, 0);
	ATF_REQUIRE_EQ(size, 65536);
	for (size_t i = 0; i < size; i++)
		ATF_REQUIRE_EQ(((const unsigned char *)data)[i], 0xa5);
	result->status = status;
	result->size = size;
}

ATF_TC_WITHOUT_HEAD(large_snapshot);
ATF_TC_BODY(large_snapshot, tc)
{
	int fd = receiver();
	door_async_t *ctx;
	struct result result = {0};
	door_received_t request;
	unsigned char *data = malloc(65537), *received = malloc(65536);

	(void)tc;
	ATF_REQUIRE(data != NULL && received != NULL);
	memset(data, 0xa5, 65536);
	ATF_REQUIRE(door_async_open_poll(fd, 1, &ctx) == 0);
	ATF_REQUIRE(door_async_submit(ctx, data, 65536, complete_large,
	    &result, &result.id) == 0);
	memset(data, 0, 65536);
	ATF_REQUIRE(door_receive(fd, received, 65536, &request, 0) == 0);
	ATF_REQUIRE_EQ(request.dr_size, 65536);
	for (unsigned i = 0; i < 65536; i++)
		ATF_REQUIRE_EQ(received[i], 0xa5);
	answer(&request, received, 65536);
	wait_result(ctx, &result);
	ATF_REQUIRE(door_setparam(fd, DOOR_PARAM_DATA_MAX, SIZE_MAX) == 0);
	ATF_REQUIRE_ERRNO(EMSGSIZE, door_async_submit(ctx, data, 65537,
	    complete_large, &result, &result.id) == -1);
	cleanup(fd, ctx);
	free(data);
	free(received);
}

ATF_TC_WITHOUT_HEAD(request_descriptors_rejected);
ATF_TC_BODY(request_descriptors_rejected, tc)
{
	int fd = receiver(), source = open("/dev/null", O_RDONLY);
	char data[8];
	door_desc_t descriptor;
	door_arg_t arg;

	(void)tc;
	ATF_REQUIRE(source >= 0);
	memset(&descriptor, 0, sizeof(descriptor));
	descriptor.d_attributes = DOOR_DESCRIPTOR | DOOR_RELEASE;
	descriptor.d_descriptor = source;
	arg = (door_arg_t){ .desc_ptr = &descriptor, .desc_num = 1,
	    .rbuf = data, .rsize = sizeof(data) };
	ATF_REQUIRE_ERRNO(ENOTSUP, door_call(fd, &arg) == -1);
	ATF_REQUIRE(fcntl(source, F_GETFD) >= 0);
	close(source);
	cleanup(fd, NULL);
}

struct waiter { int fd, result, error; };

static void *
wait_revoke(void *cookie)
{
	struct waiter *waiter = cookie;
	door_received_t request;
	char data[8];

	waiter->result = door_receive(waiter->fd, data, sizeof(data), &request, 0);
	waiter->error = errno;
	return (NULL);
}

ATF_TC_WITHOUT_HEAD(blocking_revoke);
ATF_TC_BODY(blocking_revoke, tc)
{
	struct waiter waiter = { .fd = receiver() };
	pthread_t thread;

	(void)tc;
	ATF_REQUIRE(pthread_create(&thread, NULL, wait_revoke, &waiter) == 0);
	ATF_REQUIRE(door_revoke(waiter.fd) == 0);
	ATF_REQUIRE(pthread_join(thread, NULL) == 0);
	ATF_REQUIRE(waiter.result == -1 && waiter.error == EBADF);
	close(waiter.fd);
}

static int
factory(door_info_t *info, void *(*start_fn)(void *), void *arg, void *cookie)
{
	pthread_t thread;
	int error;

	(void)info;
	(void)cookie;
	error = pthread_create(&thread, NULL, start_fn, arg);
	if (error != 0) {
		errno = error;
		return (-1);
	}
	(void)pthread_detach(thread);
	return (1);
}

static void
forward_to_receiver(void *cookie, char *data, size_t size,
    door_desc_t *desc, uint_t count)
{
	(void)desc;
	ATF_REQUIRE_EQ(count, 0);
	ATF_REQUIRE(door_forward(*(int *)cookie, data, size) == 0);
}

ATF_TC_WITHOUT_HEAD(forwarded_async_receive);
ATF_TC_BODY(forwarded_async_receive, tc)
{
	int target = door_receive_create(DOOR_ALLOW_FORWARD), source;
	door_async_t *ctx;
	struct result result;
	door_received_t request;
	char data[64];

	(void)tc;
	alarm(20);
	ATF_REQUIRE(target >= 0);
	source = door_xcreate(forward_to_receiver, &target,
	    DOOR_ALLOW_FORWARD | DOOR_NO_DEPLETION_CB,
	    factory, NULL, NULL, 1);
	ATF_REQUIRE(source >= 0);
	start(source, &ctx, &result);
	ATF_REQUIRE(door_receive(target, data, sizeof(data), &request, 0) == 0);
	ATF_REQUIRE_EQ(request.dr_cred.dc_pid, getpid());
	ATF_REQUIRE(door_revoke(source) == 0);
	ATF_REQUIRE(door_revoke(target) == 0);
	answer(&request, data, request.dr_size);
	wait_result(ctx, &result);
	ATF_REQUIRE_EQ(result.status, 0);
	ATF_REQUIRE_EQ(result.size, 5);
	ATF_REQUIRE(door_async_close(ctx) == 0);
	close(target);
	close(source);
}

ATF_TC_WITHOUT_HEAD(empty_request);
ATF_TC_BODY(empty_request, tc)
{
	int fd = receiver();
	door_async_t *ctx;
	struct result result = {0};
	door_received_t request;

	(void)tc;
	ATF_REQUIRE(door_async_open_poll(fd, 1, &ctx) == 0);
	ATF_REQUIRE(door_async_submit(ctx, NULL, 0, complete, &result, &result.id) == 0);
	ATF_REQUIRE(door_receive(fd, NULL, 0, &request, 0) == 0);
	ATF_REQUIRE_EQ(request.dr_size, 0);
	answer(&request, NULL, 0);
	wait_result(ctx, &result);
	ATF_REQUIRE_EQ(result.status, 0);
	ATF_REQUIRE_EQ(result.size, 0);
	cleanup(fd, ctx);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, nonblocking_and_binding);
	ATF_TP_ADD_TC(tp, native_async_and_credentials);
	ATF_TP_ADD_TC(tp, sync_without_worker);
	ATF_TP_ADD_TC(tp, buffer_and_copyout_rollback);
	ATF_TP_ADD_TC(tp, metadata_copyout_rollback);
	ATF_TP_ADD_TC(tp, emfile_rollback);
	ATF_TP_ADD_TC(tp, cancel_pending);
	ATF_TP_ADD_TC(tp, revoke_before_receive);
	ATF_TP_ADD_TC(tp, revoke_after_receive);
	ATF_TP_ADD_TC(tp, readiness_and_eof);
	ATF_TP_ADD_TC(tp, owner_process_only);
	ATF_TP_ADD_TC(tp, window_and_reverse_replies);
	ATF_TP_ADD_TC(tp, concurrent_receivers);
	ATF_TP_ADD_TC(tp, large_snapshot);
	ATF_TP_ADD_TC(tp, request_descriptors_rejected);
	ATF_TP_ADD_TC(tp, blocking_revoke);
	ATF_TP_ADD_TC(tp, forwarded_async_receive);
	ATF_TP_ADD_TC(tp, empty_request);
	return (atf_no_error());
}
