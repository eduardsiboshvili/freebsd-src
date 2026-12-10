/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include "door_raw.h"

#include <sys/capsicum.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <fcntl.h>
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct result {
	unsigned completions;
	int status;
};

static void
completed(uint64_t id, int status, const void *data, size_t size,
    door_desc_t *fds, uint_t count, void *cookie)
{
	struct result *result = cookie;

	ATF_REQUIRE(id != 0);
	ATF_REQUIRE(count == 0 && fds == NULL);
	if (status == 0)
		ATF_REQUIRE(size == 2 && memcmp(data, "ok", 2) == 0);
	result->completions++;
	result->status = status;
}

static void
collect(door_async_t *ctx, struct result *result)
{
	struct kevent event;
	struct timespec timeout = {10, 0};
	int queue, fd, count;

	fd = door_async_poll_fd(ctx);
	ATF_REQUIRE(fd >= 0);
	queue = kqueue();
	ATF_REQUIRE(queue >= 0);
	EV_SET(&event, fd, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, NULL);
	ATF_REQUIRE(kevent(queue, &event, 1, NULL, 0, NULL) == 0);

	/* Register before draining so a completion between dispatch and wait
	 * cannot be lost. An empty nonblocking dispatch is not a failed RPC. */
	while (result->completions == 0) {
		count = door_async_dispatch(ctx, 16);
		ATF_REQUIRE_MSG(count >= 0, "dispatch: %s", strerror(errno));
		if (result->completions != 0)
			break;
		ATF_REQUIRE(kevent(queue, NULL, 0, &event, 1, &timeout) == 1);
		ATF_REQUIRE(event.filter == EVFILT_READ);
		ATF_REQUIRE(event.ident == (uintptr_t)fd);
		ATF_REQUIRE((event.flags & EV_ERROR) == 0);
	}
	ATF_REQUIRE(close(queue) == 0);
	ATF_REQUIRE_EQ(result->completions, 1);
}

static unsigned
open_count(void)
{
	unsigned count = 0;

	for (int fd = 0; fd < 128; fd++)
		if (fcntl(fd, F_GETFD) >= 0)
			count++;
	return (count);
}

enum scenario {
	COPY_MOVE, CAPACITY, DATA_FAULT, DESC_FAULT, META_FAULT,
	EMFILE_RETRY, CAPS_RETRY, CANCEL_PENDING, REVOKE_PENDING, LAST_REPLY,
	CROSS_PROCESS
};

static void
exercise(enum scenario scenario)
{
	door_async_t *ctx;
	struct result result = {0};
	door_received_t request;
	door_desc_t send[2], received[2];
	uint_t count;
	uint64_t id;
	char data[32];
	int original[2], service, status;
	pid_t child = -1;

	alarm(30);
	service = door_receive_create_desc(0);
	ATF_REQUIRE(service >= 0);
	for (unsigned i = 0; i < 2; i++) {
		original[i] = test_make_regular_fd();
		ATF_REQUIRE(original[i] >= 0);
		ATF_REQUIRE(write(original[i], "cap", 3) == 3);
		test_init_desc(&send[i], original[i], DOOR_DESCRIPTOR |
		    (i == 1 ? DOOR_RELEASE : 0));
	}
	if (scenario == CAPS_RETRY) {
		cap_rights_t rights;
		unsigned long command = FIONREAD;

		cap_rights_init(&rights, CAP_READ, CAP_SEEK, CAP_FSTAT, CAP_IOCTL);
		ATF_REQUIRE(cap_rights_limit(original[0], &rights) == 0);
		ATF_REQUIRE(cap_ioctls_limit(original[0], &command, 1) == 0);
	}
	if (scenario == CROSS_PROCESS) {
		child = fork();
		ATF_REQUIRE(child >= 0);
	}
	if (child <= 0) {
		ATF_REQUIRE(door_async_open_poll(service, 4, &ctx) == 0);
		ATF_REQUIRE(door_async_submit_fds(ctx, "request", 7, send, 2,
		    completed, &result, &id) == 0);
		/* Source ownership changes at submit, before any receive or reply. */
		ATF_REQUIRE(fcntl(original[0], F_GETFD) >= 0);
		ATF_REQUIRE_ERRNO(EBADF, fcntl(original[1], F_GETFD) == -1);
		if (child == 0) {
			collect(ctx, &result);
			ATF_REQUIRE(result.status == 0);
			ATF_REQUIRE(door_async_close(ctx) == 0);
			_exit(0);
		}
	}
	if (scenario == CANCEL_PENDING || scenario == REVOKE_PENDING) {
		if (scenario == CANCEL_PENDING)
			ATF_REQUIRE(door_async_cancel(ctx, id) == 0);
		else
			ATF_REQUIRE(door_revoke(service) == 0);
		collect(ctx, &result);
		ATF_REQUIRE(result.status != 0);
		ATF_REQUIRE_ERRNO(EBADF, fcntl(original[1], F_GETFD) == -1);
		goto cleanup;
	}
	raw_wait_pending(service, 1);
	if (scenario == CAPACITY) {
		ATF_REQUIRE_ERRNO(EMSGSIZE, door_receive_desc(service, data,
		    sizeof(data), &request, received, 1, &count, 0) == -1);
		ATF_REQUIRE(count == 2 && request.dr_size == 7);
	}
	if (scenario == DATA_FAULT || scenario == DESC_FAULT ||
	    scenario == META_FAULT || scenario == CAPS_RETRY) {
		struct door_ioc_receive_desc *raw;
		struct door_kdesc raw_desc[2];
		size_t page = (size_t)getpagesize();
		unsigned before = open_count();

		raw = mmap(NULL, page, PROT_READ | PROT_WRITE,
		    MAP_ANON | MAP_PRIVATE, -1, 0);
		ATF_REQUIRE(raw != MAP_FAILED);
		memset(raw, 0, sizeof(*raw));
		raw->dird_receive.direc_version = DOOR_ABI_VERSION;
		raw->dird_receive.direc_ptr = scenario == DATA_FAULT ? 1 : (uintptr_t)data;
		raw->dird_receive.direc_capacity = sizeof(data);
		raw->dird_desc_ptr = scenario == DESC_FAULT || scenario == CAPS_RETRY ?
		    1 : (uintptr_t)raw_desc;
		raw->dird_capacity = 2;
		if (scenario == META_FAULT)
			ATF_REQUIRE(mprotect(raw, page, PROT_READ) == 0);
		ATF_REQUIRE_ERRNO(EFAULT, raw_op(DOOR_SC_RECEIVE_DESC, service,
		    (long)(uintptr_t)raw, 0, 0, 0) == -1);
		ATF_REQUIRE(munmap(raw, page) == 0);
		ATF_REQUIRE_EQ(open_count(), before);
	}
	if (scenario == EMFILE_RETRY) {
		struct rlimit saved, limit;
		int files[128], used = 0;
		unsigned before;

		ATF_REQUIRE(getrlimit(RLIMIT_NOFILE, &saved) == 0);
		limit = saved;
		if (limit.rlim_cur > 64)
			limit.rlim_cur = 64;
		ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &limit) == 0);
		while (used < 128) {
			int fd = open("/dev/null", O_RDONLY);

			if (fd < 0)
				break;
			files[used++] = fd;
		}
		ATF_REQUIRE(used >= 2 && used < 128 && errno == EMFILE);
		close(files[--used]);
		close(files[--used]);
		before = open_count();
		ATF_REQUIRE_ERRNO(EMFILE, door_receive_desc(service, data,
		    sizeof(data), &request, received, 2, &count, 0) == -1);
		ATF_REQUIRE_EQ(open_count(), before);
		while (used != 0)
			close(files[--used]);
		ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &saved) == 0);
	}
	ATF_REQUIRE(door_receive_desc(service, data, sizeof(data), &request,
	    received, 2, &count, 0) == 0);
	ATF_REQUIRE(count == 2 && request.dr_size == 7);
	ATF_REQUIRE(memcmp(data, "request", 7) == 0);
	for (unsigned i = 0; i < count; i++) {
		int fd = received[i].d_descriptor;

		ATF_REQUIRE((fcntl(fd, F_GETFD) & FD_CLOEXEC) != 0);
		ATF_REQUIRE(pread(fd, data, 3, 0) == 3 && memcmp(data, "cap", 3) == 0);
		if (scenario == CAPS_RETRY && i == 0) {
			unsigned long command;

			ATF_REQUIRE_ERRNO(ENOTCAPABLE, write(fd, "x", 1) == -1);
			ATF_REQUIRE(cap_ioctls_get(fd, &command, 1) == 1);
			ATF_REQUIRE(command == FIONREAD);
		}
		close(fd);
	}
	if (scenario != LAST_REPLY)
		ATF_REQUIRE(door_reply_send(request.dr_reply_fd, 0, "ok", 2) == 0);
	close(request.dr_reply_fd);
	if (child > 0) {
		ATF_REQUIRE(waitpid(child, &status, 0) == child);
		ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
		    "async client child wait status=%#x", status);
		close(original[1]);
	} else {
		collect(ctx, &result);
		ATF_REQUIRE_EQ(result.status, scenario == LAST_REPLY ? ECONNRESET : 0);
	}
cleanup:
	if (child < 0)
		ATF_REQUIRE(door_async_close(ctx) == 0);
	close(original[0]);
	if (scenario != REVOKE_PENDING)
		ATF_REQUIRE(door_revoke(service) == 0);
	close(service);
}

#define CASE(name, scenario) \
ATF_TC_WITHOUT_HEAD(name); \
ATF_TC_BODY(name, tc) { (void)tc; exercise(scenario); }
CASE(copy_move_admission, COPY_MOVE)
CASE(capacity_retry, CAPACITY)
CASE(data_copyout_retry, DATA_FAULT)
CASE(descriptor_copyout_retry, DESC_FAULT)
CASE(metadata_copyout_retry, META_FAULT)
CASE(partial_emfile_retry, EMFILE_RETRY)
CASE(capsicum_after_retry, CAPS_RETRY)
CASE(cancel_keeps_move_committed, CANCEL_PENDING)
CASE(revoke_keeps_move_committed, REVOKE_PENDING)
CASE(last_reply_close_keeps_move_committed, LAST_REPLY)
CASE(copy_move_cross_process, CROSS_PROCESS)

ATF_TC_WITHOUT_HEAD(admission_failure_preserves_move);
ATF_TC_BODY(admission_failure_preserves_move, tc)
{
	door_async_t *ctx;
	struct result result = {0};
	door_desc_t desc[2];
	uint64_t id = 123;
	int service, original;

	(void)tc;
	alarm(20);
	service = door_receive_create(0); /* Refuses request descriptors. */
	original = test_make_regular_fd();
	ATF_REQUIRE(service >= 0 && original >= 0);
	ATF_REQUIRE(door_async_open_poll(service, 4, &ctx) == 0);
	test_init_desc(&desc[0], original, DOOR_DESCRIPTOR | DOOR_RELEASE);
	ATF_REQUIRE(door_async_submit_fds(ctx, "x", 1, desc, 1,
	    completed, &result, &id) == -1);
	ATF_REQUIRE(id == 0 && result.completions == 0);
	ATF_REQUIRE(fcntl(original, F_GETFD) >= 0);
	ATF_REQUIRE(door_async_close(ctx) == 0);
	ATF_REQUIRE(door_revoke(service) == 0);
	close(service);

	service = door_receive_create_desc(0);
	ATF_REQUIRE(service >= 0);
	ATF_REQUIRE(door_async_open_poll(service, 4, &ctx) == 0);
	test_init_desc(&desc[1], 1000000, DOOR_DESCRIPTOR | DOOR_RELEASE);
	ATF_REQUIRE_ERRNO(EBADF, door_async_submit_fds(ctx, "x", 1,
	    desc, 2, completed, &result, &id) == -1);
	ATF_REQUIRE(id == 0 && fcntl(original, F_GETFD) >= 0);
	ATF_REQUIRE_ERRNO(EFAULT, door_async_submit_fds(ctx, (void *)1, 1,
	    desc, 1, completed, &result, &id) == -1);
	ATF_REQUIRE(fcntl(original, F_GETFD) >= 0);
	ATF_REQUIRE(door_async_close(ctx) == 0);
	ATF_REQUIRE(door_revoke(service) == 0);
	close(service);
	close(original);
}

ATF_TC_WITHOUT_HEAD(nopass_before_admission);
ATF_TC_BODY(nopass_before_admission, tc)
{
	int target, source, fd;
	char name[96];
	door_desc_t desc;
	door_async_t *ctx;
	struct result result = {0};

	(void)tc;
	target = door_receive_create_desc(0);
	source = door_receive_create(0);
	ATF_REQUIRE(target >= 0 && source >= 0);
	snprintf(name, sizeof(name), "async.nopass.%ld", (long)getpid());
	ATF_REQUIRE(door_named_register(source, name, DOOR_NAMED_NO_PASS) == 0);
	fd = door_named_connect(name, 0, NULL);
	ATF_REQUIRE(fd >= 0);
	test_init_desc(&desc, fd, DOOR_DESCRIPTOR | DOOR_RELEASE);
	ATF_REQUIRE(door_async_open_poll(target, 4, &ctx) == 0);
	ATF_REQUIRE_ERRNO(EOPNOTSUPP, door_async_submit_fds(ctx, "x", 1,
	    &desc, 1, completed, &result, NULL) == -1);
	ATF_REQUIRE(fcntl(fd, F_GETFD) >= 0 && result.completions == 0);
	ATF_REQUIRE(door_async_close(ctx) == 0);
	ATF_REQUIRE(door_revoke(source) == 0);
	ATF_REQUIRE(door_revoke(target) == 0);
	close(fd);
	close(source);
	close(target);
}

ATF_TC_WITHOUT_HEAD(raw_validation);
ATF_TC_BODY(raw_validation, tc)
{
	struct door_ioc_async_call_desc arg;
	door_async_t *ctx;
	struct result result = {0};
	door_desc_t desc;
	int service, original;
	struct door_kdesc raw_desc;

	(void)tc;
	service = door_receive_create_desc(0);
	original = test_make_regular_fd();
	ATF_REQUIRE(service >= 0 && original >= 0);
	ATF_REQUIRE(door_async_open_poll(service, 4, &ctx) == 0);
	memset(&arg, 0, sizeof(arg));
	arg.diacd_call.diac_version = DOOR_ABI_VERSION;
	arg.diacd_call.diac_call_id = 333;
	arg.diacd_call.diac_completion_fd = door_async_poll_fd(ctx);
	ATF_REQUIRE(arg.diacd_call.diac_completion_fd >= 0);
	arg.diacd_count = 1;
	arg.diacd_desc_ptr = 1;
	ATF_REQUIRE_ERRNO(EFAULT, raw_op(DOOR_SC_ASYNC_CALL_DESC, service,
	    (long)(uintptr_t)&arg, 0, 0, 0) == -1);
	arg.diacd_desc_ptr = (uintptr_t)&raw_desc;
	raw_desc.dd_fd = original;
	raw_desc.dd_flags = 0x80000000U;
	ATF_REQUIRE_ERRNO(EINVAL, raw_op(DOOR_SC_ASYNC_CALL_DESC, service,
	    (long)(uintptr_t)&arg, 0, 0, 0) == -1);
	arg.diacd_reserved = 1;
	ATF_REQUIRE_ERRNO(EINVAL, raw_op(DOOR_SC_ASYNC_CALL_DESC, service,
	    (long)(uintptr_t)&arg, 0, 0, 0) == -1);
	arg.diacd_reserved = 0;
	arg.diacd_count = DOOR_ASYNC_DESC_MAX + 1;
	ATF_REQUIRE_ERRNO(E2BIG, raw_op(DOOR_SC_ASYNC_CALL_DESC, service,
	    (long)(uintptr_t)&arg, 0, 0, 0) == -1);
	ATF_REQUIRE(fcntl(original, F_GETFD) >= 0);
	/* Failed raw submissions return all completion reservations. */
	test_init_desc(&desc, original, DOOR_DESCRIPTOR | DOOR_RELEASE);
	ATF_REQUIRE(door_async_submit_fds(ctx, "x", 1, &desc, 1,
	    completed, &result, NULL) == 0);
	ATF_REQUIRE(door_async_close(ctx) == 0);
	ATF_REQUIRE(door_revoke(service) == 0);
	close(service);
}

static void
callback_service(void *cookie, char *data, size_t size,
    door_desc_t *descriptors, uint_t count)
{
	char content[3];

	(void)cookie;
	(void)data;
	ATF_REQUIRE(size == 0 && count == 1);
	ATF_REQUIRE(pread(descriptors[0].d_descriptor, content, sizeof(content), 0) == 3);
	ATF_REQUIRE(memcmp(content, "cap", 3) == 0);
	/* Reply MOVE uses the existing installation acknowledgement protocol. */
	descriptors[0].d_attributes |= DOOR_RELEASE;
	ATF_REQUIRE(door_return(NULL, 0, descriptors, 1) == 0);
}

static void
fd_reply(uint64_t id, int status, const void *data, size_t size,
    door_desc_t *descriptors, uint_t count, void *cookie)
{
	struct result *result = cookie;
	char content[3];

	(void)data;
	ATF_REQUIRE(id != 0 && status == 0 && size == 0 && count == 1);
	ATF_REQUIRE(pread(descriptors[0].d_descriptor, content, sizeof(content), 0) == 3);
	ATF_REQUIRE(memcmp(content, "cap", 3) == 0);
	close(descriptors[0].d_descriptor);
	result->completions++;
	result->status = status;
}

ATF_TC_WITHOUT_HEAD(callback_request_and_reply_fds);
ATF_TC_BODY(callback_request_and_reply_fds, tc)
{
	door_async_t *ctx;
	struct result result = {0};
	door_desc_t descriptor;
	int service, original;

	(void)tc;
	alarm(20);
	service = test_create_door(callback_service);
	ATF_REQUIRE(service >= 0);
	ATF_REQUIRE(door_async_open_poll(service, 4, &ctx) == 0);
	for (unsigned move = 0; move < 2; move++) {
		original = test_make_regular_fd();
		ATF_REQUIRE(original >= 0);
		ATF_REQUIRE(write(original, "cap", 3) == 3);
		test_init_desc(&descriptor, original, DOOR_DESCRIPTOR |
		    (move ? DOOR_RELEASE : 0));
		result.completions = 0;
		ATF_REQUIRE(door_async_submit_fds(ctx, NULL, 0, &descriptor, 1,
		    fd_reply, &result, NULL) == 0);
		collect(ctx, &result);
		/* Same-process receiver installation may reuse a moved source slot. */
		if (!move) {
			ATF_REQUIRE(fcntl(original, F_GETFD) >= 0);
			close(original);
		}
	}
	ATF_REQUIRE(door_async_close(ctx) == 0);
	test_close_door(service);
}

ATF_TC_WITHOUT_HEAD(cancel_after_receive);
ATF_TC_BODY(cancel_after_receive, tc)
{
	door_async_t *ctx;
	struct result result = {0};
	door_received_t request;
	door_desc_t send, received;
	uint_t count;
	uint64_t id;
	int service, original;
	char data[4];

	(void)tc;
	alarm(20);
	service = door_receive_create_desc(0);
	original = test_make_regular_fd();
	ATF_REQUIRE(service >= 0 && original >= 0);
	ATF_REQUIRE(write(original, "cap", 3) == 3);
	test_init_desc(&send, original, DOOR_DESCRIPTOR | DOOR_RELEASE);
	ATF_REQUIRE(door_async_open_poll(service, 4, &ctx) == 0);
	ATF_REQUIRE(door_async_submit_fds(ctx, NULL, 0, &send, 1,
	    completed, &result, &id) == 0);
	ATF_REQUIRE_ERRNO(EBADF, fcntl(original, F_GETFD) == -1);
	ATF_REQUIRE(door_receive_desc(service, NULL, 0, &request,
	    &received, 1, &count, 0) == 0);
	ATF_REQUIRE(count == 1);
	ATF_REQUIRE(door_async_cancel(ctx, id) == 0);
	ATF_REQUIRE_ERRNO(EALREADY,
	    door_reply_send(request.dr_reply_fd, 0, "ok", 2) == -1);
	ATF_REQUIRE(pread(received.d_descriptor, data, 3, 0) == 3);
	ATF_REQUIRE(memcmp(data, "cap", 3) == 0);
	close(received.d_descriptor);
	close(request.dr_reply_fd);
	collect(ctx, &result);
	ATF_REQUIRE(result.status != 0);
	ATF_REQUIRE(door_async_close(ctx) == 0);
	ATF_REQUIRE(door_revoke(service) == 0);
	close(service);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, copy_move_admission);
	ATF_TP_ADD_TC(tp, capacity_retry);
	ATF_TP_ADD_TC(tp, data_copyout_retry);
	ATF_TP_ADD_TC(tp, descriptor_copyout_retry);
	ATF_TP_ADD_TC(tp, metadata_copyout_retry);
	ATF_TP_ADD_TC(tp, partial_emfile_retry);
	ATF_TP_ADD_TC(tp, capsicum_after_retry);
	ATF_TP_ADD_TC(tp, cancel_keeps_move_committed);
	ATF_TP_ADD_TC(tp, revoke_keeps_move_committed);
	ATF_TP_ADD_TC(tp, last_reply_close_keeps_move_committed);
	ATF_TP_ADD_TC(tp, copy_move_cross_process);
	ATF_TP_ADD_TC(tp, admission_failure_preserves_move);
	ATF_TP_ADD_TC(tp, nopass_before_admission);
	ATF_TP_ADD_TC(tp, raw_validation);
	ATF_TP_ADD_TC(tp, callback_request_and_reply_fds);
	ATF_TP_ADD_TC(tp, cancel_after_receive);
	return (atf_no_error());
}
