/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include "door_raw.h"

#include <sys/capsicum.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

enum scenario {
	COPY, MOVE, CAPACITY, DESC_FAULT, META_FAULT, DATA_FAULT,
	PARTIAL_EMFILE, RIGHTS, OLD_RECEIVE, REVOKE_AFTER, LAST_CLOSE, RIGHTS_RETRY
};

static void
child_call(int service, enum scenario scenario)
{
	door_desc_t desc[2];
	char data[] = "request", response[64];
	int original[2];
	door_arg_t call;

	for (unsigned i = 0; i < 2; i++) {
		original[i] = test_make_regular_fd();
		ATF_REQUIRE(original[i] >= 0);
		ATF_REQUIRE(write(original[i], "cap", 3) == 3);
		test_init_desc(&desc[i], original[i], DOOR_DESCRIPTOR |
		    (scenario == MOVE || scenario == LAST_CLOSE ? DOOR_RELEASE : 0));
	}

	if (scenario == RIGHTS || scenario == RIGHTS_RETRY) {
		cap_rights_t rights;
		unsigned long command = FIONREAD;

		cap_rights_init(&rights, CAP_READ, CAP_SEEK, CAP_FSTAT, CAP_IOCTL);
		ATF_REQUIRE(cap_rights_limit(original[0], &rights) == 0);
		ATF_REQUIRE(cap_ioctls_limit(original[0], &command, 1) == 0);
	}

	memset(&call, 0, sizeof(call));
	call.data_ptr = data;
	call.data_size = sizeof(data);
	call.desc_ptr = desc;
	call.desc_num = 2;
	call.rbuf = response;
	call.rsize = sizeof(response);
	if (scenario == LAST_CLOSE) {
		ATF_REQUIRE_ERRNO(ECONNRESET, door_call(service, &call) == -1);
	} else {
		ATF_REQUIRE(door_call(service, &call) == 0);
		ATF_REQUIRE(call.data_size == 2 && memcmp(call.data_ptr, "ok", 2) == 0);
	}

	for (unsigned i = 0; i < 2; i++) {
		if (scenario == MOVE)
			ATF_REQUIRE_ERRNO(EBADF, fcntl(original[i], F_GETFD) == -1);
		else {
			ATF_REQUIRE(fcntl(original[i], F_GETFD) >= 0);
			close(original[i]);
		}
	}
	_exit(0);
}

static unsigned
open_count(void)
{
	unsigned count = 0;

	for (int i = 0; i < 128; i++)
		if (fcntl(i, F_GETFD) >= 0)
			count++;

	return (count);
}

static void
exercise(enum scenario scenario)
{
	int fd = door_receive_create_desc(0), status;
	door_received_t request;
	door_desc_t desc[2];
	uint_t count;
	char data[64];
	pid_t child;

	alarm(30);
	ATF_REQUIRE(fd >= 0);
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0)
		child_call(fd, scenario);

	raw_wait_pending(fd, 1);
	if (scenario == CAPACITY) {
		ATF_REQUIRE_ERRNO(EMSGSIZE, door_receive_desc(fd, data, sizeof(data),
		    &request, desc, 1, &count, 0) == -1);
		ATF_REQUIRE(count == 2 && request.dr_size == sizeof("request"));
		ATF_REQUIRE(request.dr_reply_fd == -1);
	}
	if (scenario == OLD_RECEIVE) {
		ATF_REQUIRE_ERRNO(EMSGSIZE,
		    door_receive(fd, data, sizeof(data), &request, 0) == -1);
		raw_wait_pending(fd, 1);
	}
	if (scenario == DESC_FAULT || scenario == META_FAULT || scenario == DATA_FAULT ||
	    scenario == RIGHTS_RETRY) {
		struct door_kdesc installed[2];
		size_t page = (size_t)getpagesize();
		struct door_ioc_receive_desc *arg;
		unsigned before = open_count();

		arg = mmap(NULL, page, PROT_READ | PROT_WRITE,
		    MAP_ANON | MAP_PRIVATE, -1, 0);
		ATF_REQUIRE(arg != MAP_FAILED);
		memset(arg, 0, sizeof(*arg));
		arg->dird_receive.direc_version = DOOR_ABI_VERSION;
		arg->dird_receive.direc_ptr = scenario == DATA_FAULT ? 1 : (uintptr_t)data;
		arg->dird_receive.direc_capacity = sizeof(data);
		arg->dird_desc_ptr = (scenario == DESC_FAULT || scenario == RIGHTS_RETRY) ?
		    1 : (uintptr_t)installed;
		arg->dird_capacity = 2;
		if (scenario == META_FAULT)
			ATF_REQUIRE(mprotect(arg, page, PROT_READ) == 0);
		ATF_REQUIRE_ERRNO(EFAULT, raw_op(DOOR_SC_RECEIVE_DESC, fd,
		    (long)(uintptr_t)arg, 0, 0, 0) == -1);
		ATF_REQUIRE(munmap(arg, page) == 0);
		ATF_REQUIRE_EQ(open_count(), before);
		raw_wait_pending(fd, 1);
	}
	if (scenario == PARTIAL_EMFILE) {
		struct rlimit saved, limit;
		int files[128], used = 0;

		ATF_REQUIRE(getrlimit(RLIMIT_NOFILE, &saved) == 0);
		limit = saved;
		if (limit.rlim_cur > 64)
			limit.rlim_cur = 64;
		ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &limit) == 0);
		while (used < 128) {
			int extra = open("/dev/null", O_RDONLY);

			if (extra == -1)
				break;
			files[used++] = extra;
		}
		ATF_REQUIRE(used >= 2 && used < 128 && errno == EMFILE);
		/* Two free slots: reply FD and first import; second import fails. */
		close(files[--used]);
		close(files[--used]);
		unsigned before = open_count();

		ATF_REQUIRE_ERRNO(EMFILE, door_receive_desc(fd, data, sizeof(data),
		    &request, desc, 2, &count, 0) == -1);
		ATF_REQUIRE(request.dr_reply_fd == -1 && count == 0);
		ATF_REQUIRE_EQ(open_count(), before);
		while (used != 0)
			close(files[--used]);
		ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &saved) == 0);
		raw_wait_pending(fd, 1);
	}

	ATF_REQUIRE(door_receive_desc(fd, data, sizeof(data), &request,
	    desc, 2, &count, 0) == 0);
	ATF_REQUIRE_EQ(count, 2);
	ATF_REQUIRE(request.dr_size == sizeof("request"));
	ATF_REQUIRE(memcmp(data, "request", sizeof("request")) == 0);
	ATF_REQUIRE_EQ(request.dr_cred.dc_pid, child);
	for (unsigned i = 0; i < count; i++) {
		char value[3];

		ATF_REQUIRE_EQ(desc[i].d_attributes, DOOR_DESCRIPTOR);
		ATF_REQUIRE((fcntl(desc[i].d_descriptor, F_GETFD) & FD_CLOEXEC) != 0);
		ATF_REQUIRE(pread(desc[i].d_descriptor, value, sizeof(value), 0) == 3);
		ATF_REQUIRE(memcmp(value, "cap", 3) == 0);
		if ((scenario == RIGHTS || scenario == RIGHTS_RETRY) && i == 0) {
			unsigned long command;

			ATF_REQUIRE(cap_ioctls_get(desc[i].d_descriptor, &command, 1) == 1);
			ATF_REQUIRE(command == FIONREAD);
			ATF_REQUIRE_ERRNO(ENOTCAPABLE,
			    write(desc[i].d_descriptor, "x", 1) == -1);
		}
		close(desc[i].d_descriptor);
	}
	if (scenario == REVOKE_AFTER)
		ATF_REQUIRE(door_revoke(fd) == 0);
	if (scenario != LAST_CLOSE)
		ATF_REQUIRE(door_reply_send(request.dr_reply_fd, 0, "ok", 2) == 0);
	close(request.dr_reply_fd);
	ATF_REQUIRE(waitpid(child, &status, 0) == child);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "sender status=%d", status);
	if (scenario != REVOKE_AFTER)
		ATF_REQUIRE(door_revoke(fd) == 0);
	close(fd);
}

#define CASE(name, scenario) \
	ATF_TC_WITHOUT_HEAD(name); \
	ATF_TC_BODY(name, tc) { (void)tc; exercise(scenario); }

CASE(copy_cross_process, COPY)
CASE(move_on_successful_call, MOVE)
CASE(capacity_rollback, CAPACITY)
CASE(descriptor_copyout_rollback, DESC_FAULT)
CASE(metadata_copyout_rollback, META_FAULT)
CASE(data_copyout_rollback, DATA_FAULT)
CASE(partial_emfile_rollback, PARTIAL_EMFILE)
CASE(capsicum_rights_preserved, RIGHTS)
CASE(capsicum_rights_after_rollback, RIGHTS_RETRY)
CASE(data_receive_leaves_descriptors_queued, OLD_RECEIVE)
CASE(reply_survives_revoke, REVOKE_AFTER)
CASE(last_reply_close_preserves_request_move, LAST_CLOSE)

ATF_TC_WITHOUT_HEAD(nopass_rejected_before_queue);
ATF_TC_BODY(nopass_rejected_before_queue, tc)
{
	char name[96], data[] = "x";
	int target = door_receive_create_desc(0), source = door_receive_create(0), fd;
	door_desc_t descriptor;
	door_arg_t call;
	door_received_t request;

	(void)tc;
	alarm(20);
	ATF_REQUIRE(target >= 0 && source >= 0);
	snprintf(name, sizeof(name), "receive.nopass.%ld", (long)getpid());
	ATF_REQUIRE(door_named_register(source, name, DOOR_NAMED_NO_PASS) == 0);
	fd = door_named_connect(name, 0, NULL);
	ATF_REQUIRE(fd >= 0);
	test_init_desc(&descriptor, fd, DOOR_DESCRIPTOR);
	memset(&call, 0, sizeof(call));
	call.data_ptr = data;
	call.data_size = sizeof(data);
	call.desc_ptr = &descriptor;
	call.desc_num = 1;
	ATF_REQUIRE_ERRNO(EOPNOTSUPP, door_call(target, &call) == -1);
	ATF_REQUIRE(fcntl(fd, F_GETFD) >= 0);
	ATF_REQUIRE_ERRNO(EAGAIN, door_receive(target, data, sizeof(data),
	    &request, DOOR_RECEIVE_NONBLOCK) == -1);
	close(fd);
	ATF_REQUIRE(door_revoke(source) == 0);
	ATF_REQUIRE(door_revoke(target) == 0);
	close(source);
	close(target);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, copy_cross_process);
	ATF_TP_ADD_TC(tp, move_on_successful_call);
	ATF_TP_ADD_TC(tp, capacity_rollback);
	ATF_TP_ADD_TC(tp, descriptor_copyout_rollback);
	ATF_TP_ADD_TC(tp, metadata_copyout_rollback);
	ATF_TP_ADD_TC(tp, data_copyout_rollback);
	ATF_TP_ADD_TC(tp, partial_emfile_rollback);
	ATF_TP_ADD_TC(tp, capsicum_rights_preserved);
	ATF_TP_ADD_TC(tp, capsicum_rights_after_rollback);
	ATF_TP_ADD_TC(tp, data_receive_leaves_descriptors_queued);
	ATF_TP_ADD_TC(tp, reply_survives_revoke);
	ATF_TP_ADD_TC(tp, last_reply_close_preserves_request_move);
	ATF_TP_ADD_TC(tp, nopass_rejected_before_queue);
	return (atf_no_error());
}
