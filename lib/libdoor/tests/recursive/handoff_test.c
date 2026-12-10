/*-
 * Copyright (c) 2026 Eduard Siboshvili
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include "test_common.h"
#include "door_raw.h"

#include <sys/socket.h>
#include <sys/capsicum.h>
#include <sys/jail.h>
#include <sys/sysctl.h>
#include <sys/uio.h>

#include <pthread.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct route {
	int target;
	int operation;
};

struct request {
	int fd;
	int result;
	int error;
	struct door_ioc_call call;
	char reply[128];
};

static pthread_mutex_t gate_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t gate_cv = PTHREAD_COND_INITIALIZER;
static bool entered, released;

static int
factory(door_info_t *info, void *(*start)(void *), void *arg, void *cookie)
{
	pthread_t thread;
	int error;

	(void)info;
	(void)cookie;
	error = pthread_create(&thread, NULL, start, arg);
	if (error != 0) {
		errno = error;
		return (-1);
	}
	(void)pthread_detach(thread);
	return (1);
}

static int
endpoint_workers(door_server_procedure_t *proc, void *cookie, uint_t flags,
    uint_t workers)
{
	int fd;

	fd = door_xcreate(proc, cookie, flags | DOOR_NO_DEPLETION_CB,
	    factory, NULL, NULL, workers);
	ATF_REQUIRE(fd >= 0);
	return (fd);
}

static int
endpoint(door_server_procedure_t *proc, void *cookie, uint_t flags)
{
	return (endpoint_workers(proc, cookie, flags, 1));
}

static void
echo(void *cookie, char *data, size_t size, door_desc_t *desc, uint_t count)
{
	(void)cookie;
	(void)desc;
	(void)count;
	(void)door_return(data, size, NULL, 0);
}

static void
relay(void *cookie, char *data, size_t size, door_desc_t *desc, uint_t count)
{
	struct route *route = cookie;
	int error;

	/* Local probe proves this single relay worker is free while B is blocked. */
	if (size == 1 && data[0] == 'P') {
		(void)door_return(data, size, NULL, 0);
		return;
	}
	if (route->operation == 4 && size != 0)
		data[0]++;
	if (route->operation == 1)
		data = (char *)(uintptr_t)1;
	if (route->operation == 2)
		size = DOOR_FORWARD_DATA_MAX + 1;

	if (door_forward(route->target, data, size) == 0) {
		if (route->operation == 3)
			pthread_exit(NULL);
		return;
	}

	error = errno;
	for (uint_t i = 0; i < count; i++)
		(void)close(desc[i].d_descriptor);
	(void)door_return((char *)&error, sizeof(error), NULL, 0);
}

static void
blocked(void *cookie, char *data, size_t size, door_desc_t *desc, uint_t count)
{
	(void)cookie;
	(void)desc;
	(void)count;
	(void)pthread_mutex_lock(&gate_lock);
	entered = true;
	(void)pthread_cond_broadcast(&gate_cv);
	while (!released)
		(void)pthread_cond_wait(&gate_cv, &gate_lock);
	(void)pthread_mutex_unlock(&gate_lock);
	(void)door_return(data, size, NULL, 0);
}

static void
credentials(void *cookie, char *data, size_t size, door_desc_t *desc,
    uint_t count)
{
	door_cred_t cred;

	(void)cookie;
	(void)data;
	(void)size;
	(void)desc;
	(void)count;
	memset(&cred, 0, sizeof(cred));
	(void)door_cred(&cred);
	(void)door_return((char *)&cred.dc_pid, sizeof(cred.dc_pid), NULL, 0);
}

static void
exit_worker(void *cookie, char *data, size_t size, door_desc_t *desc,
    uint_t count)
{
	(void)cookie;
	(void)data;
	(void)size;
	(void)desc;
	(void)count;
	pthread_exit(NULL);
}

static void
init_request(struct request *request, int fd)
{
	memset(request, 0, sizeof(*request));
	request->fd = fd;
	request->call.dic_version = DOOR_ABI_VERSION;
	request->call.dic_call_id = 99;
	request->call.dic_request_ptr = (uintptr_t)"payload";
	request->call.dic_request_size = 8;
	request->call.dic_reply_ptr = (uintptr_t)request->reply;
	request->call.dic_reply_size = sizeof(request->reply);
	request->call.dic_send_fd = -1;
	request->call.dic_recv_fd = -1;
}

static void *
run_request(void *arg)
{
	struct request *request = arg;

	request->result = (int)raw_op(DOOR_SC_CALL, request->fd,
	    (long)(uintptr_t)&request->call, 0, 0, 0);
	request->error = errno;
	return (NULL);
}

static void
require_echo(int fd)
{
	struct request request;

	init_request(&request, fd);
	(void)run_request(&request);
	ATF_REQUIRE_MSG(request.result == 0,
	    "echo fd=%d result=%d errno=%d (%s) call_id=%llu",
	    fd, request.result, request.error, strerror(request.error),
	    (unsigned long long)request.call.dic_call_id);
	ATF_REQUIRE_EQ(request.call.dic_reply_size, 8);
	ATF_REQUIRE(memcmp(request.reply, "payload", 8) == 0);
}

ATF_TC_WITHOUT_HEAD(data_chain);
ATF_TC_BODY(data_chain, tc)
{
	struct route routes[3];
	int fds[4];

	(void)tc;
	alarm(15);
	fds[3] = endpoint(echo, NULL, DOOR_ALLOW_FORWARD);
	for (int i = 2; i >= 0; i--) {
		routes[i] = (struct route){ .target = fds[i + 1] };
		fds[i] = endpoint(relay, &routes[i], DOOR_ALLOW_FORWARD);
	}
	require_echo(fds[0]);
	for (int i = 0; i < 4; i++)
		test_close_door(fds[i]);
}

ATF_TC_WITHOUT_HEAD(relay_worker_released);
ATF_TC_BODY(relay_worker_released, tc)
{
	struct request request;
	struct route route;
	door_arg_t probe;
	pthread_t thread;
	char reply[8], data = 'P';
	int source;

	(void)tc;
	alarm(15);
	route = (struct route){ .target = endpoint(blocked, NULL,
	    DOOR_ALLOW_FORWARD) };
	source = endpoint(relay, &route, DOOR_ALLOW_FORWARD);
	init_request(&request, source);
	ATF_REQUIRE_EQ(pthread_create(&thread, NULL, run_request, &request), 0);
	(void)pthread_mutex_lock(&gate_lock);
	while (!entered)
		(void)pthread_cond_wait(&gate_cv, &gate_lock);
	(void)pthread_mutex_unlock(&gate_lock);

	test_init_call(&probe, reply, sizeof(reply));
	probe.data_ptr = &data;
	probe.data_size = 1;
	ATF_REQUIRE_EQ(door_call(source, &probe), 0);
	ATF_REQUIRE_EQ(probe.data_size, 1);
	ATF_REQUIRE_EQ(probe.data_ptr[0], 'P');

	(void)pthread_mutex_lock(&gate_lock);
	released = true;
	(void)pthread_cond_broadcast(&gate_cv);
	(void)pthread_mutex_unlock(&gate_lock);
	ATF_REQUIRE_EQ(pthread_join(thread, NULL), 0);
	ATF_REQUIRE_EQ(request.result, 0);
	ATF_REQUIRE(memcmp(request.reply, "payload", 8) == 0);
	test_close_door(source);
	test_close_door(route.target);
}

ATF_TC_WITHOUT_HEAD(original_client_credentials);
ATF_TC_BODY(original_client_credentials, tc)
{
	struct route route;
	pid_t child;
	int source, status;

	(void)tc;
	alarm(15);
	route = (struct route){ .target = endpoint(credentials, NULL,
	    DOOR_ALLOW_FORWARD) };
	source = endpoint(relay, &route, DOOR_ALLOW_FORWARD);
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		struct request request;
		pid_t seen = 0;

		init_request(&request, source);
		(void)run_request(&request);
		memcpy(&seen, request.reply, sizeof(seen));
		_exit(request.result == 0 && seen == getpid() ? 0 : 1);
	}
	ATF_REQUIRE_EQ(waitpid(child, &status, 0), child);
	ATF_REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	test_close_door(source);
	test_close_door(route.target);
}

static void
queued_terminal(int operation)
{
	struct request request;
	struct route route;
	pthread_t thread;
	int source;
	struct door_ioc_cancel cancel = { .dican_version = DOOR_ABI_VERSION,
	    .dican_call_id = 99 };

	alarm(15);
	route = (struct route){ .target = raw_create(DOOR_ALLOW_FORWARD) };
	source = endpoint(relay, &route, DOOR_ALLOW_FORWARD);
	init_request(&request, source);
	ATF_REQUIRE_EQ(pthread_create(&thread, NULL, run_request, &request), 0);
	raw_wait_pending(route.target, 1);
	if (operation == 0)
		ATF_REQUIRE_EQ(raw_op(DOOR_SC_CANCEL, source,
		    (long)(uintptr_t)&cancel, 0, 0, 0), 0);
	else
		ATF_REQUIRE_EQ(door_revoke(operation == 1 ? source : route.target), 0);
	ATF_REQUIRE_EQ(pthread_join(thread, NULL), 0);
	ATF_REQUIRE_EQ(request.result, -1);
	ATF_REQUIRE_EQ(request.error, operation == 0 ? ECANCELED : EBADF);
	/* Closing the reply does not retract work already transferred. */
	raw_wait_pending(route.target, operation == 0 ? 1 : 0);
	if (operation != 1)
		ATF_REQUIRE_EQ(door_revoke(source), 0);
	(void)close(source);
	if (operation != 2)
		ATF_REQUIRE_EQ(door_revoke(route.target), 0);
	(void)close(route.target);
}

ATF_TC_WITHOUT_HEAD(cancel_closes_reply);
ATF_TC_BODY(cancel_closes_reply, tc) { (void)tc; queued_terminal(0); }
static void
wait_backend_entered(void)
{
	(void)pthread_mutex_lock(&gate_lock);
	while (!entered)
		(void)pthread_cond_wait(&gate_cv, &gate_lock);
	(void)pthread_mutex_unlock(&gate_lock);
}

static void
release_backend(void)
{
	(void)pthread_mutex_lock(&gate_lock);
	released = true;
	(void)pthread_cond_broadcast(&gate_cv);
	(void)pthread_mutex_unlock(&gate_lock);
}

ATF_TC_WITHOUT_HEAD(source_revoke_survives);
ATF_TC_BODY(source_revoke_survives, tc)
{
	struct request request;
	struct route route;
	pthread_t thread;
	int source;

	(void)tc;
	alarm(15);
	route = (struct route){ .target = endpoint(blocked, NULL,
	    DOOR_ALLOW_FORWARD) };
	source = endpoint(relay, &route, DOOR_ALLOW_FORWARD);
	init_request(&request, source);
	ATF_REQUIRE_EQ(pthread_create(&thread, NULL, run_request, &request), 0);
	wait_backend_entered();
	ATF_REQUIRE_EQ(door_revoke(source), 0);
	release_backend();
	ATF_REQUIRE_EQ(pthread_join(thread, NULL), 0);
	ATF_REQUIRE_EQ(request.result, 0);
	ATF_REQUIRE(memcmp(request.reply, "payload", 8) == 0);
	(void)close(source);
	test_close_door(route.target);
}

ATF_TC_WITHOUT_HEAD(intermediate_revoke_survives);
ATF_TC_BODY(intermediate_revoke_survives, tc)
{
	struct request request;
	struct route front, middle;
	pthread_t thread;
	int source;

	(void)tc;
	alarm(15);
	middle = (struct route){ .target = endpoint(blocked, NULL,
	    DOOR_ALLOW_FORWARD) };
	front = (struct route){ .target = endpoint(relay, &middle,
	    DOOR_ALLOW_FORWARD) };
	source = endpoint(relay, &front, DOOR_ALLOW_FORWARD);
	init_request(&request, source);
	ATF_REQUIRE_EQ(pthread_create(&thread, NULL, run_request, &request), 0);
	wait_backend_entered();
	ATF_REQUIRE_EQ(door_revoke(front.target), 0);
	ATF_REQUIRE_EQ(door_revoke(source), 0);
	release_backend();
	ATF_REQUIRE_EQ(pthread_join(thread, NULL), 0);
	ATF_REQUIRE_EQ(request.result, 0);
	ATF_REQUIRE(memcmp(request.reply, "payload", 8) == 0);
	(void)close(source);
	(void)close(front.target);
	test_close_door(middle.target);
}

ATF_TC_WITHOUT_HEAD(client_exit_after_transfer);
ATF_TC_BODY(client_exit_after_transfer, tc)
{
	struct route route;
	pid_t child;
	int source, status;

	(void)tc;
	alarm(15);
	route = (struct route){ .target = endpoint(blocked, NULL,
	    DOOR_ALLOW_FORWARD) };
	source = endpoint(relay, &route, DOOR_ALLOW_FORWARD);
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		struct request request;

		init_request(&request, source);
		(void)run_request(&request);
		_exit(2);
	}
	wait_backend_entered();
	ATF_REQUIRE_EQ(kill(child, SIGKILL), 0);
	ATF_REQUIRE_EQ(waitpid(child, &status, 0), child);
	ATF_REQUIRE(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
	release_backend();
	/* A new request crosses the same one-worker backend after its late reply. */
	require_echo(source);
	test_close_door(source);
	test_close_door(route.target);
}

ATF_TC_WITHOUT_HEAD(target_revoke_completes);
ATF_TC_BODY(target_revoke_completes, tc) { (void)tc; queued_terminal(2); }

ATF_TC_WITHOUT_HEAD(target_worker_exit);
ATF_TC_BODY(target_worker_exit, tc)
{
	struct route route;
	struct request request;
	int source;

	(void)tc;
	alarm(15);
	route = (struct route){ .target = endpoint(exit_worker, NULL,
	    DOOR_ALLOW_FORWARD) };
	source = endpoint(relay, &route, DOOR_ALLOW_FORWARD);
	init_request(&request, source);
	(void)run_request(&request);
	ATF_REQUIRE_EQ(request.result, -1);
	ATF_REQUIRE_EQ(request.error, ECONNRESET);
	test_close_door(source);
	test_close_door(route.target);
}

ATF_TC_WITHOUT_HEAD(relay_exit_after_forward);
ATF_TC_BODY(relay_exit_after_forward, tc)
{
	struct route route;
	int source;

	(void)tc;
	alarm(15);
	route = (struct route){ .target = endpoint(echo, NULL,
	    DOOR_ALLOW_FORWARD), .operation = 3 };
	source = endpoint(relay, &route, DOOR_ALLOW_FORWARD);
	require_echo(source);
	test_close_door(source);
	test_close_door(route.target);
}

ATF_TC_WITHOUT_HEAD(failure_preserves_callback);
ATF_TC_BODY(failure_preserves_callback, tc)
{
	struct route route;
	struct request request;
	int source, error;

	(void)tc;
	alarm(15);
	for (unsigned i = 0; i < 4; i++) {
		route = (struct route){ .target = endpoint(echo, NULL,
		    i == 0 ? 0 : DOOR_ALLOW_FORWARD),
		    .operation = i == 1 ? 1 : (i == 2 ? 2 : 0) };
		source = endpoint(relay, &route, DOOR_ALLOW_FORWARD);
		if (i == 3) {
			test_close_door(route.target);
			route.target = source;
		}
		init_request(&request, source);
		(void)run_request(&request);
		memcpy(&error, request.reply, sizeof(error));
		ATF_REQUIRE_EQ(request.result, 0);
		ATF_REQUIRE_EQ(request.call.dic_reply_size, sizeof(error));
		ATF_REQUIRE_EQ(error, i == 0 ? EPERM :
		    (i == 1 ? EFAULT : (i == 2 ? EMSGSIZE : ELOOP)));
		test_close_door(source);
		if (i != 3)
			test_close_door(route.target);
	}
}

ATF_TC_WITHOUT_HEAD(chain_depth_bound);
ATF_TC_BODY(chain_depth_bound, tc)
{
	struct route routes[DOOR_FORWARD_MAX_DEPTH + 1];
	int fds[DOOR_FORWARD_MAX_DEPTH + 2], error;
	struct request request;

	(void)tc;
	alarm(15);
	fds[DOOR_FORWARD_MAX_DEPTH + 1] = endpoint(echo, NULL,
	    DOOR_ALLOW_FORWARD);
	for (int i = DOOR_FORWARD_MAX_DEPTH; i >= 0; i--) {
		routes[i] = (struct route){ .target = fds[i + 1] };
		fds[i] = endpoint(relay, &routes[i], DOOR_ALLOW_FORWARD);
	}
	/* Exactly eight forwards succeeds; a ninth leaves a local error reply. */
	require_echo(fds[1]);
	init_request(&request, fds[0]);
	(void)run_request(&request);
	memcpy(&error, request.reply, sizeof(error));
	ATF_REQUIRE_EQ(request.result, 0);
	ATF_REQUIRE_EQ(error, ELOOP);
	for (unsigned i = 0; i < DOOR_FORWARD_MAX_DEPTH + 2; i++)
		test_close_door(fds[i]);
}

ATF_TC_WITHOUT_HEAD(descriptors_not_forwarded);
ATF_TC_BODY(descriptors_not_forwarded, tc)
{
	struct route route;
	door_desc_t descriptor;
	door_arg_t arg;
	char data[] = "request";
	int source, file, error = 0;

	(void)tc;
	alarm(15);
	route = (struct route){ .target = endpoint(echo, NULL,
	    DOOR_ALLOW_FORWARD) };
	source = endpoint(relay, &route, DOOR_ALLOW_FORWARD);
	file = test_make_regular_fd();
	ATF_REQUIRE(file >= 0);
	test_init_desc(&descriptor, file, 0);
	test_init_call(&arg, (char *)&error, sizeof(error));
	arg.data_ptr = data;
	arg.data_size = sizeof(data);
	arg.desc_ptr = &descriptor;
	arg.desc_num = 1;
	ATF_REQUIRE_EQ(door_call(source, &arg), 0);
	ATF_REQUIRE_EQ(arg.data_size, sizeof(error));
	memcpy(&error, arg.data_ptr, sizeof(error));
	ATF_REQUIRE_EQ(error, ENOTSUP);
	ATF_REQUIRE(test_fd_valid(file));
	(void)close(file);
	test_close_door(source);
	test_close_door(route.target);
}

ATF_TC_WITHOUT_HEAD(data_size_boundaries);
ATF_TC_BODY(data_size_boundaries, tc)
{
	struct route route;
	door_arg_t arg;
	char *data, *reply;
	int source;

	(void)tc;
	alarm(15);
	data = malloc(DOOR_FORWARD_DATA_MAX);
	reply = malloc(DOOR_FORWARD_DATA_MAX);
	ATF_REQUIRE(data != NULL && reply != NULL);
	memset(data, 0x5a, DOOR_FORWARD_DATA_MAX);
	route = (struct route){ .target = endpoint(echo, NULL,
	    DOOR_ALLOW_FORWARD) };
	source = endpoint(relay, &route, DOOR_ALLOW_FORWARD);
	for (unsigned i = 0; i < 2; i++) {
		size_t size = i == 0 ? 0 : DOOR_FORWARD_DATA_MAX;
		int result, error;

		test_init_call(&arg, reply, DOOR_FORWARD_DATA_MAX);
		arg.data_ptr = data;
		arg.data_size = size;

		errno = 0;
		result = door_call(source, &arg);
		error = errno;
		ATF_REQUIRE_MSG(result == 0,
		    "forward bytes=%zu result=%d errno=%d (%s)",
		    size, result, error, strerror(error));
		ATF_REQUIRE_EQ(arg.data_size, size);
		ATF_REQUIRE(memcmp(arg.data_ptr, data, size) == 0);
	}
	free(data);
	free(reply);
	test_close_door(source);
	test_close_door(route.target);
}

static int
transfer_endpoint(int control, int door)
{
	union {
		struct cmsghdr align;
		char bytes[CMSG_SPACE(sizeof(int))];
	} ancillary = { 0 };
	char marker = 'D';
	struct iovec iov = { .iov_base = &marker, .iov_len = sizeof(marker) };
	struct msghdr msg = {
		.msg_iov = &iov,
		.msg_iovlen = 1,
		.msg_control = ancillary.bytes,
		.msg_controllen = sizeof(ancillary.bytes),
	};
	struct cmsghdr *cmsg;

	if (door != -1) {
		cmsg = CMSG_FIRSTHDR(&msg);
		cmsg->cmsg_level = SOL_SOCKET;
		cmsg->cmsg_type = SCM_RIGHTS;
		cmsg->cmsg_len = CMSG_LEN(sizeof(door));
		memcpy(CMSG_DATA(cmsg), &door, sizeof(door));
		return (sendmsg(control, &msg, 0) == 1 ? 0 : -1);
	}

	if (recvmsg(control, &msg, 0) != 1)
		return (-1);

	cmsg = CMSG_FIRSTHDR(&msg);
	if (marker != 'D' || (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) != 0 ||
	    cmsg == NULL || cmsg->cmsg_level != SOL_SOCKET ||
	    cmsg->cmsg_type != SCM_RIGHTS ||
	    cmsg->cmsg_len != CMSG_LEN(sizeof(door))) {
		errno = EPROTO;
		return (-1);
	}

	memcpy(&door, CMSG_DATA(cmsg), sizeof(door));
	return (door);
}

static void
require_prison0(void)
{
	int jailed;
	size_t size = sizeof(jailed);

	ATF_REQUIRE_EQ(sysctlbyname("security.jail.jailed", &jailed, &size,
	    NULL, 0), 0);
	if (jailed != 0)
		atf_tc_skip("This test creates a temporary jail from prison0");
}

static void
enter_test_prison(void)
{
	char path_key[] = "path", path[] = "/";
	char host_key[] = "host.hostname", hostname[] = "door-forward-test";
	struct iovec parameters[] = {
		{ .iov_base = path_key, .iov_len = sizeof(path_key) },
		{ .iov_base = path, .iov_len = sizeof(path) },
		{ .iov_base = host_key, .iov_len = sizeof(host_key) },
		{ .iov_base = hostname, .iov_len = sizeof(hostname) },
	};

	/* No persist flag: the jail disappears when its only child exits.
	 * Inherited descriptors are intentional capabilities for these tests. */
	ATF_REQUIRE_MSG(jail_set(parameters, nitems(parameters),
	    JAIL_CREATE | JAIL_ATTACH) >= 0, "jail_set: %s", strerror(errno));
}

ATF_TC(delegated_client_prison);
ATF_TC_HEAD(delegated_client_prison, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}

ATF_TC_BODY(delegated_client_prison, tc)
{
	struct route route;
	pid_t child;
	int source, status;

	(void)tc;
	require_prison0();
	alarm(20);
	route = (struct route){ .target = endpoint(credentials, NULL,
	    DOOR_ALLOW_FORWARD) };
	source = endpoint(relay, &route, DOOR_ALLOW_FORWARD);
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		struct request request;
		pid_t seen = 0;

		alarm(15);
		/* Neither host endpoint exports DOOR_CROSS_JAIL. The client
		 * uses an inherited source FD; it receives no backend FD. */
		(void)close(route.target);
		enter_test_prison();
		init_request(&request, source);
		(void)run_request(&request);
		memcpy(&seen, request.reply, sizeof(seen));
		_exit(request.result == 0 &&
		    request.call.dic_reply_size == sizeof(seen) &&
		    seen == getpid() ? 0 : 1);
	}
	ATF_REQUIRE_EQ(waitpid(child, &status, 0), child);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "jailed original client failed: wait status=%d", status);
	test_close_door(source);
	test_close_door(route.target);
}

ATF_TC(delegated_relay_prison);
ATF_TC_HEAD(delegated_relay_prison, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}

ATF_TC_BODY(delegated_relay_prison, tc)
{
	struct request request;
	pid_t child, seen = 0;
	char marker = 'Q';
	int control[2], backend, source, status;

	(void)tc;
	require_prison0();
	alarm(20);
	backend = endpoint(credentials, NULL, DOOR_ALLOW_FORWARD);
	ATF_REQUIRE_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, control), 0);
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		struct route route = { .target = backend };
		int fd;

		alarm(15);
		(void)close(control[0]);
		enter_test_prison();
		fd = endpoint(relay, &route, DOOR_ALLOW_FORWARD);
		if (transfer_endpoint(control[1], fd) != 0 ||
		    read(control[1], &marker, 1) != 1 || marker != 'Q')
			_exit(2);
		test_close_door(fd);
		(void)close(backend);
		(void)close(control[1]);
		_exit(0);
	}
	(void)close(control[1]);
	source = transfer_endpoint(control[0], -1);
	ATF_REQUIRE(source >= 0);
	init_request(&request, source);
	(void)run_request(&request);
	ATF_REQUIRE_MSG(request.result == 0, "jailed relay result=%d errno=%d",
	    request.result, request.error);
	ATF_REQUIRE_EQ(request.call.dic_reply_size, sizeof(seen));
	memcpy(&seen, request.reply, sizeof(seen));
	ATF_REQUIRE_EQ(seen, getpid());
	ATF_REQUIRE_EQ(write(control[0], &marker, 1), 1);
	ATF_REQUIRE_EQ(waitpid(child, &status, 0), child);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "jailed relay failed: wait status=%d", status);
	(void)close(control[0]);
	(void)close(source);
	test_close_door(backend);
}

ATF_TC_WITHOUT_HEAD(target_requires_call_right);
ATF_TC_BODY(target_requires_call_right, tc)
{
	struct request request;
	struct route route;
	cap_rights_t rights;
	int backend, source, error = 0;

	(void)tc;
	alarm(15);
	backend = endpoint(echo, NULL, DOOR_ALLOW_FORWARD);
	route = (struct route){ .target = dup(backend) };
	ATF_REQUIRE(route.target >= 0);
	cap_rights_init(&rights, CAP_DOOR_INFO);
	ATF_REQUIRE_EQ(cap_rights_limit(route.target, &rights), 0);
	source = endpoint(relay, &route, DOOR_ALLOW_FORWARD);
	init_request(&request, source);
	(void)run_request(&request);
	ATF_REQUIRE_EQ(request.result, 0);
	ATF_REQUIRE_EQ(request.call.dic_reply_size, sizeof(error));
	memcpy(&error, request.reply, sizeof(error));
	ATF_REQUIRE_EQ(error, ENOTCAPABLE);
	/* Failed delegation left the callback able to return its error. */
	test_close_door(source);
	(void)close(route.target);
	test_close_door(backend);
}

ATF_TC_WITHOUT_HEAD(relay_process_exit_after_transfer);
ATF_TC_BODY(relay_process_exit_after_transfer, tc)
{
	struct request request;
	pthread_t thread;
	pid_t child;
	int control[2], backend, source, status;

	(void)tc;
	alarm(15);
	backend = endpoint(blocked, NULL, DOOR_ALLOW_FORWARD);
	ATF_REQUIRE_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, control), 0);
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		struct route route = { .target = backend };
		int fd;

		(void)close(control[0]);
		fd = endpoint(relay, &route, DOOR_ALLOW_FORWARD);
		if (transfer_endpoint(control[1], fd) != 0)
			_exit(2);
		for (;;)
			(void)pause();
	}
	(void)close(control[1]);
	source = transfer_endpoint(control[0], -1);
	ATF_REQUIRE(source >= 0);
	(void)close(control[0]);
	init_request(&request, source);
	ATF_REQUIRE_EQ(pthread_create(&thread, NULL, run_request, &request), 0);
	wait_backend_entered();
	ATF_REQUIRE_EQ(kill(child, SIGKILL), 0);
	ATF_REQUIRE_EQ(waitpid(child, &status, 0), child);
	ATF_REQUIRE(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
	release_backend();
	ATF_REQUIRE_EQ(pthread_join(thread, NULL), 0);
	ATF_REQUIRE_EQ(request.result, 0);
	ATF_REQUIRE(memcmp(request.reply, "payload", 8) == 0);
	(void)close(source);
	test_close_door(backend);
}

ATF_TC_WITHOUT_HEAD(transformed_data_chain);
ATF_TC_BODY(transformed_data_chain, tc)
{
	struct request request;
	struct route routes[3];
	int fds[4];

	(void)tc;
	alarm(15);
	fds[3] = endpoint(echo, NULL, DOOR_ALLOW_FORWARD);
	for (int i = 2; i >= 0; i--) {
		routes[i] = (struct route){ .target = fds[i + 1], .operation = 4 };
		fds[i] = endpoint(relay, &routes[i], DOOR_ALLOW_FORWARD);
	}
	init_request(&request, fds[0]);
	(void)run_request(&request);
	ATF_REQUIRE_EQ(request.result, 0);
	ATF_REQUIRE_EQ(request.call.dic_reply_size, 8);
	ATF_REQUIRE(memcmp(request.reply, "sayload", 8) == 0);
	for (int i = 0; i < 4; i++)
		test_close_door(fds[i]);
}

struct cancel_request {
	int fd;
	int result;
	int error;
};

static void *
race_cancel(void *arg)
{
	struct cancel_request *request = arg;
	struct door_ioc_cancel cancel = { .dican_version = DOOR_ABI_VERSION,
	    .dican_call_id = 99 };

	request->result = (int)raw_op(DOOR_SC_CANCEL, request->fd,
	    (long)(uintptr_t)&cancel, 0, 0, 0);
	request->error = errno;
	return (NULL);
}

/* Hold the first callback after its forwarded reply has completed. A new
 * caller must queue until this worker returns to the receive loop. */
static unsigned rewait_completions;

static void
return_then_hold(void *cookie, char *data, size_t size, door_desc_t *desc,
    uint_t count)
{
	(void)cookie;
	(void)desc;
	(void)count;
	(void)door_return(data, size, NULL, 0);
	if (++rewait_completions != 1)
		return;

	(void)pthread_mutex_lock(&gate_lock);
	entered = true;
	(void)pthread_cond_broadcast(&gate_cv);
	while (!released)
		(void)pthread_cond_wait(&gate_cv, &gate_lock);
	(void)pthread_mutex_unlock(&gate_lock);
}

ATF_TC_WITHOUT_HEAD(forward_reply_rewait_boundary);
ATF_TC_BODY(forward_reply_rewait_boundary, tc)
{
	struct route route;
	struct request request;
	pthread_t client;
	int source;

	(void)tc;
	alarm(30);
	route = (struct route){ .target = endpoint(return_then_hold, NULL,
	    DOOR_ALLOW_FORWARD) };
	source = endpoint(relay, &route, DOOR_ALLOW_FORWARD);
	require_echo(source);
	wait_backend_entered();

	init_request(&request, route.target);
	ATF_REQUIRE_EQ(pthread_create(&client, NULL, run_request, &request), 0);
	raw_wait_pending(route.target, 1);
	release_backend();
	ATF_REQUIRE_EQ(pthread_join(client, NULL), 0);
	ATF_REQUIRE_MSG(request.result == 0,
	    "receive after REWAIT result=%d errno=%d (%s)",
	    request.result, request.error, strerror(request.error));
	ATF_REQUIRE_EQ(request.call.dic_reply_size, 8);
	ATF_REQUIRE(memcmp(request.reply, "payload", 8) == 0);
	test_close_door(source);
	test_close_door(route.target);
}

struct parallel_request {
	int fd;
	unsigned index;
};

static void *
parallel_forward_run(void *arg)
{
	struct parallel_request *client = arg;
	struct request request;

	for (unsigned i = 0; i < 1000; i++) {
		init_request(&request, client->fd);
		request.call.dic_call_id = 1 + client->index + 8 * i;
		(void)run_request(&request);
		ATF_REQUIRE_MSG(request.result == 0,
		    "client=%u iteration=%u result=%d errno=%d (%s)",
		    client->index, i, request.result, request.error,
		    strerror(request.error));
		ATF_REQUIRE_EQ(request.call.dic_reply_size, 8);
		ATF_REQUIRE(memcmp(request.reply, "payload", 8) == 0);
	}
	return (NULL);
}

ATF_TC_WITHOUT_HEAD(parallel_shared_endpoints);
ATF_TC_BODY(parallel_shared_endpoints, tc)
{
	struct parallel_request clients[8];
	struct route route;
	pthread_t threads[8];
	int source;

	(void)tc;
	alarm(30);
	route = (struct route){ .target = endpoint_workers(echo, NULL,
	    DOOR_ALLOW_FORWARD, 8) };
	source = endpoint_workers(relay, &route, DOOR_ALLOW_FORWARD, 8);
	for (unsigned i = 0; i < 8; i++) {
		clients[i] = (struct parallel_request){ .fd = source, .index = i };
		ATF_REQUIRE_EQ(pthread_create(&threads[i], NULL,
		    parallel_forward_run, &clients[i]), 0);
	}
	for (unsigned i = 0; i < 8; i++)
		ATF_REQUIRE_EQ(pthread_join(threads[i], NULL), 0);
	test_close_door(source);
	test_close_door(route.target);
}

ATF_TC_WITHOUT_HEAD(cancel_reply_race);
ATF_TC_BODY(cancel_reply_race, tc)
{
	struct route route;
	int source;

	(void)tc;
	alarm(30);
	route = (struct route){ .target = endpoint(blocked, NULL,
	    DOOR_ALLOW_FORWARD) };
	source = endpoint(relay, &route, DOOR_ALLOW_FORWARD);
	for (int i = 0; i < 64; i++) {
		struct request request;
		struct cancel_request cancel = { .fd = source };
		pthread_t client_thread, cancel_thread;

		(void)pthread_mutex_lock(&gate_lock);
		entered = released = false;
		(void)pthread_mutex_unlock(&gate_lock);
		init_request(&request, source);
		ATF_REQUIRE_EQ(pthread_create(&client_thread, NULL,
		    run_request, &request), 0);
		wait_backend_entered();
		ATF_REQUIRE_EQ(pthread_create(&cancel_thread, NULL,
		    race_cancel, &cancel), 0);
		release_backend();
		ATF_REQUIRE_EQ(pthread_join(cancel_thread, NULL), 0);
		ATF_REQUIRE_EQ(pthread_join(client_thread, NULL), 0);
		if (cancel.result == 0) {
			ATF_REQUIRE_MSG(request.result == -1 &&
			    request.error == ECANCELED,
			    "iteration=%d cancel succeeded; CALL result=%d errno=%d (%s)",
			    i, request.result, request.error, strerror(request.error));
		} else {
			ATF_REQUIRE_EQ(cancel.result, -1);
			ATF_REQUIRE(cancel.error == EALREADY || cancel.error == ESRCH);
			ATF_REQUIRE_MSG(request.result == 0,
			    "iteration=%d cancel errno=%d; CALL result=%d errno=%d (%s)",
			    i, cancel.error, request.result, request.error,
			    strerror(request.error));
			ATF_REQUIRE(memcmp(request.reply, "payload", 8) == 0);
		}
		/* The one-worker backend must finish any discarded late reply
		 * before the gate is reset for the next iteration. */
		require_echo(route.target);
	}
	test_close_door(source);
	test_close_door(route.target);
}

struct async_result {
	uint64_t id;
	unsigned count;
	int status;
	size_t size;
	char data[128];
};

static void
async_complete(uint64_t id, int status, const void *data, size_t size,
    void *cookie)
{
	struct async_result *result = cookie;

	ATF_REQUIRE_EQ(id, result->id);
	ATF_REQUIRE_EQ(result->count, 0);
	ATF_REQUIRE(size <= sizeof(result->data));
	result->count++;
	result->status = status;
	result->size = size;
	if (size != 0)
		memcpy(result->data, data, size);
}

static void
async_submit(door_async_t *ctx, struct async_result *result,
    const void *data, size_t size)
{
	memset(result, 0, sizeof(*result));
	ATF_REQUIRE_EQ(door_async_submit(ctx, data, size, async_complete,
	    result, &result->id), 0);
}

static void
async_wait(door_async_t *ctx, struct async_result *result)
{
	struct pollfd event = { .fd = door_async_poll_fd(ctx), .events = POLLIN };
	int count;

	while (result->count == 0) {
		count = door_async_dispatch(ctx, 64);
		ATF_REQUIRE_MSG(count >= 0, "async dispatch: %s", strerror(errno));
		if (result->count != 0)
			break;
		ATF_REQUIRE_EQ(poll(&event, 1, 5000), 1);
		ATF_REQUIRE((event.revents & POLLIN) != 0);
	}
}

ATF_TC_WITHOUT_HEAD(async_data_chain_window);
ATF_TC_BODY(async_data_chain_window, tc)
{
	struct async_result results[64];
	struct route routes[3];
	door_async_t *ctx;
	uint64_t value;
	int fds[4];

	(void)tc;
	alarm(30);
	fds[3] = endpoint(echo, NULL, DOOR_ALLOW_FORWARD);
	for (int i = 2; i >= 0; i--) {
		routes[i] = (struct route){ .target = fds[i + 1] };
		fds[i] = endpoint(relay, &routes[i], DOOR_ALLOW_FORWARD);
	}
	ATF_REQUIRE_EQ(door_async_open_poll(fds[0], 64, &ctx), 0);
	for (uint64_t i = 0; i < 64; i++) {
		value = i;
		async_submit(ctx, &results[i], &value, sizeof(value));
	}
	for (uint64_t i = 0; i < 64; i++) {
		async_wait(ctx, &results[i]);
		ATF_REQUIRE_EQ(results[i].status, 0);
		ATF_REQUIRE_EQ(results[i].size, sizeof(value));
		memcpy(&value, results[i].data, sizeof(value));
		ATF_REQUIRE_EQ(value, i);
	}
	ATF_REQUIRE_EQ(door_async_close(ctx), 0);
	for (int i = 0; i < 4; i++)
		test_close_door(fds[i]);
}

/* Once B has entered, A has transferred ownership. A's single worker must
 * still handle a local probe; revoke/cancel/close must select at most one reply. */
static void
async_terminal(int operation)
{
	struct async_result result;
	struct route route;
	door_async_t *ctx;
	door_arg_t probe;
	char response[8], data = 'P';
	int source;

	alarm(20);
	route = (struct route){ .target = endpoint(blocked, NULL,
	    DOOR_ALLOW_FORWARD) };
	source = endpoint(relay, &route, DOOR_ALLOW_FORWARD);
	ATF_REQUIRE_EQ(door_async_open_poll(source, 4, &ctx), 0);
	async_submit(ctx, &result, "payload", 8);
	wait_backend_entered();
	test_init_call(&probe, response, sizeof(response));
	probe.data_ptr = &data;
	probe.data_size = 1;
	ATF_REQUIRE_EQ(door_call(source, &probe), 0);
	ATF_REQUIRE_EQ(probe.data_size, 1);
	ATF_REQUIRE_EQ(probe.data_ptr[0], 'P');

	if (operation == 0)
		ATF_REQUIRE_EQ(door_revoke(source), 0);
	else if (operation == 1)
		ATF_REQUIRE_EQ(door_revoke(route.target), 0);
	else if (operation == 2)
		ATF_REQUIRE_EQ(door_async_cancel(ctx, result.id), 0);
	else if (operation == 3) {
		ATF_REQUIRE_EQ(door_async_close(ctx), 0);
		ATF_REQUIRE_EQ(result.count, 1);
		ATF_REQUIRE_EQ(result.status, ECANCELED);
	}

	if (operation == 1 || operation == 2) {
		async_wait(ctx, &result);
		ATF_REQUIRE_EQ(result.status, operation == 1 ? EBADF : ECANCELED);
	}
	release_backend();
	if (operation == 0) {
		async_wait(ctx, &result);
		ATF_REQUIRE_EQ(result.status, 0);
		ATF_REQUIRE_EQ(result.size, 8);
		ATF_REQUIRE(memcmp(result.data, "payload", 8) == 0);
	}
	if (operation != 1)
		require_echo(route.target); /* late discarded reply has left B */
	if (operation != 3) {
		ATF_REQUIRE(door_async_dispatch(ctx, 64) >= 0);
		ATF_REQUIRE_EQ(result.count, 1);
		ATF_REQUIRE_EQ(door_async_close(ctx), 0);
	}
	test_close_door(source);
	test_close_door(route.target);
}

ATF_TC_WITHOUT_HEAD(async_source_revoke_survives);
ATF_TC_BODY(async_source_revoke_survives, tc)
{
	(void)tc;
	async_terminal(0);
}

ATF_TC_WITHOUT_HEAD(async_target_revoke_completes);
ATF_TC_BODY(async_target_revoke_completes, tc)
{
	(void)tc;
	async_terminal(1);
}

ATF_TC_WITHOUT_HEAD(async_cancel_closes_reply);
ATF_TC_BODY(async_cancel_closes_reply, tc)
{
	(void)tc;
	async_terminal(2);
}

ATF_TC_WITHOUT_HEAD(async_close_discards_late_reply);
ATF_TC_BODY(async_close_discards_late_reply, tc)
{
	(void)tc;
	async_terminal(3);
}

ATF_TC_WITHOUT_HEAD(async_target_worker_exit);
ATF_TC_BODY(async_target_worker_exit, tc)
{
	struct async_result result;
	struct route route;
	door_async_t *ctx;
	int source;

	(void)tc;
	alarm(15);
	route = (struct route){ .target = endpoint(exit_worker, NULL,
	    DOOR_ALLOW_FORWARD) };
	source = endpoint(relay, &route, DOOR_ALLOW_FORWARD);
	ATF_REQUIRE_EQ(door_async_open_poll(source, 1, &ctx), 0);
	async_submit(ctx, &result, "payload", 8);
	async_wait(ctx, &result);
	ATF_REQUIRE_EQ(result.status, ECONNRESET);
	ATF_REQUIRE_EQ(door_async_close(ctx), 0);
	test_close_door(source);
	test_close_door(route.target);
}

ATF_TC_WITHOUT_HEAD(async_original_client_credentials);
ATF_TC_BODY(async_original_client_credentials, tc)
{
	struct async_result result;
	struct route route;
	door_async_t *ctx;
	pid_t child;
	int source, status;

	(void)tc;
	alarm(15);
	route = (struct route){ .target = endpoint(credentials, NULL,
	    DOOR_ALLOW_FORWARD) };
	source = endpoint(relay, &route, DOOR_ALLOW_FORWARD);
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		pid_t seen = 0;

		ATF_REQUIRE_EQ(door_async_open_poll(source, 1, &ctx), 0);
		async_submit(ctx, &result, "payload", 8);
		async_wait(ctx, &result);
		memcpy(&seen, result.data, sizeof(seen));
		ATF_REQUIRE_EQ(door_async_close(ctx), 0);
		_exit(result.status == 0 && result.size == sizeof(seen) &&
		    seen == getpid() ? 0 : 1);
	}
	ATF_REQUIRE_EQ(waitpid(child, &status, 0), child);
	ATF_REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	test_close_door(source);
	test_close_door(route.target);
}

ATF_TC_WITHOUT_HEAD(async_failure_preserves_callback);
ATF_TC_BODY(async_failure_preserves_callback, tc)
{
	struct async_result result;
	struct route route;
	door_async_t *ctx;
	int source, error = 0;

	(void)tc;
	alarm(15);
	route = (struct route){ .target = endpoint(echo, NULL,
	    DOOR_ALLOW_FORWARD), .operation = 1 };
	source = endpoint(relay, &route, DOOR_ALLOW_FORWARD);
	ATF_REQUIRE_EQ(door_async_open_poll(source, 1, &ctx), 0);
	async_submit(ctx, &result, "payload", 8);
	async_wait(ctx, &result);
	ATF_REQUIRE_EQ(result.status, 0);
	ATF_REQUIRE_EQ(result.size, sizeof(error));
	memcpy(&error, result.data, sizeof(error));
	ATF_REQUIRE_EQ(error, EFAULT);
	ATF_REQUIRE_EQ(door_async_close(ctx), 0);
	test_close_door(source);
	test_close_door(route.target);
}

struct async_cancel_request {
	door_async_t *ctx;
	uint64_t id;
	int result;
	int error;
};

static void *
async_race_cancel(void *cookie)
{
	struct async_cancel_request *request = cookie;

	request->result = door_async_cancel(request->ctx, request->id);
	request->error = errno;
	return (NULL);
}

ATF_TC_WITHOUT_HEAD(async_cancel_reply_race);
ATF_TC_BODY(async_cancel_reply_race, tc)
{
	struct async_result result;
	struct route route;
	door_async_t *ctx;
	int source;

	(void)tc;
	alarm(30);
	route = (struct route){ .target = endpoint(blocked, NULL,
	    DOOR_ALLOW_FORWARD) };
	source = endpoint(relay, &route, DOOR_ALLOW_FORWARD);
	ATF_REQUIRE_EQ(door_async_open_poll(source, 1, &ctx), 0);
	for (unsigned i = 0; i < 64; i++) {
		struct async_cancel_request cancel;
		pthread_t thread;

		(void)pthread_mutex_lock(&gate_lock);
		entered = released = false;
		(void)pthread_mutex_unlock(&gate_lock);
		async_submit(ctx, &result, "payload", 8);
		wait_backend_entered();
		cancel = (struct async_cancel_request){ .ctx = ctx, .id = result.id };
		ATF_REQUIRE_EQ(pthread_create(&thread, NULL, async_race_cancel, &cancel), 0);
		release_backend();
		ATF_REQUIRE_EQ(pthread_join(thread, NULL), 0);
		async_wait(ctx, &result);
		if (cancel.result == 0)
			ATF_REQUIRE_EQ(result.status, ECANCELED);
		else {
			ATF_REQUIRE(cancel.error == ESRCH || cancel.error == EALREADY);
			ATF_REQUIRE_EQ(result.status, 0);
			ATF_REQUIRE_EQ(result.size, 8);
			ATF_REQUIRE(memcmp(result.data, "payload", 8) == 0);
		}
		require_echo(route.target);
		ATF_REQUIRE(door_async_dispatch(ctx, 64) >= 0);
		ATF_REQUIRE_EQ(result.count, 1);
	}
	ATF_REQUIRE_EQ(door_async_close(ctx), 0);
	test_close_door(source);
	test_close_door(route.target);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, async_cancel_reply_race);
	ATF_TP_ADD_TC(tp, async_data_chain_window);
	ATF_TP_ADD_TC(tp, async_source_revoke_survives);
	ATF_TP_ADD_TC(tp, async_target_revoke_completes);
	ATF_TP_ADD_TC(tp, async_cancel_closes_reply);
	ATF_TP_ADD_TC(tp, async_close_discards_late_reply);
	ATF_TP_ADD_TC(tp, async_target_worker_exit);
	ATF_TP_ADD_TC(tp, async_original_client_credentials);
	ATF_TP_ADD_TC(tp, async_failure_preserves_callback);
	ATF_TP_ADD_TC(tp, delegated_client_prison);
	ATF_TP_ADD_TC(tp, delegated_relay_prison);
	ATF_TP_ADD_TC(tp, target_requires_call_right);
	ATF_TP_ADD_TC(tp, parallel_shared_endpoints);
	ATF_TP_ADD_TC(tp, forward_reply_rewait_boundary);
	ATF_TP_ADD_TC(tp, descriptors_not_forwarded);
	ATF_TP_ADD_TC(tp, data_size_boundaries);
	ATF_TP_ADD_TC(tp, data_chain);
	ATF_TP_ADD_TC(tp, relay_worker_released);
	ATF_TP_ADD_TC(tp, original_client_credentials);
	ATF_TP_ADD_TC(tp, cancel_closes_reply);
	ATF_TP_ADD_TC(tp, source_revoke_survives);
	ATF_TP_ADD_TC(tp, intermediate_revoke_survives);
	ATF_TP_ADD_TC(tp, client_exit_after_transfer);
	ATF_TP_ADD_TC(tp, relay_process_exit_after_transfer);
	ATF_TP_ADD_TC(tp, transformed_data_chain);
	ATF_TP_ADD_TC(tp, cancel_reply_race);
	ATF_TP_ADD_TC(tp, target_revoke_completes);
	ATF_TP_ADD_TC(tp, target_worker_exit);
	ATF_TP_ADD_TC(tp, relay_exit_after_forward);
	ATF_TP_ADD_TC(tp, failure_preserves_callback);
	ATF_TP_ADD_TC(tp, chain_depth_bound);
	return (atf_no_error());
}
