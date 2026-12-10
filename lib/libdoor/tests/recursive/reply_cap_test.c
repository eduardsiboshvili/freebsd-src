/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"

#include <sys/wait.h>
#include <sys/resource.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
static int exported = -1, export_error;

struct client {
	int fd, result, error;
	char response[128];
	size_t size;
};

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

static void
server(void *cookie, char *data, size_t size, door_desc_t *desc, uint_t count)
{
	int fd, error;

	(void)cookie;
	(void)desc;
	(void)count;
	if (size == 1 && data[0] == 'P') {
		(void)door_return(data, size, NULL, 0);
		return;
	}
	fd = door_reply_export();
	error = errno;
	pthread_mutex_lock(&lock);
	exported = fd;
	export_error = fd == -1 ? error : 0;
	pthread_cond_signal(&cv);
	pthread_mutex_unlock(&lock);
	if (fd == -1)
		(void)door_return((char *)&error, sizeof(error), NULL, 0);
}

static int
endpoint(uint_t flags)
{
	int fd;

	alarm(15);
	exported = -1;
	export_error = 0;
	fd = door_xcreate(server, NULL, flags | DOOR_NO_DEPLETION_CB,
	    factory, NULL, NULL, 1);
	ATF_REQUIRE(fd >= 0);
	return (fd);
}

static void *
call_thread(void *cookie)
{
	struct client *client = cookie;
	char request[] = "hello";
	door_arg_t arg = { .data_ptr = request, .data_size = 5,
	    .rbuf = client->response, .rsize = sizeof(client->response) };

	client->result = door_call(client->fd, &arg);
	client->error = errno;
	client->size = arg.data_size;
	return (NULL);
}

static int
take_cap(void)
{
	int fd;

	pthread_mutex_lock(&lock);
	while (exported == -1 && export_error == 0)
		pthread_cond_wait(&cv, &lock);
	fd = exported;
	pthread_mutex_unlock(&lock);
	ATF_REQUIRE_MSG(fd >= 0, "export failed: %s", strerror(export_error));
	ATF_REQUIRE((fcntl(fd, F_GETFD) & FD_CLOEXEC) != 0);
	return (fd);
}

static void
cleanup(int fd)
{
	ATF_REQUIRE(door_revoke(fd) == 0);
	ATF_REQUIRE(close(fd) == 0);
}

static void
require_reply(struct client *client, const char *data, size_t size)
{
	ATF_REQUIRE_MSG(client->result == 0, "call: %s", strerror(client->error));
	ATF_REQUIRE_EQ(client->size, size);
	ATF_REQUIRE(memcmp(client->response, data, size) == 0);
}

ATF_TC_WITHOUT_HEAD(deferred_sync_and_worker_reuse);
ATF_TC_BODY(deferred_sync_and_worker_reuse, tc)
{
	struct client client = { .fd = endpoint(DOOR_ALLOW_DEFER) };
	pthread_t thread;
	char probe = 'P', response[16];
	door_arg_t arg = { .data_ptr = &probe, .data_size = 1,
	    .rbuf = response, .rsize = sizeof(response) };
	int cap;

	(void)tc;
	ATF_REQUIRE(pthread_create(&thread, NULL, call_thread, &client) == 0);
	cap = take_cap();
	/* One worker can serve another call before the deferred reply exists. */
	ATF_REQUIRE(door_call(client.fd, &arg) == 0);
	ATF_REQUIRE(door_reply_send(cap, 0, "later", 5) == 0);
	ATF_REQUIRE(pthread_join(thread, NULL) == 0);
	require_reply(&client, "later", 5);
	ATF_REQUIRE_ERRNO(EALREADY, door_reply_send(cap, 0, "twice", 5) == -1);
	ATF_REQUIRE(close(cap) == 0);
	cleanup(client.fd);
}

ATF_TC_WITHOUT_HEAD(copyin_and_size_rollback);
ATF_TC_BODY(copyin_and_size_rollback, tc)
{
	struct client client = { .fd = endpoint(DOOR_ALLOW_DEFER) };
	pthread_t thread;
	int cap;

	(void)tc;
	ATF_REQUIRE(pthread_create(&thread, NULL, call_thread, &client) == 0);
	cap = take_cap();
	ATF_REQUIRE_ERRNO(EFAULT, door_reply_send(cap, 0, (void *)1, 5) == -1);
	ATF_REQUIRE_ERRNO(EMSGSIZE, door_reply_send(cap, 0, "x", 65537) == -1);
	ATF_REQUIRE_ERRNO(EINVAL, door_reply_send(cap, EIO, "x", 1) == -1);
	ATF_REQUIRE(door_reply_send(cap, 0, "retry", 5) == 0);
	ATF_REQUIRE(pthread_join(thread, NULL) == 0);
	require_reply(&client, "retry", 5);
	close(cap);
	cleanup(client.fd);
}

ATF_TC_WITHOUT_HEAD(aliases_share_one_reply);
ATF_TC_BODY(aliases_share_one_reply, tc)
{
	struct client client = { .fd = endpoint(DOOR_ALLOW_DEFER) };
	pthread_t thread;
	int cap, alias;

	(void)tc;
	ATF_REQUIRE(pthread_create(&thread, NULL, call_thread, &client) == 0);
	cap = take_cap();
	alias = dup(cap);
	ATF_REQUIRE(alias >= 0);
	ATF_REQUIRE(close(cap) == 0);
	ATF_REQUIRE(door_reply_send(alias, 0, "alias", 5) == 0);
	ATF_REQUIRE(pthread_join(thread, NULL) == 0);
	require_reply(&client, "alias", 5);
	ATF_REQUIRE_ERRNO(EALREADY, door_reply_send(alias, 0, NULL, 0) == -1);
	close(alias);
	cleanup(client.fd);
}

ATF_TC_WITHOUT_HEAD(last_close_completes_error);
ATF_TC_BODY(last_close_completes_error, tc)
{
	struct client client = { .fd = endpoint(DOOR_ALLOW_DEFER) };
	pthread_t thread;

	(void)tc;
	ATF_REQUIRE(pthread_create(&thread, NULL, call_thread, &client) == 0);
	ATF_REQUIRE(close(take_cap()) == 0);
	ATF_REQUIRE(pthread_join(thread, NULL) == 0);
	ATF_REQUIRE(client.result == -1 && client.error == ECONNRESET);
	cleanup(client.fd);
}

ATF_TC_WITHOUT_HEAD(explicit_error);
ATF_TC_BODY(explicit_error, tc)
{
	struct client client = { .fd = endpoint(DOOR_ALLOW_DEFER) };
	pthread_t thread;
	int cap;

	(void)tc;
	ATF_REQUIRE(pthread_create(&thread, NULL, call_thread, &client) == 0);
	cap = take_cap();
	ATF_REQUIRE(door_reply_send(cap, EACCES, NULL, 0) == 0);
	ATF_REQUIRE(pthread_join(thread, NULL) == 0);
	ATF_REQUIRE(client.result == -1 && client.error == EACCES);
	close(cap);
	cleanup(client.fd);
}

ATF_TC_WITHOUT_HEAD(source_revoke_preserves_right);
ATF_TC_BODY(source_revoke_preserves_right, tc)
{
	struct client client = { .fd = endpoint(DOOR_ALLOW_DEFER) };
	pthread_t thread;
	int cap;

	(void)tc;
	ATF_REQUIRE(pthread_create(&thread, NULL, call_thread, &client) == 0);
	cap = take_cap();
	ATF_REQUIRE(door_revoke(client.fd) == 0);
	ATF_REQUIRE(door_reply_send(cap, 0, "alive", 5) == 0);
	ATF_REQUIRE(pthread_join(thread, NULL) == 0);
	require_reply(&client, "alive", 5);
	close(cap);
	close(client.fd);
}

struct completion {
	uint64_t id;
	unsigned count;
	int status;
	size_t size;
	char data[32];
};

static void
completed(uint64_t id, int status, const void *data, size_t size, void *cookie)
{
	struct completion *result = cookie;

	ATF_REQUIRE_EQ(id, result->id);
	ATF_REQUIRE_EQ(result->count++, 0);
	ATF_REQUIRE(size <= sizeof(result->data));
	result->status = status;
	result->size = size;
	if (size != 0)
		memcpy(result->data, data, size);
}

static void
wait_completion(door_async_t *ctx, struct completion *result)
{
	struct pollfd event = { .fd = door_async_poll_fd(ctx), .events = POLLIN };

	while (result->count == 0) {
		ATF_REQUIRE(door_async_dispatch(ctx, 16) >= 0);
		if (result->count == 0)
			ATF_REQUIRE(poll(&event, 1, 5000) == 1);
	}
}

static void
async_case(bool cancel)
{
	struct completion result = {0};
	door_async_t *ctx;
	int fd = endpoint(DOOR_ALLOW_DEFER), cap;

	ATF_REQUIRE(door_async_open_poll(fd, 4, &ctx) == 0);
	ATF_REQUIRE(door_async_submit(ctx, "hello", 5, completed,
	    &result, &result.id) == 0);
	cap = take_cap();
	if (cancel) {
		ATF_REQUIRE(door_async_cancel(ctx, result.id) == 0);
		wait_completion(ctx, &result);
		ATF_REQUIRE_EQ(result.status, ECANCELED);
		ATF_REQUIRE_ERRNO(EALREADY, door_reply_send(cap, 0, "late", 4) == -1);
	} else {
		ATF_REQUIRE(door_reply_send(cap, 0, "later", 5) == 0);
		wait_completion(ctx, &result);
		ATF_REQUIRE_EQ(result.status, 0);
		ATF_REQUIRE_EQ(result.size, 5);
		ATF_REQUIRE(memcmp(result.data, "later", 5) == 0);
	}
	close(cap);
	ATF_REQUIRE(door_async_dispatch(ctx, 16) >= 0);
	ATF_REQUIRE_EQ(result.count, 1);
	ATF_REQUIRE(door_async_close(ctx) == 0);
	cleanup(fd);
}

ATF_TC_WITHOUT_HEAD(native_async_reply);
ATF_TC_BODY(native_async_reply, tc) { (void)tc; async_case(false); }
ATF_TC_WITHOUT_HEAD(native_async_cancel);
ATF_TC_BODY(native_async_cancel, tc) { (void)tc; async_case(true); }

struct sender { int fd, result, error; char byte; pthread_barrier_t *barrier; };

static void *
send_thread(void *cookie)
{
	struct sender *sender = cookie;

	(void)pthread_barrier_wait(sender->barrier);
	sender->result = door_reply_send(sender->fd, 0, &sender->byte, 1);
	sender->error = errno;
	return (NULL);
}

ATF_TC_WITHOUT_HEAD(concurrent_alias_single_winner);
ATF_TC_BODY(concurrent_alias_single_winner, tc)
{
	struct client client = { .fd = endpoint(DOOR_ALLOW_DEFER) };
	pthread_t caller, threads[2];
	pthread_barrier_t barrier;
	struct sender senders[2];
	int cap, winner;

	(void)tc;
	ATF_REQUIRE(pthread_create(&caller, NULL, call_thread, &client) == 0);
	cap = take_cap();
	ATF_REQUIRE(pthread_barrier_init(&barrier, NULL, 2) == 0);
	for (int i = 0; i < 2; i++) {
		senders[i] = (struct sender){ .fd = cap, .byte = (char)('a' + i),
		    .barrier = &barrier };
		ATF_REQUIRE(pthread_create(&threads[i], NULL, send_thread, &senders[i]) == 0);
	}
	for (int i = 0; i < 2; i++)
		ATF_REQUIRE(pthread_join(threads[i], NULL) == 0);
	winner = senders[0].result == 0 ? 0 : 1;
	ATF_REQUIRE(senders[winner].result == 0);
	ATF_REQUIRE(senders[1 - winner].result == -1);
	ATF_REQUIRE_EQ(senders[1 - winner].error, EALREADY);
	ATF_REQUIRE(pthread_join(caller, NULL) == 0);
	require_reply(&client, &senders[winner].byte, 1);
	pthread_barrier_destroy(&barrier);
	close(cap);
	cleanup(client.fd);
}

ATF_TC_WITHOUT_HEAD(opt_in_failure_preserves_callback);
ATF_TC_BODY(opt_in_failure_preserves_callback, tc)
{
	struct client client = { .fd = endpoint(0) };
	pthread_t caller;
	int error;

	(void)tc;
	ATF_REQUIRE_ERRNO(EINVAL, door_reply_export() == -1);
	ATF_REQUIRE_ERRNO(EINVAL, door_reply_send(client.fd, 0, NULL, 0) == -1);
	ATF_REQUIRE(pthread_create(&caller, NULL, call_thread, &client) == 0);
	ATF_REQUIRE(pthread_join(caller, NULL) == 0);
	ATF_REQUIRE_EQ(client.result, 0);
	ATF_REQUIRE_EQ(client.size, sizeof(error));
	memcpy(&error, client.response, sizeof(error));
	ATF_REQUIRE_EQ(error, EPERM);
	cleanup(client.fd);
}

static int backend_fd = -1;
static bool child_crash;
static int child_held_cap = -1;

static void
accept_backend(void *cookie, char *data, size_t size,
    door_desc_t *desc, uint_t count)
{
	(void)cookie;
	(void)data;
	(void)size;
	ATF_REQUIRE_EQ(count, 1);
	pthread_mutex_lock(&lock);
	backend_fd = desc[0].d_descriptor;
	pthread_cond_signal(&cv);
	pthread_mutex_unlock(&lock);
	(void)door_return(NULL, 0, NULL, 0);
}

static void
child_backend(void *cookie, char *data, size_t size,
    door_desc_t *desc, uint_t count)
{
	(void)cookie;
	if (child_crash && count == 0) {
		ATF_REQUIRE(child_held_cap >= 0);
		_exit(0); /* The earlier successful call committed MOVE. */
	}
	ATF_REQUIRE_EQ(count, 1);
	if (child_crash) {
		child_held_cap = desc[0].d_descriptor;
		(void)door_return(NULL, 0, NULL, 0);
		return;
	}
	ATF_REQUIRE(door_reply_send(desc[0].d_descriptor, 0, data, size) == 0);
	ATF_REQUIRE(close(desc[0].d_descriptor) == 0);
	(void)door_return(NULL, 0, NULL, 0);
}

static void
process_transfer(bool crash)
{
	struct client client;
	pthread_t caller;
	pid_t pid;
	int bootstrap, cap, status, result;
	char payload[] = "child";
	char response[16];
	door_desc_t descriptor;
	door_arg_t arg;

	alarm(15);
	backend_fd = -1;
	bootstrap = door_xcreate(accept_backend, NULL, DOOR_NO_DEPLETION_CB,
	    factory, NULL, NULL, 1);
	ATF_REQUIRE(bootstrap >= 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		int fd;

		alarm(15);
		child_crash = crash;
		fd = door_xcreate(child_backend, NULL, DOOR_NO_DEPLETION_CB,
		    factory, NULL, NULL, 1);
		ATF_REQUIRE(fd >= 0);
		memset(&descriptor, 0, sizeof(descriptor));
		descriptor.d_attributes = DOOR_DESCRIPTOR;
		descriptor.d_descriptor = fd;
		arg = (door_arg_t){ .desc_ptr = &descriptor, .desc_num = 1,
		    .rbuf = response, .rsize = sizeof(response) };
		ATF_REQUIRE(door_call(bootstrap, &arg) == 0);
		for (;;)
			pause();
	}

	pthread_mutex_lock(&lock);
	while (backend_fd < 0)
		pthread_cond_wait(&cv, &lock);
	pthread_mutex_unlock(&lock);
	client = (struct client){ .fd = endpoint(DOOR_ALLOW_DEFER) };
	ATF_REQUIRE(pthread_create(&caller, NULL, call_thread, &client) == 0);
	cap = take_cap();
	memset(&descriptor, 0, sizeof(descriptor));
	descriptor.d_attributes = DOOR_DESCRIPTOR | DOOR_RELEASE;
	descriptor.d_descriptor = cap;
	arg = (door_arg_t){ .data_ptr = payload, .data_size = 5,
	    .desc_ptr = &descriptor, .desc_num = 1,
	    .rbuf = response, .rsize = sizeof(response) };
	result = door_call(backend_fd, &arg);
	ATF_REQUIRE_MSG(result == 0, "transfer: %s", strerror(errno));
	ATF_REQUIRE_ERRNO(EBADF, fcntl(cap, F_GETFD) == -1);
	if (crash) {
		arg = (door_arg_t){ .rbuf = response, .rsize = sizeof(response) };
		ATF_REQUIRE(door_call(backend_fd, &arg) == -1);
	}
	ATF_REQUIRE(pthread_join(caller, NULL) == 0);
	if (crash)
		ATF_REQUIRE(client.result == -1 && client.error == ECONNRESET);
	else {
		require_reply(&client, payload, 5);
		ATF_REQUIRE(kill(pid, SIGTERM) == 0);
	}
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	if (crash)
		ATF_REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	close(backend_fd);
	cleanup(client.fd);
	cleanup(bootstrap);
}

ATF_TC_WITHOUT_HEAD(move_to_other_process);
ATF_TC_BODY(move_to_other_process, tc) { (void)tc; process_transfer(false); }
ATF_TC_WITHOUT_HEAD(holder_process_exit);
ATF_TC_BODY(holder_process_exit, tc) { (void)tc; process_transfer(true); }

ATF_TC_WITHOUT_HEAD(emfile_preserves_callback);
ATF_TC_BODY(emfile_preserves_callback, tc)
{
	struct rlimit saved, limit;
	int files[128], count = 0, error, fd = endpoint(DOOR_ALLOW_DEFER);
	char request[] = "hello", response[32];
	door_arg_t arg = { .data_ptr = request, .data_size = 5,
	    .rbuf = response, .rsize = sizeof(response) };

	(void)tc;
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
	ATF_REQUIRE(door_call(fd, &arg) == 0);
	ATF_REQUIRE_EQ(arg.data_size, sizeof(error));
	memcpy(&error, arg.data_ptr, sizeof(error));
	ATF_REQUIRE_EQ(error, EMFILE);
	while (count != 0)
		close(files[--count]);
	ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &saved) == 0);
	cleanup(fd);
}

static void
forward_to_exporter(void *cookie, char *data, size_t size,
    door_desc_t *desc, uint_t count)
{
	int target = *(int *)cookie;

	(void)desc;
	ATF_REQUIRE_EQ(count, 0);
	ATF_REQUIRE(door_forward(target, data, size) == 0);
}

ATF_TC_WITHOUT_HEAD(export_after_forward);
ATF_TC_BODY(export_after_forward, tc)
{
	int target = endpoint(DOOR_ALLOW_FORWARD | DOOR_ALLOW_DEFER);
	struct client client;
	pthread_t caller;
	int cap;

	(void)tc;
	client = (struct client){ .fd = door_xcreate(forward_to_exporter, &target,
	    DOOR_ALLOW_FORWARD | DOOR_NO_DEPLETION_CB,
	    factory, NULL, NULL, 1) };
	ATF_REQUIRE(client.fd >= 0);
	ATF_REQUIRE(pthread_create(&caller, NULL, call_thread, &client) == 0);
	cap = take_cap();
	ATF_REQUIRE(door_revoke(client.fd) == 0);
	ATF_REQUIRE(door_revoke(target) == 0);
	ATF_REQUIRE(door_reply_send(cap, 0, "chain", 5) == 0);
	ATF_REQUIRE(pthread_join(caller, NULL) == 0);
	require_reply(&client, "chain", 5);
	close(cap);
	close(target);
	close(client.fd);
}

ATF_TC_WITHOUT_HEAD(cancel_reply_single_winner);
ATF_TC_BODY(cancel_reply_single_winner, tc)
{
	int fd = endpoint(DOOR_ALLOW_DEFER);
	door_async_t *ctx;

	(void)tc;
	alarm(30);
	ATF_REQUIRE(door_async_open_poll(fd, 1, &ctx) == 0);
	for (unsigned i = 0; i < 64; i++) {
		struct completion result = {0};
		pthread_barrier_t barrier;
		pthread_t thread;
		struct sender sender;
		int cap, canceled, error;

		pthread_mutex_lock(&lock);
		exported = -1;
		export_error = 0;
		pthread_mutex_unlock(&lock);
		ATF_REQUIRE(door_async_submit(ctx, "hello", 5, completed,
		    &result, &result.id) == 0);
		cap = take_cap();
		ATF_REQUIRE(pthread_barrier_init(&barrier, NULL, 2) == 0);
		sender = (struct sender){ .fd = cap, .byte = 'x', .barrier = &barrier };
		ATF_REQUIRE(pthread_create(&thread, NULL, send_thread, &sender) == 0);
		(void)pthread_barrier_wait(&barrier);
		canceled = door_async_cancel(ctx, result.id);
		error = errno;
		ATF_REQUIRE(pthread_join(thread, NULL) == 0);
		wait_completion(ctx, &result);
		if (canceled == 0) {
			ATF_REQUIRE_EQ(result.status, ECANCELED);
			ATF_REQUIRE(sender.result == -1 && sender.error == EALREADY);
		} else {
			ATF_REQUIRE(error == EALREADY || error == ESRCH);
			ATF_REQUIRE_EQ(sender.result, 0);
			ATF_REQUIRE_EQ(result.status, 0);
			ATF_REQUIRE_EQ(result.size, 1);
			ATF_REQUIRE_EQ(result.data[0], 'x');
		}
		ATF_REQUIRE(door_async_dispatch(ctx, 16) >= 0);
		ATF_REQUIRE_EQ(result.count, 1);
		pthread_barrier_destroy(&barrier);
		close(cap);
	}
	ATF_REQUIRE(door_async_close(ctx) == 0);
	cleanup(fd);
}

ATF_TC_WITHOUT_HEAD(completion_close_before_reply);
ATF_TC_BODY(completion_close_before_reply, tc)
{
	struct completion result = {0};
	door_async_t *ctx;
	int fd = endpoint(DOOR_ALLOW_DEFER), cap, sent;

	(void)tc;
	ATF_REQUIRE(door_async_open_poll(fd, 1, &ctx) == 0);
	ATF_REQUIRE(door_async_submit(ctx, "hello", 5, completed,
	    &result, &result.id) == 0);
	cap = take_cap();
	ATF_REQUIRE(door_async_close(ctx) == 0);
	ATF_REQUIRE_EQ(result.count, 1);
	ATF_REQUIRE_EQ(result.status, ECANCELED);
	sent = door_reply_send(cap, 0, "late", 4);
	ATF_REQUIRE(sent == 0 || (sent == -1 && errno == EALREADY));
	close(cap);
	ATF_REQUIRE_EQ(result.count, 1);
	cleanup(fd);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, deferred_sync_and_worker_reuse);
	ATF_TP_ADD_TC(tp, copyin_and_size_rollback);
	ATF_TP_ADD_TC(tp, aliases_share_one_reply);
	ATF_TP_ADD_TC(tp, last_close_completes_error);
	ATF_TP_ADD_TC(tp, explicit_error);
	ATF_TP_ADD_TC(tp, source_revoke_preserves_right);
	ATF_TP_ADD_TC(tp, native_async_reply);
	ATF_TP_ADD_TC(tp, native_async_cancel);
	ATF_TP_ADD_TC(tp, concurrent_alias_single_winner);
	ATF_TP_ADD_TC(tp, opt_in_failure_preserves_callback);
	ATF_TP_ADD_TC(tp, move_to_other_process);
	ATF_TP_ADD_TC(tp, holder_process_exit);
	ATF_TP_ADD_TC(tp, emfile_preserves_callback);
	ATF_TP_ADD_TC(tp, export_after_forward);
	ATF_TP_ADD_TC(tp, cancel_reply_single_winner);
	ATF_TP_ADD_TC(tp, completion_close_before_reply);
	return (atf_no_error());
}
