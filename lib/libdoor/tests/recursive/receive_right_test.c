/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include "door_raw.h"

#include <sys/capsicum.h>
#include <sys/resource.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct shared {
	atomic_int go, ready, release;
	atomic_int result[2];
};

static struct shared *
shared(void)
{
	struct shared *s = mmap(NULL, sizeof(*s), PROT_READ | PROT_WRITE,
	    MAP_ANON | MAP_SHARED, -1, 0);

	ATF_REQUIRE(s != MAP_FAILED);
	memset(s, 0, sizeof(*s));
	atomic_init(&s->go, 0);
	atomic_init(&s->ready, 0);
	atomic_init(&s->release, 0);
	atomic_init(&s->result[0], -1);
	atomic_init(&s->result[1], -1);
	alarm(30);
	return (s);
}

static void
wait_value(atomic_int *value, int wanted)
{
	for (unsigned i = 0; i < 10000; i++) {
		if (atomic_load(value) == wanted)
			return;
		usleep(1000);
	}
	atf_tc_fail("handoff barrier did not reach %d", wanted);
}

static void
wait_child(pid_t child)
{
	int status;

	ATF_REQUIRE(waitpid(child, &status, 0) == child);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child status=%d", status);
}

static int
endpoint(void)
{
	int fd = door_receive_create_desc(0);

	alarm(30);
	ATF_REQUIRE(fd >= 0);
	return (fd);
}

static void
close_owned(int fd)
{
	ATF_REQUIRE(door_revoke(fd) == 0);
	close(fd);
}

static void
no_old_authority(int fd)
{
	door_received_t request;
	char data[32];

	ATF_REQUIRE_ERRNO(EPERM,
	    door_receive(fd, data, sizeof(data), &request, DOOR_RECEIVE_NONBLOCK) == -1);
	ATF_REQUIRE_ERRNO(EPERM, door_setparam(fd, DOOR_PARAM_DATA_MAX, 128) == -1);
	ATF_REQUIRE_ERRNO(EPERM, door_revoke(fd) == -1);
}

ATF_TC_WITHOUT_HEAD(queued_sync_call_and_old_owner_denied);
ATF_TC_BODY(queued_sync_call_and_old_owner_denied, tc)
{
	int fd = endpoint(), offer = door_receive_offer(fd);
	struct shared *s = shared();
	pid_t client, worker;

	(void)tc;
	ATF_REQUIRE(offer >= 0 && (fcntl(offer, F_GETFD) & FD_CLOEXEC) != 0);
	client = fork();
	ATF_REQUIRE(client >= 0);
	if (client == 0) {
		char data[] = "queued", reply[32];
		door_arg_t call = { .data_ptr = data, .data_size = sizeof(data),
		    .rbuf = reply, .rsize = sizeof(reply) };

		alarm(20);
		ATF_REQUIRE(door_call(fd, &call) == 0);
		ATF_REQUIRE(call.data_size == sizeof(data));
		ATF_REQUIRE(memcmp(call.data_ptr, data, sizeof(data)) == 0);
		_exit(0);
	}
	raw_wait_pending(fd, 1);
	worker = fork();
	ATF_REQUIRE(worker >= 0);
	if (worker == 0) {
		int received = door_receive_claim(offer);
		door_received_t request;
		char data[32];

		alarm(20);
		ATF_REQUIRE(received >= 0);
		ATF_REQUIRE((fcntl(received, F_GETFD) & FD_CLOEXEC) != 0);
		atomic_store(&s->ready, 1);
		wait_value(&s->go, 1);
		ATF_REQUIRE(door_receive(received, data, sizeof(data), &request, 0) == 0);
		ATF_REQUIRE_EQ(request.dr_cred.dc_pid, client);
		ATF_REQUIRE(door_reply_send(request.dr_reply_fd, 0, data, request.dr_size) == 0);
		close(request.dr_reply_fd);
		close(received);
		_exit(0);
	}
	wait_value(&s->ready, 1);
	no_old_authority(fd);
	atomic_store(&s->go, 1);
	wait_child(client);
	wait_child(worker);
	close(offer);
	close(fd);
	munmap(s, sizeof(*s));
}

ATF_TC_WITHOUT_HEAD(offer_close_preserves_owner);
ATF_TC_BODY(offer_close_preserves_owner, tc)
{
	int fd = endpoint(), offer = door_receive_offer(fd);
	door_received_t request;
	char data[8];

	(void)tc;
	ATF_REQUIRE(offer >= 0);
	close(offer);
	ATF_REQUIRE_ERRNO(EAGAIN,
	    door_receive(fd, data, sizeof(data), &request, DOOR_RECEIVE_NONBLOCK) == -1);
	close_owned(fd);
}

ATF_TC_WITHOUT_HEAD(same_owner_claim_preserves_offer);
ATF_TC_BODY(same_owner_claim_preserves_offer, tc)
{
	int fd = endpoint(), offer = door_receive_offer(fd);
	pid_t child;

	(void)tc;
	ATF_REQUIRE(offer >= 0);
	ATF_REQUIRE_ERRNO(EINVAL, door_receive_claim(offer) == -1);
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		int receiver = door_receive_claim(offer);

		ATF_REQUIRE(receiver >= 0);
		close(receiver);
		_exit(0);
	}
	wait_child(child);
	no_old_authority(fd);
	close(offer);
	close(fd);
}

static void
single_winner(bool independent)
{
	int fd = endpoint(), first = door_receive_offer(fd);
	int second = independent ? door_receive_offer(fd) : dup(first);
	struct shared *s = shared();
	pid_t children[2];

	ATF_REQUIRE(first >= 0 && second >= 0);
	for (unsigned i = 0; i < 2; i++) {
		children[i] = fork();
		ATF_REQUIRE(children[i] >= 0);
		if (children[i] == 0) {
			int received;

			alarm(20);
			atomic_fetch_add(&s->ready, 1);
			wait_value(&s->go, 1);
			received = door_receive_claim(i == 0 ? first : second);
			atomic_store(&s->result[i], received >= 0 ? 0 : errno);
			wait_value(&s->release, 1);
			if (received >= 0)
				close(received);
			_exit(0);
		}
	}
	wait_value(&s->ready, 2);
	atomic_store(&s->go, 1);
	for (unsigned i = 0; i < 10000; i++) {
		if (atomic_load(&s->result[0]) >= 0 && atomic_load(&s->result[1]) >= 0)
			break;
		usleep(1000);
	}
	int a = atomic_load(&s->result[0]), b = atomic_load(&s->result[1]);

	ATF_REQUIRE((a == 0 && b == EALREADY) || (b == 0 && a == EALREADY));
	no_old_authority(fd);
	atomic_store(&s->release, 1);
	wait_child(children[0]);
	wait_child(children[1]);
	close(first);
	close(second);
	close(fd);
	munmap(s, sizeof(*s));
}

ATF_TC_WITHOUT_HEAD(aliases_single_claim);
ATF_TC_BODY(aliases_single_claim, tc) { (void)tc; single_winner(false); }
ATF_TC_WITHOUT_HEAD(competing_offers_single_claim);
ATF_TC_BODY(competing_offers_single_claim, tc) { (void)tc; single_winner(true); }

ATF_TC_WITHOUT_HEAD(claim_emfile_retry);
ATF_TC_BODY(claim_emfile_retry, tc)
{
	int fd = endpoint(), offer = door_receive_offer(fd);
	pid_t child;

	(void)tc;
	ATF_REQUIRE(offer >= 0);
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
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
		ATF_REQUIRE(used < 128 && errno == EMFILE);
		ATF_REQUIRE_ERRNO(EMFILE, door_receive_claim(offer) == -1);
		while (used != 0)
			close(files[--used]);
		ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &saved) == 0);
		int receiver = door_receive_claim(offer);

		ATF_REQUIRE(receiver >= 0);
		close(receiver);
		_exit(0);
	}
	wait_child(child);
	no_old_authority(fd);
	close(offer);
	close(fd);
}

ATF_TC_WITHOUT_HEAD(captured_service_rights);
ATF_TC_BODY(captured_service_rights, tc)
{
	int fd = endpoint(), offer;
	cap_rights_t rights;
	pid_t child;

	(void)tc;
	cap_rights_init(&rights, CAP_DOOR_ADMIN, CAP_DOOR_SERVICE, CAP_DOOR_INFO);
	ATF_REQUIRE(cap_rights_limit(fd, &rights) == 0);
	offer = door_receive_offer(fd);
	ATF_REQUIRE(offer >= 0);
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		int receiver = door_receive_claim(offer);
		cap_rights_t actual, call;

		ATF_REQUIRE(receiver >= 0);
		ATF_REQUIRE(cap_rights_get(receiver, &actual) == 0);
		cap_rights_init(&call, CAP_DOOR_CALL);
		ATF_REQUIRE(!cap_rights_contains(&actual, &call));
		ATF_REQUIRE(cap_rights_contains(&actual, &rights));
		close(receiver);
		_exit(0);
	}
	wait_child(child);
	close(offer);
	close(fd);
}

ATF_TC_WITHOUT_HEAD(revoke_invalidates_offer);
ATF_TC_BODY(revoke_invalidates_offer, tc)
{
	int fd = endpoint(), offer = door_receive_offer(fd);
	pid_t child;

	(void)tc;
	ATF_REQUIRE(offer >= 0);
	ATF_REQUIRE(door_revoke(fd) == 0);
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		ATF_REQUIRE_ERRNO(EBADF, door_receive_claim(offer) == -1);
		_exit(0);
	}
	wait_child(child);
	close(offer);
	close(fd);
}

static void *
old_receiver(void *cookie)
{
	int fd = *(int *)cookie;
	door_received_t request;
	char data[8];

	ATF_REQUIRE_ERRNO(EPERM, door_receive(fd, data, sizeof(data), &request, 0) == -1);
	return (NULL);
}

ATF_TC_WITHOUT_HEAD(old_receivers_lose_authority);
ATF_TC_BODY(old_receivers_lose_authority, tc)
{
	int fd = endpoint(), offer = door_receive_offer(fd);
	struct shared *s = shared();
	pthread_t threads[2];
	pid_t child;

	(void)tc;
	ATF_REQUIRE(offer >= 0);
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		wait_value(&s->go, 1);
		int received = door_receive_claim(offer);

		ATF_REQUIRE(received >= 0);
		atomic_store(&s->ready, 1);
		wait_value(&s->release, 1);
		close(received);
		_exit(0);
	}
	for (unsigned i = 0; i < 2; i++)
		ATF_REQUIRE(pthread_create(&threads[i], NULL, old_receiver, &fd) == 0);
	atomic_store(&s->go, 1);
	wait_value(&s->ready, 1);
	for (unsigned i = 0; i < 2; i++)
		ATF_REQUIRE(pthread_join(threads[i], NULL) == 0);
	atomic_store(&s->release, 1);
	wait_child(child);
	close(offer);
	close(fd);
	munmap(s, sizeof(*s));
}

ATF_TC_WITHOUT_HEAD(vfork_claim_rejected);
ATF_TC_BODY(vfork_claim_rejected, tc)
{
	int fd = endpoint(), offer = door_receive_offer(fd);
	pid_t child;

	(void)tc;
	ATF_REQUIRE(offer >= 0);
	child = vfork();
	if (child == 0)
		_exit(door_receive_claim(offer) == -1 && errno == EBUSY ? 0 : 1);
	ATF_REQUIRE(child > 0);
	wait_child(child);
	close(offer);
	close_owned(fd);
}

ATF_TC_WITHOUT_HEAD(offer_requires_service_and_admin);
ATF_TC_BODY(offer_requires_service_and_admin, tc)
{
	int fd = endpoint();
	cap_rights_t rights;

	(void)tc;
	cap_rights_init(&rights, CAP_DOOR_SERVICE);
	ATF_REQUIRE(cap_rights_limit(fd, &rights) == 0);
	ATF_REQUIRE_ERRNO(ENOTCAPABLE, door_receive_offer(fd) == -1);
	close(fd);
}

ATF_TC_WITHOUT_HEAD(claim_requires_write);
ATF_TC_BODY(claim_requires_write, tc)
{
	int fd = endpoint(), offer = door_receive_offer(fd);
	cap_rights_t rights;

	(void)tc;
	ATF_REQUIRE(offer >= 0);
	cap_rights_init(&rights, CAP_READ);
	ATF_REQUIRE(cap_rights_limit(offer, &rights) == 0);
	ATF_REQUIRE_ERRNO(ENOTCAPABLE, door_receive_claim(offer) == -1);
	close(offer);
	close_owned(fd);
}

ATF_TC_WITHOUT_HEAD(reoffer_through_descriptor_receive);
ATF_TC_BODY(reoffer_through_descriptor_receive, tc)
{
	int fd = endpoint(), offer = door_receive_offer(fd), channel = endpoint();
	door_desc_t imported;
	door_received_t request;
	uint_t count;
	char data[32];
	pid_t child;

	(void)tc;
	ATF_REQUIRE(offer >= 0);
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		int received = door_receive_claim(offer), next;
		door_desc_t descriptor;
		door_arg_t call;
		char tag[] = "offer", reply[32];

		alarm(20);
		ATF_REQUIRE(received >= 0);
		next = door_receive_offer(received);
		ATF_REQUIRE(next >= 0);
		test_init_desc(&descriptor, next, DOOR_DESCRIPTOR);
		call = (door_arg_t){ .data_ptr = tag, .data_size = sizeof(tag),
		    .desc_ptr = &descriptor, .desc_num = 1,
		    .rbuf = reply, .rsize = sizeof(reply) };
		ATF_REQUIRE(door_call(channel, &call) == 0);
		close(next);
		close(received);
		_exit(0);
	}
	ATF_REQUIRE(door_receive_desc(channel, data, sizeof(data), &request,
	    &imported, 1, &count, 0) == 0);
	ATF_REQUIRE(count == 1 && request.dr_size == sizeof("offer"));
	ATF_REQUIRE(memcmp(data, "offer", sizeof("offer")) == 0);
	int returned = door_receive_claim(imported.d_descriptor);

	ATF_REQUIRE(returned >= 0);
	ATF_REQUIRE_ERRNO(EALREADY, door_receive_claim(offer) == -1);
	ATF_REQUIRE(door_reply_send(request.dr_reply_fd, 0, NULL, 0) == 0);
	close(request.dr_reply_fd);
	close(imported.d_descriptor);
	close(returned);
	wait_child(child);
	ATF_REQUIRE_ERRNO(EAGAIN,
	    door_receive(fd, data, sizeof(data), &request, DOOR_RECEIVE_NONBLOCK) == -1);
	close(offer);
	close_owned(fd);
	close_owned(channel);
}

ATF_TC_WITHOUT_HEAD(detached_reply_survives_claim_and_exit);
ATF_TC_BODY(detached_reply_survives_claim_and_exit, tc)
{
	int fd = endpoint(), offer;
	door_received_t request;
	char data[32];
	pid_t client, receiver;

	(void)tc;
	client = fork();
	ATF_REQUIRE(client >= 0);
	if (client == 0) {
		char input[] = "hold", reply[32];
		door_arg_t call = { .data_ptr = input, .data_size = sizeof(input),
		    .rbuf = reply, .rsize = sizeof(reply) };

		alarm(20);
		ATF_REQUIRE(door_call(fd, &call) == 0);
		ATF_REQUIRE(call.data_size == 5 && memcmp(call.data_ptr, "later", 5) == 0);
		_exit(0);
	}
	ATF_REQUIRE(door_receive(fd, data, sizeof(data), &request, 0) == 0);
	offer = door_receive_offer(fd);
	ATF_REQUIRE(offer >= 0);
	receiver = fork();
	ATF_REQUIRE(receiver >= 0);
	if (receiver == 0) {
		int claimed = door_receive_claim(offer);

		ATF_REQUIRE(claimed >= 0);
		close(claimed);
		_exit(0);
	}
	wait_child(receiver);
	ATF_REQUIRE(door_reply_send(request.dr_reply_fd, 0, "later", 5) == 0);
	close(request.dr_reply_fd);
	wait_child(client);
	close(offer);
	close(fd);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, queued_sync_call_and_old_owner_denied);
	ATF_TP_ADD_TC(tp, offer_close_preserves_owner);
	ATF_TP_ADD_TC(tp, same_owner_claim_preserves_offer);
	ATF_TP_ADD_TC(tp, aliases_single_claim);
	ATF_TP_ADD_TC(tp, competing_offers_single_claim);
	ATF_TP_ADD_TC(tp, claim_emfile_retry);
	ATF_TP_ADD_TC(tp, captured_service_rights);
	ATF_TP_ADD_TC(tp, revoke_invalidates_offer);
	ATF_TP_ADD_TC(tp, old_receivers_lose_authority);
	ATF_TP_ADD_TC(tp, vfork_claim_rejected);
	ATF_TP_ADD_TC(tp, offer_requires_service_and_admin);
	ATF_TP_ADD_TC(tp, claim_requires_write);
	ATF_TP_ADD_TC(tp, reoffer_through_descriptor_receive);
	ATF_TP_ADD_TC(tp, detached_reply_survives_claim_and_exit);
	return (atf_no_error());
}
