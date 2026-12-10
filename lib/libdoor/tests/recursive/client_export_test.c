/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include "door_raw.h"
#include <sys/capsicum.h>
#include <sys/event.h>
#include <sys/resource.h>
#include <sys/ioctl.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
static void
byte_send(int fd)
{
    char c = 'x';
    ATF_REQUIRE(write(fd, &c, 1) == 1);
}

static void
byte_recv(int fd)
{
    char c;
    ATF_REQUIRE(read(fd, &c, 1) == 1);
}

static void
send_fd(int socket, int fd)
{
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } control;
    char c = 'x';
    struct iovec iov = { .iov_base = &c, .iov_len = 1 };
    struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1,
        .msg_control = control.bytes, .msg_controllen = sizeof(control.bytes) };
    struct cmsghdr *cm;
    memset(&control, 0, sizeof(control));
    cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof(fd));
    memcpy(CMSG_DATA(cm), &fd, sizeof(fd));
    ATF_REQUIRE(sendmsg(socket, &msg, 0) == 1);
}

static int
recv_fd(int socket)
{
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } control;
    char c;
    int fd;
    struct iovec iov = { .iov_base = &c, .iov_len = 1 };
    struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1,
        .msg_control = control.bytes, .msg_controllen = sizeof(control.bytes) };
    struct cmsghdr *cm;
    ATF_REQUIRE(recvmsg(socket, &msg, 0) == 1 && !(msg.msg_flags & MSG_CTRUNC));
    cm = CMSG_FIRSTHDR(&msg);
    ATF_REQUIRE(cm != NULL && cm->cmsg_level == SOL_SOCKET &&
        cm->cmsg_type == SCM_RIGHTS && cm->cmsg_len == CMSG_LEN(sizeof(fd)));
    memcpy(&fd, CMSG_DATA(cm), sizeof(fd));
    return (fd);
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
static int
exported(int service, uint_t flags)
{
    int fd = door_client_export(service, flags);
    ATF_REQUIRE_MSG(fd >= 0, "client export errno=%d (%s)", errno, strerror(errno));
    ATF_REQUIRE((fcntl(fd, F_GETFD) & FD_CLOEXEC) != 0);
    return (fd);
}
static door_no_senders_status_t
state(int watch, unsigned wanted, unsigned clients)
{
    door_no_senders_status_t status;
    ATF_REQUIRE(door_no_senders_status(watch, &status) == 0);
    ATF_REQUIRE_MSG(status.dns_state == wanted && status.dns_clients == clients,
        "state=%u clients=%u expected=%u/%u", status.dns_state, status.dns_clients, wanted, clients);
    return (status);
}
static void
fired(int watch)
{
    struct pollfd p = { .fd = watch, .events = POLLIN };
    ATF_REQUIRE(poll(&p, 1, 5000) == 1 && (p.revents & POLLIN) && !(p.revents & POLLHUP));
    state(watch, DOOR_NO_SENDERS_FIRED, 0);
}
static door_received_t
receive_request(int service)
{
    door_received_t request;
    char bytes[32];
    struct pollfd p = { .fd = service, .events = POLLIN };
    while (door_receive(service, bytes, sizeof(bytes), &request, DOOR_RECEIVE_NONBLOCK) == -1) {
        ATF_REQUIRE(errno == EAGAIN || errno == EINTR);
        ATF_REQUIRE(poll(&p, 1, 5000) > 0);
    }
    ATF_REQUIRE(request.dr_size == 1 && bytes[0] == 'q');
    return (request);
}
static void
call_ok(int fd)
{
    char q[] = "q", reply[8];
    door_arg_t arg = { .data_ptr = q, .data_size = 1, .rbuf = reply, .rsize = sizeof(reply) };
    ATF_REQUIRE_MSG(door_call(fd, &arg) == 0, "CALL errno=%d (%s)", errno, strerror(errno));
    ATF_REQUIRE(arg.data_size == 2 && memcmp(arg.data_ptr, "ok", 2) == 0 && arg.desc_num == 0);
}
static void
close_service(int fd)
{
    (void)door_revoke(fd);
    close(fd);
}

ATF_TC_WITHOUT_HEAD(independent_clients);
ATF_TC_BODY(independent_clients, tc)
{
    int service = endpoint(), a = exported(service, 0), b = exported(service, 0);
    int alias = dup(a), watch = door_no_senders_watch(service);
    (void)tc;
    ATF_REQUIRE(alias >= 0 && watch >= 0);
    state(watch, DOOR_NO_SENDERS_WAITING, 2);
    close(a); close(b);
    state(watch, DOOR_NO_SENDERS_WAITING, 1);
    close(alias); fired(watch);
    ATF_REQUIRE_EQ(state(watch, DOOR_NO_SENDERS_FIRED, 0).dns_generation, 1);
    close(watch); close_service(service);
}

ATF_TC_WITHOUT_HEAD(cross_process_call);
ATF_TC_BODY(cross_process_call, tc)
{
    int service = endpoint(), a = exported(service, 0), watch = door_no_senders_watch(service);
    pid_t child = fork();
    (void)tc;
    ATF_REQUIRE(child >= 0 && watch >= 0);
    if (child == 0) {
        close(service); close(watch);
        call_ok(a); close(a); _exit(0);
    }
    close(a);
    door_received_t request = receive_request(service);
    ATF_REQUIRE_EQ(request.dr_cred.dc_pid, child);
    ATF_REQUIRE(door_reply_send(request.dr_reply_fd, 0, "ok", 2) == 0);
    close(request.dr_reply_fd); wait_child(child); fired(watch);
    close(watch); close_service(service);
}

struct callback_result {
    atomic_bool stopping, finished;
    atomic_uint calls;
    int result, error;
    bool stopped_at_return;
};

static void
callback(void *cookie, char *data, size_t size, door_desc_t *fds, uint_t count)
{
    struct callback_result *result = cookie;
    (void)data; (void)size; (void)fds; (void)count;
    char reply[] = "ok";
    atomic_fetch_add_explicit(&result->calls, 1, memory_order_relaxed);
    /* RETURN can wait for the next request after publishing this reply.
     * Revoke ends that wait. Never run ATF assertions from this worker while
     * the main thread might be writing the test's final result. */
    result->result = door_return(reply, 2, NULL, 0);
    result->error = result->result == -1 ? errno : 0;
    result->stopped_at_return = atomic_load_explicit(&result->stopping,
        memory_order_acquire);
    /* Final cookie access: the main thread retains its storage until this
     * publication. Pool teardown may still unwind without touching it. */
    atomic_store_explicit(&result->finished, true, memory_order_release);
}
ATF_TC_WITHOUT_HEAD(callback_endpoint);
ATF_TC_BODY(callback_endpoint, tc)
{
    (void)tc;
    alarm(30);
    for (unsigned iteration = 0; iteration < 16; iteration++) {
        struct callback_result result;
        atomic_init(&result.stopping, false);
        atomic_init(&result.finished, false);
        atomic_init(&result.calls, 0);
        int service = door_create(callback, &result, 0);
        ATF_REQUIRE(service >= 0);
        int a = exported(service, 0);
        int watch = door_no_senders_watch(service);
        ATF_REQUIRE(watch >= 0);
        call_ok(a);
        close(a);
        fired(watch);
        close(watch);
        atomic_store_explicit(&result.stopping, true, memory_order_release);
        ATF_REQUIRE(door_revoke(service) == 0);
        close(service);
        struct timespec pause = {0, 1000000};
        for (unsigned n = 0; n < 10000 &&
            !atomic_load_explicit(&result.finished, memory_order_acquire); n++)
            (void)nanosleep(&pause, NULL);
        ATF_REQUIRE_MSG(atomic_load_explicit(&result.finished,
            memory_order_acquire), "callback did not unwind, iteration=%u", iteration);
        ATF_REQUIRE_MSG(result.result == 0 || (result.result == -1 &&
            result.error == EBADF && result.stopped_at_return),
            "RETURN result=%d errno=%d stopping=%d iteration=%u",
            result.result, result.error, result.stopped_at_return, iteration);
        ATF_REQUIRE(atomic_load_explicit(&result.calls, memory_order_relaxed) == 1);
    }
}

ATF_TC_WITHOUT_HEAD(authority_is_attenuated);
ATF_TC_BODY(authority_is_attenuated, tc)
{
    int service = endpoint(), a = exported(service, 0);
    cap_rights_t rights;
    door_received_t request;
    char data[8];
    (void)tc;
    ATF_REQUIRE(cap_rights_get(a, &rights) == 0);
    ATF_REQUIRE(cap_rights_is_set(&rights, CAP_DOOR_CALL));
    ATF_REQUIRE(!cap_rights_is_set(&rights, CAP_DOOR_ADMIN));
    ATF_REQUIRE(!cap_rights_is_set(&rights, CAP_DOOR_SERVICE));
    ATF_REQUIRE_ERRNO(ENOTCAPABLE, door_revoke(a) == -1);
    ATF_REQUIRE_ERRNO(ENOTCAPABLE, door_setparam(a, DOOR_PARAM_DATA_MAX, 128) == -1);
    ATF_REQUIRE_ERRNO(ENOTCAPABLE, door_receive_offer(a) == -1);
    ATF_REQUIRE_ERRNO(ENOTCAPABLE, door_client_export(a, 0) == -1);
    ATF_REQUIRE_ERRNO(ENOTCAPABLE, door_receive(a, data, sizeof(data), &request, DOOR_RECEIVE_NONBLOCK) == -1);
    int death = door_endpoint_watch(a);
    ATF_REQUIRE(death >= 0); /* Observation authority can still be delegated. */
    close(death); close(a); close_service(service);
}

ATF_TC_WITHOUT_HEAD(capsicum_policy_snapshot);
ATF_TC_BODY(capsicum_policy_snapshot, tc)
{
    int service = endpoint(), source = dup(service), a;
    cap_rights_t before, expected, actual;
    cap_ioctl_t ioctl_allowed = FIONREAD, got[2];
    uint32_t fcntls;
    (void)tc;
    ATF_REQUIRE(source >= 0);
    ATF_REQUIRE(cap_ioctls_limit(source, &ioctl_allowed, 1) == 0);
    ATF_REQUIRE(cap_fcntls_limit(source, CAP_FCNTL_GETFL) == 0);
    cap_rights_init(&before, CAP_DOOR_ADMIN, CAP_DOOR_SERVICE, CAP_DOOR_CALL,
        CAP_DOOR_INFO, CAP_EVENT, CAP_FSTAT, CAP_IOCTL, CAP_FCNTL);
    ATF_REQUIRE(cap_rights_limit(source, &before) == 0);
    a = exported(source, 0); expected = before;
    cap_rights_clear(&expected, CAP_DOOR_ADMIN, CAP_DOOR_SERVICE);
    ATF_REQUIRE(cap_rights_get(a, &actual) == 0);
    ATF_REQUIRE(cap_rights_contains(&expected, &actual) && cap_rights_contains(&actual, &expected));
    ATF_REQUIRE(cap_ioctls_get(a, got, 2) == 1 && got[0] == ioctl_allowed);
    ATF_REQUIRE(cap_fcntls_get(a, &fcntls) == 0 && fcntls == CAP_FCNTL_GETFL);
    ATF_REQUIRE(cap_ioctls_limit(source, NULL, 0) == 0);
    ATF_REQUIRE(cap_fcntls_limit(source, 0) == 0);
    ATF_REQUIRE(cap_ioctls_get(a, got, 2) == 1 && got[0] == ioctl_allowed);
    ATF_REQUIRE(cap_fcntls_get(a, &fcntls) == 0 && fcntls == CAP_FCNTL_GETFL);
    ATF_REQUIRE(cap_rights_get(source, &actual) == 0 && cap_rights_is_set(&actual, CAP_DOOR_ADMIN));
    close(source); close(a); close_service(service);
}

ATF_TC_WITHOUT_HEAD(missing_source_rights);
ATF_TC_BODY(missing_source_rights, tc)
{
    int service = endpoint();
    cap_rights_t rights;
    (void)tc;
    for (int i = 0; i < 2; i++) {
        int source = dup(service);
        ATF_REQUIRE(source >= 0);
        cap_rights_init(&rights, i == 0 ? CAP_DOOR_CALL : CAP_DOOR_ADMIN);
        ATF_REQUIRE(cap_rights_limit(source, &rights) == 0);
        ATF_REQUIRE_ERRNO(ENOTCAPABLE, door_client_export(source, 0) == -1);
        close(source);
    }
    int source = dup(service);
    ATF_REQUIRE(source >= 0);
    cap_rights_init(&rights, CAP_DOOR_CALL, CAP_DOOR_ADMIN, CAP_FSTAT);
    ATF_REQUIRE(cap_rights_limit(source, &rights) == 0);
    int a = exported(source, 0);
    ATF_REQUIRE_ERRNO(ENOTCAPABLE, door_endpoint_watch(a) == -1);
    close(a); close(source); close_service(service);
}

ATF_TC_WITHOUT_HEAD(non_owner_rejected);
ATF_TC_BODY(non_owner_rejected, tc)
{
    int service = endpoint(), watch;
    pid_t child = fork();
    (void)tc;
    ATF_REQUIRE(child >= 0);
    if (child == 0) {
        ATF_REQUIRE_ERRNO(EPERM, door_client_export(service, 0) == -1);
        _exit(0);
    }
    wait_child(child); watch = door_no_senders_watch(service);
    ATF_REQUIRE(watch >= 0);
    ATF_REQUIRE_EQ(state(watch, DOOR_NO_SENDERS_FIRED, 0).dns_generation, 0);
    close(watch); close_service(service);
}

static void
no_pass(bool from_named)
{
    int service = endpoint(), source = service, a, watch, sockets[2];
    char name[96];
    if (from_named) {
        snprintf(name, sizeof(name), "client.export.nopass.%ld", (long)getpid());
        ATF_REQUIRE(door_named_register(service, name, DOOR_NAMED_NO_PASS) == 0);
        source = door_named_connect(name, 0, NULL);
        ATF_REQUIRE(source >= 0);
    }
    a = exported(source, from_named ? 0 : DOOR_CLIENT_NO_PASS);
    watch = door_no_senders_watch(service);
    ATF_REQUIRE(watch >= 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    char c = 'x';
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } control;
    struct iovec iov = { .iov_base = &c, .iov_len = 1 };
    struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1,
        .msg_control = control.bytes, .msg_controllen = sizeof(control.bytes) };
    struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    memset(&control, 0, sizeof(control));
    cm->cmsg_level = SOL_SOCKET; cm->cmsg_type = SCM_RIGHTS; cm->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cm), &a, sizeof(a));
    ATF_REQUIRE(sendmsg(sockets[0], &msg, 0) == -1 && errno == EOPNOTSUPP);
    pid_t child = fork();
    ATF_REQUIRE(child >= 0);
    if (child == 0) {
        ATF_REQUIRE(fcntl(a, F_GETFD) >= 0);
        close(service); call_ok(a); _exit(0);
    }
    door_received_t request = receive_request(service);
    ATF_REQUIRE(door_reply_send(request.dr_reply_fd, 0, "ok", 2) == 0);
    close(request.dr_reply_fd); wait_child(child);
    state(watch, DOOR_NO_SENDERS_WAITING, from_named ? 2 : 1);
    close(a);
    if (from_named) { close(source); ATF_REQUIRE(door_named_unregister(service, name, 0) == 0); }
    fired(watch); close(watch); close(sockets[0]); close(sockets[1]); close_service(service);
}
ATF_TC_WITHOUT_HEAD(no_pass_fork_and_transfer);
ATF_TC_BODY(no_pass_fork_and_transfer, tc) { (void)tc; no_pass(false); }
ATF_TC_WITHOUT_HEAD(source_no_pass_preserved);
ATF_TC_BODY(source_no_pass_preserved, tc) { (void)tc; no_pass(true); }

ATF_TC_WITHOUT_HEAD(inflight_scm);
ATF_TC_BODY(inflight_scm, tc)
{
    int service = endpoint(), a = exported(service, 0), watch = door_no_senders_watch(service), sockets[2];
    (void)tc;
    ATF_REQUIRE(watch >= 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    send_fd(sockets[0], a); close(a);
    state(watch, DOOR_NO_SENDERS_WAITING, 1);
    a = recv_fd(sockets[1]); close(a); fired(watch);
    close(sockets[0]); close(sockets[1]); close(watch); close_service(service);
}

static void
reply_transfer(bool move)
{
    int service = endpoint(), bootstrap = endpoint(), a = exported(service, 0);
    int bootstrap_client = exported(bootstrap, 0), watch = door_no_senders_watch(service), sockets[2];
    pid_t child;
    ATF_REQUIRE(watch >= 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    child = fork(); ATF_REQUIRE(child >= 0);
    if (child == 0) {
        close(sockets[0]); close(service); close(bootstrap); close(a); close(watch);
        char q[] = "q", reply[8];
        door_arg_t arg = { .data_ptr = q, .data_size = 1, .rbuf = reply, .rsize = sizeof(reply) };
        ATF_REQUIRE(door_call(bootstrap_client, &arg) == 0);
        ATF_REQUIRE(arg.data_size == 2 && arg.desc_num == 1);
        int received = arg.desc_ptr[0].d_descriptor;
        ATF_REQUIRE((fcntl(received, F_GETFD) & FD_CLOEXEC) != 0);
        ATF_REQUIRE_ERRNO(ENOTCAPABLE, door_client_export(received, 0) == -1);
        byte_send(sockets[1]);
        call_ok(received);
        close(received); free(arg.desc_ptr); close(bootstrap_client); _exit(0);
    }
    close(sockets[1]); close(bootstrap_client);
    door_received_t request = receive_request(bootstrap);
    door_desc_t desc = { .d_attributes = DOOR_DESCRIPTOR | (move ? DOOR_RELEASE : 0), .d_descriptor = a };
    ATF_REQUIRE(door_reply_send_fds(request.dr_reply_fd, 0, "ok", 2, &desc, 1) == 0);
    if (move) ATF_REQUIRE(fcntl(a, F_GETFD) == -1 && errno == EBADF);
    else close(a);
    close(request.dr_reply_fd); byte_recv(sockets[0]);
    state(watch, DOOR_NO_SENDERS_WAITING, 1);
    request = receive_request(service);
    ATF_REQUIRE_EQ(request.dr_cred.dc_pid, child);
    ATF_REQUIRE(door_reply_send(request.dr_reply_fd, 0, "ok", 2) == 0);
    close(request.dr_reply_fd); wait_child(child); fired(watch);
    close(watch); close(sockets[0]); close_service(bootstrap); close_service(service);
}
ATF_TC_WITHOUT_HEAD(reply_copy);
ATF_TC_BODY(reply_copy, tc) { (void)tc; reply_transfer(false); }
ATF_TC_WITHOUT_HEAD(reply_move);
ATF_TC_BODY(reply_move, tc) { (void)tc; reply_transfer(true); }

ATF_TC_WITHOUT_HEAD(claim_changes_export_authority);
ATF_TC_BODY(claim_changes_export_authority, tc)
{
    int service = endpoint(), a = exported(service, 0), offer = door_receive_offer(service);
    int watch = door_no_senders_watch(service), sockets[2], b;
    pid_t child;
    (void)tc;
    ATF_REQUIRE(offer >= 0 && watch >= 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    child = fork(); ATF_REQUIRE(child >= 0);
    if (child == 0) {
        close(sockets[0]); close(a);
        int receiver = door_receive_claim(offer);
        ATF_REQUIRE(receiver >= 0);
        b = exported(receiver, 0); send_fd(sockets[1], b); close(b);
        byte_recv(sockets[1]); _exit(0);
    }
    close(sockets[1]); b = recv_fd(sockets[0]);
    ATF_REQUIRE_ERRNO(EPERM, door_client_export(service, 0) == -1);
    state(watch, DOOR_NO_SENDERS_WAITING, 2);
    close(a); close(b); fired(watch);
    byte_send(sockets[0]); wait_child(child);
    state(watch, DOOR_NO_SENDERS_FIRED, 0);
    close(offer); close(watch); close(sockets[0]); close(service);
}

ATF_TC_WITHOUT_HEAD(fd_failure_no_epoch);
ATF_TC_BODY(fd_failure_no_epoch, tc)
{
    int service = endpoint(), a, error, watch;
    struct rlimit saved, limited;
    (void)tc;
    ATF_REQUIRE(getrlimit(RLIMIT_NOFILE, &saved) == 0);
    limited = saved; limited.rlim_cur = 0;
    ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &limited) == 0);
    a = door_client_export(service, 0); error = errno;
    ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &saved) == 0);
    ATF_REQUIRE(a == -1 && error == EMFILE);
    watch = door_no_senders_watch(service); ATF_REQUIRE(watch >= 0);
    ATF_REQUIRE_EQ(state(watch, DOOR_NO_SENDERS_FIRED, 0).dns_generation, 0);
    close(watch); a = exported(service, 0); watch = door_no_senders_watch(service);
    ATF_REQUIRE(watch >= 0);
    ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &limited) == 0);
    int failed = door_client_export(service, 0); error = errno;
    ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &saved) == 0);
    ATF_REQUIRE(failed == -1 && error == EMFILE);
    state(watch, DOOR_NO_SENDERS_WAITING, 1);
    close(a); fired(watch); close(watch); close_service(service);
}

ATF_TC_WITHOUT_HEAD(raw_validation_and_readonly);
ATF_TC_BODY(raw_validation_and_readonly, tc)
{
    int service = endpoint(), a, wrong = open("/dev/null", O_RDWR);
    size_t page = (size_t)getpagesize();
    struct door_ioc_client_export arg, *mapped = mmap(NULL, page, PROT_READ | PROT_WRITE,
        MAP_ANON | MAP_PRIVATE, -1, 0);
    (void)tc;
    ATF_REQUIRE(wrong >= 0 && mapped != MAP_FAILED);
    ATF_REQUIRE_ERRNO(ENOTTY, door_client_export(wrong, 0) == -1);
    ATF_REQUIRE_ERRNO(EINVAL, door_client_export(-1, 0) == -1);
    ATF_REQUIRE_ERRNO(EINVAL, door_client_export(service, 2) == -1);
    ATF_REQUIRE_ERRNO(EFAULT, raw_op(DOOR_SC_CLIENT_EXPORT, service, 1, 0, 0, 0) == -1);
    for (int i = 0; i < 4; i++) {
        arg = (struct door_ioc_client_export){ .dice_version = DOOR_ABI_VERSION };
        if (i == 0) arg.dice_version++;
        if (i == 1) arg.dice_flags = 2;
        if (i == 2) arg.dice_reserved[0] = 1;
        if (i == 3) arg.dice_reserved[1] = 1;
        ATF_REQUIRE_ERRNO(EINVAL, raw_op(DOOR_SC_CLIENT_EXPORT, service,
            (long)(uintptr_t)&arg, 0, 0, 0) == -1);
    }
    *mapped = (struct door_ioc_client_export){ .dice_version = DOOR_ABI_VERSION };
    ATF_REQUIRE(mprotect(mapped, page, PROT_READ) == 0);
    a = (int)raw_op(DOOR_SC_CLIENT_EXPORT, service, (long)(uintptr_t)mapped, 0, 0, 0);
    ATF_REQUIRE(a >= 0); close(a);
    ATF_REQUIRE(munmap(mapped, page) == 0); close(wrong); close_service(service);
}

ATF_TC_WITHOUT_HEAD(orphan_does_not_pin_receiver);
ATF_TC_BODY(orphan_does_not_pin_receiver, tc)
{
    int service = endpoint(), a = exported(service, 0), death = door_endpoint_watch(a);
    door_endpoint_status_t status;
    struct pollfd p = { .fd = death, .events = POLLIN };
    (void)tc;
    ATF_REQUIRE(death >= 0); close(service);
    ATF_REQUIRE(poll(&p, 1, 5000) == 1);
    ATF_REQUIRE(door_endpoint_status(death, &status) == 0 && status.des_state == DOOR_ENDPOINT_DEAD);
    char q[] = "q";
    door_arg_t arg = { .data_ptr = q, .data_size = 1 };
    ATF_REQUIRE_ERRNO(EBADF, door_call(a, &arg) == -1);
    close(death); close(a);
}

struct race { int service, fd, error; };
static void *
export_race(void *cookie)
{
    struct race *r = cookie;
    r->fd = door_client_export(r->service, 0); r->error = errno;
    return (NULL);
}
ATF_TC_WITHOUT_HEAD(export_revoke_race);
ATF_TC_BODY(export_revoke_race, tc)
{
    (void)tc;
    for (int i = 0; i < 64; i++) {
        int service = endpoint(), watch;
        struct race r = { .service = service, .fd = -1 };
        pthread_t thread;
        ATF_REQUIRE(pthread_create(&thread, NULL, export_race, &r) == 0);
        ATF_REQUIRE(door_revoke(service) == 0);
        ATF_REQUIRE(pthread_join(thread, NULL) == 0);
        watch = door_no_senders_watch(service); ATF_REQUIRE(watch >= 0);
        if (r.fd >= 0) {
            state(watch, DOOR_NO_SENDERS_DEAD, 1); close(r.fd);
        } else {
            ATF_REQUIRE_EQ(r.error, EBADF);
            ATF_REQUIRE_EQ(state(watch, DOOR_NO_SENDERS_DEAD, 0).dns_generation, 0);
        }
        state(watch, DOOR_NO_SENDERS_DEAD, 0);
        close(watch); close(service);
    }
}

ATF_TP_ADD_TCS(tp)
{
    ATF_TP_ADD_TC(tp, independent_clients);
    ATF_TP_ADD_TC(tp, cross_process_call);
    ATF_TP_ADD_TC(tp, callback_endpoint);
    ATF_TP_ADD_TC(tp, authority_is_attenuated);
    ATF_TP_ADD_TC(tp, capsicum_policy_snapshot);
    ATF_TP_ADD_TC(tp, missing_source_rights);
    ATF_TP_ADD_TC(tp, non_owner_rejected);
    ATF_TP_ADD_TC(tp, no_pass_fork_and_transfer);
    ATF_TP_ADD_TC(tp, source_no_pass_preserved);
    ATF_TP_ADD_TC(tp, inflight_scm);
    ATF_TP_ADD_TC(tp, reply_copy);
    ATF_TP_ADD_TC(tp, reply_move);
    ATF_TP_ADD_TC(tp, claim_changes_export_authority);
    ATF_TP_ADD_TC(tp, fd_failure_no_epoch);
    ATF_TP_ADD_TC(tp, raw_validation_and_readonly);
    ATF_TP_ADD_TC(tp, orphan_does_not_pin_receiver);
    ATF_TP_ADD_TC(tp, export_revoke_race);
    return (atf_no_error());
}
