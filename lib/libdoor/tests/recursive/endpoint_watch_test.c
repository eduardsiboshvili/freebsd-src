/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include "door_raw.h"
#include <sys/capsicum.h>
#include <sys/event.h>
#include <sys/resource.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int
endpoint(void)
{
    int fd = door_receive_create_desc(0);
    alarm(30);
    ATF_REQUIRE(fd >= 0);
    return (fd);
}

static void
state(int watch, bool dead)
{
    door_endpoint_status_t status;
    ATF_REQUIRE_MSG(door_endpoint_status(watch, &status) == 0,
        "endpoint status fd=%d errno=%d (%s)", watch, errno, strerror(errno));
    ATF_REQUIRE_EQ(status.des_state, dead ? DOOR_ENDPOINT_DEAD : DOOR_ENDPOINT_ALIVE);
    ATF_REQUIRE_EQ(status.des_error, dead ? EBADF : 0);
}

static void
ready(int watch, bool dead)
{
    struct pollfd p = { .fd = watch, .events = POLLIN };
    ATF_REQUIRE_EQ(poll(&p, 1, dead ? 5000 : 0), dead ? 1 : 0);
    if (dead)
        ATF_REQUIRE((p.revents & (POLLIN | POLLHUP)) == (POLLIN | POLLHUP));
    state(watch, dead);
}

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

ATF_TC_WITHOUT_HEAD(revoke_durable);
ATF_TC_BODY(revoke_durable, tc)
{
    int fd = endpoint(), watch = door_endpoint_watch(fd);
    (void)tc;
    ATF_REQUIRE(watch >= 0 && (fcntl(watch, F_GETFD) & FD_CLOEXEC) != 0);
    ready(watch, false);
    ATF_REQUIRE_ERRNO(ENOTTY, door_revoke(watch) == -1);
    ATF_REQUIRE(door_revoke(fd) == 0);
    ready(watch, true);
    close(fd);
    ready(watch, true);
    close(watch);
}

ATF_TC_WITHOUT_HEAD(register_after_death);
ATF_TC_BODY(register_after_death, tc)
{
    int fd = endpoint(), watch;
    (void)tc;
    ATF_REQUIRE(door_revoke(fd) == 0);
    watch = door_endpoint_watch(fd);
    ATF_REQUIRE(watch >= 0);
    close(fd);
    ready(watch, true);
    close(watch);
}

ATF_TC_WITHOUT_HEAD(kqueue_level_and_late_registration);
ATF_TC_BODY(kqueue_level_and_late_registration, tc)
{
    (void)tc;
    for (int late = 0; late < 2; late++) {
        int fd = endpoint(), watch = door_endpoint_watch(fd), q = kqueue();
        struct kevent ev;
        struct timespec zero = {0, 0}, timeout = {5, 0};
        ATF_REQUIRE(watch >= 0 && q >= 0);
        if (late)
            ATF_REQUIRE(door_revoke(fd) == 0);
        EV_SET(&ev, watch, EVFILT_READ, EV_ADD, 0, 0, NULL);
        ATF_REQUIRE(kevent(q, &ev, 1, NULL, 0, NULL) == 0);
        if (!late) {
            ATF_REQUIRE(kevent(q, NULL, 0, &ev, 1, &zero) == 0);
            ATF_REQUIRE(door_revoke(fd) == 0);
        }
        for (int i = 0; i < 2; i++) {
            ATF_REQUIRE(kevent(q, NULL, 0, &ev, 1, &timeout) == 1);
            ATF_REQUIRE(ev.ident == (uintptr_t)watch && ev.filter == EVFILT_READ);
            ATF_REQUIRE(ev.data == 1 && (ev.flags & EV_EOF) != 0);
        }
        close(fd); close(watch); close(q);
    }
}

ATF_TC_WITHOUT_HEAD(watch_does_not_pin_service);
ATF_TC_BODY(watch_does_not_pin_service, tc)
{
    int fd = endpoint(), watch = door_endpoint_watch(fd);
    (void)tc;
    ATF_REQUIRE(watch >= 0);
    close(fd); /* Object pin must not count as a service/client file. */
    ready(watch, true);
    close(watch);
}

ATF_TC_WITHOUT_HEAD(alias_and_close);
ATF_TC_BODY(alias_and_close, tc)
{
    int fd = endpoint(), watch = door_endpoint_watch(fd), alias;
    (void)tc;
    ATF_REQUIRE(watch >= 0 && (alias = dup(watch)) >= 0);
    close(watch);
    ready(alias, false);
    close(alias); /* Last observer close must not revoke the endpoint. */
    watch = door_endpoint_watch(fd);
    ATF_REQUIRE(watch >= 0);
    ready(watch, false);
    ATF_REQUIRE(door_revoke(fd) == 0);
    ready(watch, true);
    close(watch); close(fd);
}

static void
owner_exit(bool killed)
{
    int sockets[2], fd, watch, status;
    pid_t child;
    alarm(30);
    ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    child = fork();
    ATF_REQUIRE(child >= 0);
    if (child == 0) {
        close(sockets[0]);
        fd = endpoint();
        send_fd(sockets[1], fd);
        byte_recv(sockets[1]);
        _exit(0);
    }
    close(sockets[1]);
    fd = recv_fd(sockets[0]);
    watch = door_endpoint_watch(fd);
    ATF_REQUIRE(watch >= 0);
    ready(watch, false);
    if (killed)
        ATF_REQUIRE(kill(child, SIGKILL) == 0);
    else
        byte_send(sockets[0]);
    ATF_REQUIRE(waitpid(child, &status, 0) == child);
    ATF_REQUIRE(killed ? WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL :
        WIFEXITED(status) && WEXITSTATUS(status) == 0);
    ready(watch, true); /* Imported endpoint FD still open. */
    close(fd); close(watch); close(sockets[0]);
}
ATF_TC_WITHOUT_HEAD(owner_exit);
ATF_TC_BODY(owner_exit, tc) { (void)tc; owner_exit(false); }
ATF_TC_WITHOUT_HEAD(owner_sigkill);
ATF_TC_BODY(owner_sigkill, tc) { (void)tc; owner_exit(true); }

ATF_TC_WITHOUT_HEAD(transferred_watch);
ATF_TC_BODY(transferred_watch, tc)
{
    int sockets[2], fd = endpoint(), watch = door_endpoint_watch(fd);
    pid_t child;
    (void)tc;
    ATF_REQUIRE(watch >= 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    child = fork();
    ATF_REQUIRE(child >= 0);
    if (child == 0) {
        close(sockets[0]); close(fd); close(watch);
        watch = recv_fd(sockets[1]);
        ready(watch, false);
        byte_send(sockets[1]);
        ready(watch, true);
        close(watch);
        _exit(0);
    }
    close(sockets[1]);
    send_fd(sockets[0], watch);
    byte_recv(sockets[0]);
    close(watch);
    ATF_REQUIRE(door_revoke(fd) == 0);
    wait_child(child);
    close(fd); close(sockets[0]);
}

ATF_TC_WITHOUT_HEAD(claim_preserves_watch);
ATF_TC_BODY(claim_preserves_watch, tc)
{
    int fd = endpoint(), watch = door_endpoint_watch(fd);
    int offer = door_receive_offer(fd), sockets[2];
    pid_t child;
    (void)tc;
    ATF_REQUIRE(watch >= 0 && offer >= 0);
    ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    child = fork();
    ATF_REQUIRE(child >= 0);
    if (child == 0) {
        int receiver;
        close(sockets[0]);
        receiver = door_receive_claim(offer);
        ATF_REQUIRE(receiver >= 0);
        byte_send(sockets[1]);
        byte_recv(sockets[1]);
        close(receiver);
        _exit(0);
    }
    close(sockets[1]);
    byte_recv(sockets[0]);
    ready(watch, false);
    ATF_REQUIRE_ERRNO(EPERM, door_revoke(fd) == -1);
    byte_send(sockets[0]);
    wait_child(child);
    ready(watch, true);
    close(fd); close(watch); close(offer); close(sockets[0]);
}

ATF_TC_WITHOUT_HEAD(old_owner_exit_after_claim);
ATF_TC_BODY(old_owner_exit_after_claim, tc)
{
    int owner_socket[2], worker_socket[2], fd, offer, watch;
    pid_t owner, worker;
    (void)tc;
    alarm(30);
    ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, owner_socket) == 0);
    owner = fork();
    ATF_REQUIRE(owner >= 0);
    if (owner == 0) {
        close(owner_socket[0]);
        fd = endpoint();
        offer = door_receive_offer(fd);
        ATF_REQUIRE(offer >= 0);
        send_fd(owner_socket[1], fd);
        send_fd(owner_socket[1], offer);
        byte_recv(owner_socket[1]);
        _exit(0);
    }
    close(owner_socket[1]);
    fd = recv_fd(owner_socket[0]);
    offer = recv_fd(owner_socket[0]);
    watch = door_endpoint_watch(fd);
    ATF_REQUIRE(watch >= 0);
    ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, worker_socket) == 0);
    worker = fork();
    ATF_REQUIRE(worker >= 0);
    if (worker == 0) {
        int receiver;
        close(owner_socket[0]); close(worker_socket[0]); close(watch);
        receiver = door_receive_claim(offer);
        ATF_REQUIRE(receiver >= 0);
        byte_send(worker_socket[1]);
        byte_recv(worker_socket[1]);
        _exit(0);
    }
    close(worker_socket[1]);
    byte_recv(worker_socket[0]); /* Claim committed before old owner exits. */
    byte_send(owner_socket[0]);
    wait_child(owner);
    ready(watch, false);
    byte_send(worker_socket[0]);
    wait_child(worker);
    ready(watch, true);
    close(fd); close(offer); close(watch);
    close(owner_socket[0]); close(worker_socket[0]);
}

ATF_TC_WITHOUT_HEAD(named_generation);
ATF_TC_BODY(named_generation, tc)
{
    int first = endpoint(), second = endpoint(), old_client, new_client;
    int old_watch, new_watch;
    char name[96];
    door_named_info_t old_info, new_info;
    (void)tc;
    snprintf(name, sizeof(name), "watch.generation.%ld", (long)getpid());
    ATF_REQUIRE(door_named_register(first, name, 0) == 0);
    old_client = door_named_connect(name, 0, &old_info);
    ATF_REQUIRE(old_client >= 0);
    old_watch = door_endpoint_watch(old_client);
    ATF_REQUIRE(old_watch >= 0);
    ready(old_watch, false);
    ATF_REQUIRE(door_revoke(first) == 0);
    ATF_REQUIRE(door_named_register(second, name, 0) == 0);
    new_client = door_named_connect(name, 0, &new_info);
    ATF_REQUIRE(new_client >= 0 && old_info.dni_uniquifier != new_info.dni_uniquifier);
    new_watch = door_endpoint_watch(new_client);
    ATF_REQUIRE(new_watch >= 0);
    ready(old_watch, true);
    ready(new_watch, false);
    ATF_REQUIRE(door_named_unregister(second, name, 0) == 0);
    ready(new_watch, false); /* Unpublishing is not endpoint death. */
    ATF_REQUIRE(door_revoke(second) == 0);
    ready(new_watch, true);
    close(first); close(second); close(old_client); close(new_client);
    close(old_watch); close(new_watch);
}

static void
unused_server(void *cookie, char *data, size_t size, door_desc_t *desc, uint_t count)
{
    (void)cookie; (void)data; (void)size; (void)desc; (void)count;
    ATF_REQUIRE(door_return(NULL, 0, NULL, 0) == 0);
}
ATF_TC_WITHOUT_HEAD(callback_and_completion_endpoints);
ATF_TC_BODY(callback_and_completion_endpoints, tc)
{
    int fd = test_create_door(unused_server), watch, completion_watch;
    door_async_t *ctx;
    (void)tc;
    alarm(30);
    watch = door_endpoint_watch(fd);
    ATF_REQUIRE(watch >= 0);
    ATF_REQUIRE(door_async_open_poll(fd, 1, &ctx) == 0);
    completion_watch = door_endpoint_watch(door_async_poll_fd(ctx));
    ATF_REQUIRE(completion_watch >= 0);
    ready(watch, false);
    ready(completion_watch, false);
    ATF_REQUIRE(door_async_close(ctx) == 0);
    ready(completion_watch, true);
    ready(watch, false); /* Completion death does not kill the service. */
    ATF_REQUIRE(door_revoke(fd) == 0);
    test_close_door(fd);
    ready(watch, true);
    close(watch); close(completion_watch);
}

ATF_TC_WITHOUT_HEAD(event_rights_and_type);
ATF_TC_BODY(event_rights_and_type, tc)
{
    int fd = endpoint(), watch, restricted, wrong = open("/dev/null", O_RDWR);
    door_endpoint_status_t status = { .des_state = 123, .des_error = 456 };
    cap_rights_t rights;
    (void)tc;
    ATF_REQUIRE(wrong >= 0);
    ATF_REQUIRE_ERRNO(ENOTTY, door_endpoint_watch(wrong) == -1);
    ATF_REQUIRE_ERRNO(EINVAL, door_endpoint_status(fd, &status) == -1);
    ATF_REQUIRE_EQ(status.des_state, 123);
    ATF_REQUIRE_ERRNO(EINVAL, door_endpoint_status(fd, NULL) == -1);
    ATF_REQUIRE_ERRNO(EINVAL, door_endpoint_watch(-1) == -1);
    restricted = dup(fd);
    ATF_REQUIRE(restricted >= 0);
    cap_rights_init(&rights, CAP_EVENT);
    ATF_REQUIRE(cap_rights_limit(restricted, &rights) == 0);
    watch = door_endpoint_watch(restricted);
    ATF_REQUIRE(watch >= 0);
    ready(watch, false);
    cap_rights_init(&rights, CAP_FSTAT);
    ATF_REQUIRE(cap_rights_limit(fd, &rights) == 0);
    ATF_REQUIRE_ERRNO(ENOTCAPABLE, door_endpoint_watch(fd) == -1);
    ATF_REQUIRE(cap_rights_limit(watch, &rights) == 0);
    ATF_REQUIRE_ERRNO(ENOTCAPABLE, door_endpoint_status(watch, &status) == -1);
    ATF_REQUIRE_EQ(status.des_error, 456);
    close(fd); close(restricted); close(watch); close(wrong);
}

ATF_TC_WITHOUT_HEAD(raw_validation);
ATF_TC_BODY(raw_validation, tc)
{
    int fd = endpoint(), watch = door_endpoint_watch(fd);
    struct door_ioc_endpoint_watch arg = { .diew_version = DOOR_ABI_VERSION };
    (void)tc;
    ATF_REQUIRE(watch >= 0);
    ATF_REQUIRE_ERRNO(EFAULT, raw_op(DOOR_SC_ENDPOINT_WATCH, fd, 1, 0, 0, 0) == -1);
    for (int i = 0; i < 4; i++) {
        arg = (struct door_ioc_endpoint_watch){ .diew_version = DOOR_ABI_VERSION };
        if (i == 0) arg.diew_version++;
        if (i == 1) arg.diew_flags = 2;
        if (i == 2) arg.diew_state = 1;
        if (i == 3) arg.diew_error = 1;
        ATF_REQUIRE_ERRNO(EINVAL, raw_op(DOOR_SC_ENDPOINT_WATCH, fd,
            (long)(uintptr_t)&arg, 0, 0, 0) == -1);
    }
    arg = (struct door_ioc_endpoint_watch){ .diew_version = DOOR_ABI_VERSION };
    ATF_REQUIRE(raw_op(DOOR_SC_ENDPOINT_WATCH, watch,
        (long)(uintptr_t)&arg, 0, 0, 0) == 0);
    ATF_REQUIRE_EQ(arg.diew_state, DOOR_ENDPOINT_ALIVE);
    ATF_REQUIRE_ERRNO(ENOTTY, door_endpoint_watch(watch) == -1);
    close(fd); close(watch);
}

ATF_TC_WITHOUT_HEAD(copyout_and_readonly_create);
ATF_TC_BODY(copyout_and_readonly_create, tc)
{
    int fd = endpoint(), watch;
    size_t size = (size_t)getpagesize();
    struct door_ioc_endpoint_watch *arg = mmap(NULL, size, PROT_READ | PROT_WRITE,
        MAP_ANON | MAP_PRIVATE, -1, 0);
    (void)tc;
    ATF_REQUIRE(arg != MAP_FAILED);
    *arg = (struct door_ioc_endpoint_watch){ .diew_version = DOOR_ABI_VERSION,
        .diew_flags = DOOR_ENDPOINT_WATCH_CREATE };
    ATF_REQUIRE(mprotect(arg, size, PROT_READ) == 0);
    watch = (int)raw_op(DOOR_SC_ENDPOINT_WATCH, fd, (long)(uintptr_t)arg, 0, 0, 0);
    ATF_REQUIRE(watch >= 0); /* No copyout after committing a new FD. */
    ATF_REQUIRE(mprotect(arg, size, PROT_READ | PROT_WRITE) == 0);
    *arg = (struct door_ioc_endpoint_watch){ .diew_version = DOOR_ABI_VERSION };
    ATF_REQUIRE(mprotect(arg, size, PROT_READ) == 0);
    ATF_REQUIRE_ERRNO(EFAULT, raw_op(DOOR_SC_ENDPOINT_WATCH, watch,
        (long)(uintptr_t)arg, 0, 0, 0) == -1);
    ready(watch, false); /* Failed query neither consumes nor changes state. */
    close(fd);
    ready(watch, true);
    close(watch);
    ATF_REQUIRE(munmap(arg, size) == 0);
}

ATF_TC_WITHOUT_HEAD(fd_limit_cleanup);
ATF_TC_BODY(fd_limit_cleanup, tc)
{
    int fd = endpoint(), watch;
    struct rlimit saved, limited;
    (void)tc;
    ATF_REQUIRE(getrlimit(RLIMIT_NOFILE, &saved) == 0);
    limited = saved;
    limited.rlim_cur = 0;
    ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &limited) == 0);
    errno = 0;
    watch = door_endpoint_watch(fd);
    int error = errno;
    ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &saved) == 0);
    ATF_REQUIRE(watch == -1 && error == EMFILE);
    watch = door_endpoint_watch(fd);
    ATF_REQUIRE(watch >= 0);
    ready(watch, false);
    close(fd);
    ready(watch, true);
    close(watch);
}

struct revoke_thread { int fd, result; };
static void *
revoke_thread(void *cookie)
{
    struct revoke_thread *ctx = cookie;
    ctx->result = door_revoke(ctx->fd);
    return (NULL);
}
ATF_TC_WITHOUT_HEAD(register_revoke_race);
ATF_TC_BODY(register_revoke_race, tc)
{
    (void)tc;
    for (int i = 0; i < 64; i++) {
        int fd = endpoint(), watch;
        struct revoke_thread ctx = { .fd = fd, .result = -1 };
        pthread_t thread;
        ATF_REQUIRE(pthread_create(&thread, NULL, revoke_thread, &ctx) == 0);
        watch = door_endpoint_watch(fd);
        ATF_REQUIRE(watch >= 0);
        /* Either registration order must observe the durable terminal state. */
        ATF_REQUIRE(pthread_join(thread, NULL) == 0 && ctx.result == 0);
        ready(watch, true);
        close(watch); close(fd);
    }
}

ATF_TP_ADD_TCS(tp)
{
    ATF_TP_ADD_TC(tp, revoke_durable);
    ATF_TP_ADD_TC(tp, register_after_death);
    ATF_TP_ADD_TC(tp, kqueue_level_and_late_registration);
    ATF_TP_ADD_TC(tp, watch_does_not_pin_service);
    ATF_TP_ADD_TC(tp, alias_and_close);
    ATF_TP_ADD_TC(tp, owner_exit);
    ATF_TP_ADD_TC(tp, owner_sigkill);
    ATF_TP_ADD_TC(tp, transferred_watch);
    ATF_TP_ADD_TC(tp, claim_preserves_watch);
    ATF_TP_ADD_TC(tp, old_owner_exit_after_claim);
    ATF_TP_ADD_TC(tp, named_generation);
    ATF_TP_ADD_TC(tp, callback_and_completion_endpoints);
    ATF_TP_ADD_TC(tp, event_rights_and_type);
    ATF_TP_ADD_TC(tp, raw_validation);
    ATF_TP_ADD_TC(tp, copyout_and_readonly_create);
    ATF_TP_ADD_TC(tp, fd_limit_cleanup);
    ATF_TP_ADD_TC(tp, register_revoke_race);
    return (atf_no_error());
}
