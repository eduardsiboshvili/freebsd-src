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
#include <stdio.h>
#include <stdatomic.h>
#include <string.h>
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


struct fixture { int service; char name[96]; };
static unsigned serial;
static struct fixture
fixture(void)
{
    struct fixture f;
    alarm(30);
    f.service = door_receive_create_desc(0);
    ATF_REQUIRE(f.service >= 0);
    snprintf(f.name, sizeof(f.name), "no.senders.%ld.%u", (long)getpid(), ++serial);
    ATF_REQUIRE_MSG(door_named_register(f.service, f.name, 0) == 0,
        "register: %s", strerror(errno));
    return (f);
}
static int
client(struct fixture *f)
{
    int fd = door_named_connect(f->name, 0, NULL);
    ATF_REQUIRE_MSG(fd >= 0, "connect: errno=%d (%s)", errno, strerror(errno));
    return (fd);
}
static int
observe(int fd)
{
    int watch = door_no_senders_watch(fd);
    ATF_REQUIRE_MSG(watch >= 0, "watch: errno=%d (%s)", errno, strerror(errno));
    ATF_REQUIRE((fcntl(watch, F_GETFD) & FD_CLOEXEC) != 0);
    return (watch);
}
static door_no_senders_status_t
state(int watch, unsigned wanted, unsigned clients)
{
    door_no_senders_status_t s;
    ATF_REQUIRE_MSG(door_no_senders_status(watch, &s) == 0,
        "status: errno=%d (%s)", errno, strerror(errno));
    ATF_REQUIRE_MSG(s.dns_state == wanted && s.dns_clients == clients,
        "state=%u clients=%u expected=%u/%u", s.dns_state, s.dns_clients, wanted, clients);
    ATF_REQUIRE_EQ(s.dns_error, wanted == DOOR_NO_SENDERS_DEAD ? EBADF : 0);
    ATF_REQUIRE_EQ(s.dns_reserved, 0);
    return (s);
}
static void
ready(int watch, unsigned wanted)
{
    struct pollfd p = { .fd = watch, .events = POLLIN };
    bool terminal = wanted != DOOR_NO_SENDERS_WAITING;
    ATF_REQUIRE_EQ(poll(&p, 1, terminal ? 5000 : 0), terminal ? 1 : 0);
    if (terminal) {
        ATF_REQUIRE((p.revents & POLLIN) != 0);
        ATF_REQUIRE_EQ((p.revents & POLLHUP) != 0, wanted == DOOR_NO_SENDERS_DEAD);
    }
}
static void
cleanup(struct fixture *f)
{
    /* Revoke/owner exit may already have detached the named generation. */
    (void)door_named_unregister(f->service, f->name, 0);
    (void)door_revoke(f->service);
    close(f->service);
}

ATF_TC_WITHOUT_HEAD(initial_zero);
ATF_TC_BODY(initial_zero, tc)
{
    struct fixture f = fixture();
    int watch = observe(f.service), a;
    (void)tc;
    ready(watch, DOOR_NO_SENDERS_FIRED);
    ATF_REQUIRE_EQ(state(watch, DOOR_NO_SENDERS_FIRED, 0).dns_generation, 0);
    a = client(&f);
    ATF_REQUIRE_EQ(state(watch, DOOR_NO_SENDERS_FIRED, 1).dns_generation, 0);
    close(a);
    ATF_REQUIRE_EQ(state(watch, DOOR_NO_SENDERS_FIRED, 0).dns_generation, 0);
    close(watch); cleanup(&f);
}

ATF_TC_WITHOUT_HEAD(last_client_and_observer_exclusion);
ATF_TC_BODY(last_client_and_observer_exclusion, tc)
{
    struct fixture f = fixture();
    int a = client(&f), b = client(&f), watch = observe(f.service);
    int death = door_endpoint_watch(f.service), offer = door_receive_offer(f.service);
    door_endpoint_status_t endpoint;
    (void)tc;
    ATF_REQUIRE(death >= 0 && offer >= 0);
    ready(watch, DOOR_NO_SENDERS_WAITING);
    state(watch, DOOR_NO_SENDERS_WAITING, 2);
    close(a); close(offer);
    ready(watch, DOOR_NO_SENDERS_WAITING);
    state(watch, DOOR_NO_SENDERS_WAITING, 1);
    close(b);
    ready(watch, DOOR_NO_SENDERS_FIRED);
    ATF_REQUIRE_EQ(state(watch, DOOR_NO_SENDERS_FIRED, 0).dns_generation, 1);
    ATF_REQUIRE(door_endpoint_status(death, &endpoint) == 0);
    ATF_REQUIRE_EQ(endpoint.des_state, DOOR_ENDPOINT_ALIVE);
    close(death); close(watch); cleanup(&f);
}

ATF_TC_WITHOUT_HEAD(reopen_preserves_history);
ATF_TC_BODY(reopen_preserves_history, tc)
{
    struct fixture f = fixture();
    int a = client(&f), first = observe(f.service), second;
    (void)tc;
    close(a);
    a = client(&f); /* Reopen before the original event is collected. */
    ATF_REQUIRE_EQ(state(first, DOOR_NO_SENDERS_FIRED, 1).dns_generation, 1);
    second = observe(f.service);
    state(second, DOOR_NO_SENDERS_WAITING, 1);
    close(a);
    ATF_REQUIRE_EQ(state(first, DOOR_NO_SENDERS_FIRED, 0).dns_generation, 1);
    ATF_REQUIRE_EQ(state(second, DOOR_NO_SENDERS_FIRED, 0).dns_generation, 2);
    ATF_REQUIRE(door_revoke(f.service) == 0);
    state(first, DOOR_NO_SENDERS_FIRED, 0);
    ready(first, DOOR_NO_SENDERS_FIRED); /* No HUP after a prior zero won. */
    close(first); close(second); cleanup(&f);
}

ATF_TC_WITHOUT_HEAD(kqueue_durable);
ATF_TC_BODY(kqueue_durable, tc)
{
    (void)tc;
    for (int late = 0; late < 2; late++) {
        struct fixture f = fixture();
        int a = client(&f), watch = observe(f.service), q = kqueue();
        struct kevent ev;
        struct timespec zero = {0, 0}, timeout = {5, 0};
        ATF_REQUIRE(q >= 0);
        if (late) close(a);
        EV_SET(&ev, watch, EVFILT_READ, EV_ADD, 0, 0, NULL);
        ATF_REQUIRE(kevent(q, &ev, 1, NULL, 0, NULL) == 0);
        if (!late) {
            ATF_REQUIRE(kevent(q, NULL, 0, &ev, 1, &zero) == 0);
            close(a);
        }
        for (int i = 0; i < 2; i++) {
            ATF_REQUIRE(kevent(q, NULL, 0, &ev, 1, &timeout) == 1);
            ATF_REQUIRE(ev.ident == (uintptr_t)watch && ev.filter == EVFILT_READ);
            ATF_REQUIRE(ev.data == 1 && (ev.flags & EV_EOF) == 0);
        }
        close(watch); close(q); cleanup(&f);
    }
}

ATF_TC_WITHOUT_HEAD(revoke_before_zero);
ATF_TC_BODY(revoke_before_zero, tc)
{
    struct fixture f = fixture();
    int a = client(&f), watch = observe(f.service), late, q = kqueue();
    struct kevent ev;
    struct timespec timeout = {5, 0};
    (void)tc;
    ATF_REQUIRE(q >= 0);
    EV_SET(&ev, watch, EVFILT_READ, EV_ADD, 0, 0, NULL);
    ATF_REQUIRE(kevent(q, &ev, 1, NULL, 0, NULL) == 0);
    ATF_REQUIRE(door_revoke(f.service) == 0);
    ready(watch, DOOR_NO_SENDERS_DEAD);
    state(watch, DOOR_NO_SENDERS_DEAD, 1);
    ATF_REQUIRE(kevent(q, NULL, 0, &ev, 1, &timeout) == 1 && (ev.flags & EV_EOF));
    late = observe(f.service);
    state(late, DOOR_NO_SENDERS_DEAD, 1);
    close(a);
    state(watch, DOOR_NO_SENDERS_DEAD, 0);
    close(late); close(watch); close(q); cleanup(&f);
}

ATF_TC_WITHOUT_HEAD(alias_last_close);
ATF_TC_BODY(alias_last_close, tc)
{
    struct fixture f = fixture();
    int a = client(&f), alias = dup(a), watch = observe(f.service), observed = dup(watch);
    (void)tc;
    ATF_REQUIRE(alias >= 0 && observed >= 0);
    close(a); close(watch);
    state(observed, DOOR_NO_SENDERS_WAITING, 1);
    ready(observed, DOOR_NO_SENDERS_WAITING);
    close(alias);
    ready(observed, DOOR_NO_SENDERS_FIRED);
    state(observed, DOOR_NO_SENDERS_FIRED, 0);
    close(observed); cleanup(&f);
}

static void
fork_last_close(bool killed)
{
    struct fixture f = fixture();
    int a = client(&f), watch = observe(f.service), sockets[2], status;
    pid_t child;
    ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    child = fork();
    ATF_REQUIRE(child >= 0);
    if (child == 0) {
        close(sockets[0]);
        ATF_REQUIRE_ERRNO(EPERM, door_no_senders_watch(f.service) == -1);
        byte_send(sockets[1]); byte_recv(sockets[1]);
        _exit(0); /* Exit releases the inherited client capability. */
    }
    close(sockets[1]); byte_recv(sockets[0]); close(a);
    state(watch, DOOR_NO_SENDERS_WAITING, 1);
    if (killed) ATF_REQUIRE(kill(child, SIGKILL) == 0);
    else byte_send(sockets[0]);
    ATF_REQUIRE(waitpid(child, &status, 0) == child);
    ATF_REQUIRE(killed ? WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL :
        WIFEXITED(status) && WEXITSTATUS(status) == 0);
    ready(watch, DOOR_NO_SENDERS_FIRED);
    state(watch, DOOR_NO_SENDERS_FIRED, 0);
    close(watch); close(sockets[0]); cleanup(&f);
}
ATF_TC_WITHOUT_HEAD(fork_last_close);
ATF_TC_BODY(fork_last_close, tc) { (void)tc; fork_last_close(false); }
ATF_TC_WITHOUT_HEAD(client_sigkill);
ATF_TC_BODY(client_sigkill, tc) { (void)tc; fork_last_close(true); }

ATF_TC_WITHOUT_HEAD(inflight_scm_capability);
ATF_TC_BODY(inflight_scm_capability, tc)
{
    struct fixture f = fixture();
    int a = client(&f), watch = observe(f.service), sockets[2];
    (void)tc;
    ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    send_fd(sockets[0], a); close(a);
    state(watch, DOOR_NO_SENDERS_WAITING, 1);
    ready(watch, DOOR_NO_SENDERS_WAITING);
    a = recv_fd(sockets[1]);
    state(watch, DOOR_NO_SENDERS_WAITING, 1);
    close(a);
    ready(watch, DOOR_NO_SENDERS_FIRED);
    close(sockets[0]); close(sockets[1]); close(watch); cleanup(&f);
}

ATF_TC_WITHOUT_HEAD(transferred_watch);
ATF_TC_BODY(transferred_watch, tc)
{
    struct fixture f = fixture();
    int a = client(&f), watch = observe(f.service), sockets[2];
    pid_t child;
    (void)tc;
    ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    child = fork();
    ATF_REQUIRE(child >= 0);
    if (child == 0) {
        close(sockets[0]); close(a); close(watch); close(f.service);
        watch = recv_fd(sockets[1]);
        state(watch, DOOR_NO_SENDERS_WAITING, 1);
        byte_send(sockets[1]);
        ready(watch, DOOR_NO_SENDERS_FIRED);
        state(watch, DOOR_NO_SENDERS_FIRED, 0);
        _exit(0);
    }
    close(sockets[1]); send_fd(sockets[0], watch); byte_recv(sockets[0]);
    close(watch); close(a); wait_child(child);
    close(sockets[0]); cleanup(&f);
}

static void
claim(bool zero_first)
{
    struct fixture f = fixture();
    int a = client(&f), watch = observe(f.service), offer = door_receive_offer(f.service);
    int sockets[2], next;
    pid_t child;
    ATF_REQUIRE(offer >= 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    child = fork();
    ATF_REQUIRE(child >= 0);
    if (child == 0) {
        int receiver;
        close(sockets[0]); close(a);
        receiver = door_receive_claim(offer);
        ATF_REQUIRE(receiver >= 0);
        next = observe(receiver); send_fd(sockets[1], next);
        byte_recv(sockets[1]);
        _exit(0);
    }
    close(sockets[1]); next = recv_fd(sockets[0]);
    state(watch, DOOR_NO_SENDERS_WAITING, 1);
    state(next, DOOR_NO_SENDERS_WAITING, 1);
    ATF_REQUIRE_ERRNO(EPERM, door_no_senders_watch(f.service) == -1);
    if (zero_first) {
        close(a);
        ready(watch, DOOR_NO_SENDERS_FIRED);
        state(next, DOOR_NO_SENDERS_FIRED, 0);
    }
    byte_send(sockets[0]); wait_child(child);
    if (zero_first) {
        state(watch, DOOR_NO_SENDERS_FIRED, 0);
        ready(watch, DOOR_NO_SENDERS_FIRED);
    } else {
        ready(watch, DOOR_NO_SENDERS_DEAD);
        state(next, DOOR_NO_SENDERS_DEAD, 1);
        close(a);
    }
    close(next); close(offer); close(watch); close(sockets[0]); cleanup(&f);
}
ATF_TC_WITHOUT_HEAD(claim_then_zero);
ATF_TC_BODY(claim_then_zero, tc) { (void)tc; claim(true); }
ATF_TC_WITHOUT_HEAD(claim_then_owner_exit);
ATF_TC_BODY(claim_then_owner_exit, tc) { (void)tc; claim(false); }

ATF_TC_WITHOUT_HEAD(authority_and_types);
ATF_TC_BODY(authority_and_types, tc)
{
    struct fixture f = fixture();
    int a = client(&f), watch = observe(f.service), restricted = dup(f.service);
    int alias = dup(watch), wrong = open("/dev/null", O_RDWR);
    cap_rights_t rights;
    door_no_senders_status_t out = { .dns_state = 123, .dns_generation = 456 };
    (void)tc;
    ATF_REQUIRE(restricted >= 0 && alias >= 0 && wrong >= 0);
    ATF_REQUIRE_ERRNO(ENOTTY, door_no_senders_watch(wrong) == -1);
    ATF_REQUIRE_ERRNO(ENOTTY, door_revoke(watch) == -1);
    ATF_REQUIRE_ERRNO(EINVAL, door_no_senders_status(f.service, &out) == -1);
    ATF_REQUIRE_ERRNO(EINVAL, door_no_senders_status(watch, NULL) == -1);
    ATF_REQUIRE_ERRNO(EINVAL, door_no_senders_watch(-1) == -1);
    cap_rights_init(&rights, CAP_EVENT);
    ATF_REQUIRE(cap_rights_limit(restricted, &rights) == 0);
    ATF_REQUIRE_ERRNO(ENOTCAPABLE, door_no_senders_watch(restricted) == -1);
    ATF_REQUIRE(cap_rights_limit(watch, &rights) == 0);
    state(watch, DOOR_NO_SENDERS_WAITING, 1);
    cap_rights_init(&rights, CAP_FSTAT);
    ATF_REQUIRE(cap_rights_limit(alias, &rights) == 0);
    ATF_REQUIRE_ERRNO(ENOTCAPABLE, door_no_senders_status(alias, &out) == -1);
    ATF_REQUIRE_EQ(out.dns_state, 123);
    ATF_REQUIRE_EQ(out.dns_generation, 456);
    close(a); ready(watch, DOOR_NO_SENDERS_FIRED);
    close(alias); close(restricted); close(watch); close(wrong); cleanup(&f);
}

ATF_TC_WITHOUT_HEAD(raw_validation_and_copyout);
ATF_TC_BODY(raw_validation_and_copyout, tc)
{
    struct fixture f = fixture();
    int a = client(&f), watch;
    size_t size = (size_t)getpagesize();
    struct door_ioc_no_senders_watch arg, *mapped = mmap(NULL, size,
        PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
    (void)tc;
    ATF_REQUIRE(mapped != MAP_FAILED);
    ATF_REQUIRE_ERRNO(EFAULT, raw_op(DOOR_SC_NO_SENDERS_WATCH, f.service, 1, 0, 0, 0) == -1);
    for (int i = 0; i < 7; i++) {
        arg = (struct door_ioc_no_senders_watch){ .dins_version = DOOR_ABI_VERSION };
        if (i == 0) arg.dins_version++;
        if (i == 1) arg.dins_flags = 2;
        if (i == 2) arg.dins_state = 1;
        if (i == 3) arg.dins_error = 1;
        if (i == 4) arg.dins_generation = 1;
        if (i == 5) arg.dins_clients = 1;
        if (i == 6) arg.dins_reserved = 1;
        ATF_REQUIRE_ERRNO(EINVAL, raw_op(DOOR_SC_NO_SENDERS_WATCH, f.service,
            (long)(uintptr_t)&arg, 0, 0, 0) == -1);
    }
    *mapped = (struct door_ioc_no_senders_watch){ .dins_version = DOOR_ABI_VERSION,
        .dins_flags = DOOR_NO_SENDERS_WATCH_CREATE };
    ATF_REQUIRE(mprotect(mapped, size, PROT_READ) == 0);
    watch = (int)raw_op(DOOR_SC_NO_SENDERS_WATCH, f.service, (long)(uintptr_t)mapped, 0, 0, 0);
    ATF_REQUIRE(watch >= 0);
    ATF_REQUIRE(mprotect(mapped, size, PROT_READ | PROT_WRITE) == 0);
    *mapped = (struct door_ioc_no_senders_watch){ .dins_version = DOOR_ABI_VERSION };
    ATF_REQUIRE(mprotect(mapped, size, PROT_READ) == 0);
    ATF_REQUIRE_ERRNO(EFAULT, raw_op(DOOR_SC_NO_SENDERS_WATCH, watch,
        (long)(uintptr_t)mapped, 0, 0, 0) == -1);
    state(watch, DOOR_NO_SENDERS_WAITING, 1);
    close(a); ready(watch, DOOR_NO_SENDERS_FIRED);
    close(watch); ATF_REQUIRE(munmap(mapped, size) == 0); cleanup(&f);
}

ATF_TC_WITHOUT_HEAD(failed_connect_has_no_epoch);
ATF_TC_BODY(failed_connect_has_no_epoch, tc)
{
    struct fixture f = fixture();
    struct rlimit saved, limited;
    int result, error, watch, ctl = open("/dev/doorctl", O_RDWR | O_CLOEXEC);
    struct door_ctl_connect arg = { .dcc_version = DOOR_CTL_ABI_VERSION, .dcc_fd = -1 };
    (void)tc;
    ATF_REQUIRE(ctl >= 0);
    snprintf(arg.dcc_name, sizeof(arg.dcc_name), "%s", f.name);
    ATF_REQUIRE(getrlimit(RLIMIT_NOFILE, &saved) == 0);
    limited = saved; limited.rlim_cur = 0;
    ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &limited) == 0);
    result = ioctl(ctl, DOORCTL_IOC_CONNECT, &arg); error = errno;
    ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &saved) == 0);
    ATF_REQUIRE(result == -1 && error == EMFILE);
    ATF_REQUIRE_EQ(arg.dcc_fd, -1);
    close(ctl);
    watch = observe(f.service);
    ATF_REQUIRE_EQ(state(watch, DOOR_NO_SENDERS_FIRED, 0).dns_generation, 0);
    ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &limited) == 0);
    result = door_no_senders_watch(f.service); error = errno;
    ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &saved) == 0);
    ATF_REQUIRE(result == -1 && error == EMFILE);
    close(watch); watch = observe(f.service);
    ATF_REQUIRE_EQ(state(watch, DOOR_NO_SENDERS_FIRED, 0).dns_generation, 0);
    close(watch); cleanup(&f);
}

ATF_TC_WITHOUT_HEAD(watch_close_and_orphan);
ATF_TC_BODY(watch_close_and_orphan, tc)
{
    struct fixture f = fixture();
    int a = client(&f), watch = observe(f.service);
    door_endpoint_status_t endpoint;
    int death = door_endpoint_watch(f.service);
    (void)tc;
    ATF_REQUIRE(death >= 0);
    close(watch);
    ATF_REQUIRE(door_endpoint_status(death, &endpoint) == 0 && endpoint.des_state == DOOR_ENDPOINT_ALIVE);
    watch = observe(f.service);
    ATF_REQUIRE(door_named_unregister(f.service, f.name, 0) == 0);
    close(f.service); /* Observer/client files cannot preserve receive ownership. */
    ready(watch, DOOR_NO_SENDERS_DEAD);
    state(watch, DOOR_NO_SENDERS_DEAD, 1);
    close(a); state(watch, DOOR_NO_SENDERS_DEAD, 0);
    close(watch); close(death);
}

static atomic_uint unrefs;
static void
unref_server(void *cookie, char *data, size_t size, door_desc_t *descs, uint_t count)
{
    (void)cookie; (void)size; (void)descs; (void)count;
    if (data == DOOR_UNREF_DATA)
        atomic_fetch_add(&unrefs, 1);
    (void)door_return(NULL, 0, NULL, 0);
}
static void
wait_unrefs(unsigned wanted)
{
    for (int i = 0; i < 5000; i++) {
        if (atomic_load(&unrefs) >= wanted) return;
        usleep(1000);
    }
    atf_tc_fail("UNREF count=%u expected=%u", atomic_load(&unrefs), wanted);
}
ATF_TC_WITHOUT_HEAD(unref_coexistence);
ATF_TC_BODY(unref_coexistence, tc)
{
    struct fixture f;
    int a, first, second;
    (void)tc;
    alarm(30); atomic_store(&unrefs, 0);
    f.service = door_create(unref_server, NULL, DOOR_UNREF_MULTI);
    ATF_REQUIRE(f.service >= 0);
    snprintf(f.name, sizeof(f.name), "no.senders.unref.%ld", (long)getpid());
    ATF_REQUIRE(door_named_register(f.service, f.name, 0) == 0);
    a = client(&f); first = observe(f.service); close(a);
    ready(first, DOOR_NO_SENDERS_FIRED); wait_unrefs(1);
    a = client(&f); second = observe(f.service); close(a);
    ready(second, DOOR_NO_SENDERS_FIRED); wait_unrefs(2);
    ATF_REQUIRE_EQ(state(first, DOOR_NO_SENDERS_FIRED, 0).dns_generation, 1);
    ATF_REQUIRE_EQ(state(second, DOOR_NO_SENDERS_FIRED, 0).dns_generation, 2);
    close(first); close(second); cleanup(&f);
}

struct closer { int fd, result; };
static void *
close_client(void *cookie)
{
    struct closer *c = cookie;
    c->result = close(c->fd);
    return (NULL);
}
ATF_TC_WITHOUT_HEAD(register_close_race);
ATF_TC_BODY(register_close_race, tc)
{
    (void)tc;
    for (int i = 0; i < 64; i++) {
        struct fixture f = fixture();
        struct closer c = { .fd = client(&f), .result = -1 };
        pthread_t thread;
        int watch;
        ATF_REQUIRE(pthread_create(&thread, NULL, close_client, &c) == 0);
        watch = observe(f.service);
        ATF_REQUIRE(pthread_join(thread, NULL) == 0 && c.result == 0);
        ready(watch, DOOR_NO_SENDERS_FIRED);
        ATF_REQUIRE_EQ(state(watch, DOOR_NO_SENDERS_FIRED, 0).dns_generation, 1);
        close(watch); cleanup(&f);
    }
}

ATF_TP_ADD_TCS(tp)
{
    ATF_TP_ADD_TC(tp, initial_zero);
    ATF_TP_ADD_TC(tp, last_client_and_observer_exclusion);
    ATF_TP_ADD_TC(tp, reopen_preserves_history);
    ATF_TP_ADD_TC(tp, kqueue_durable);
    ATF_TP_ADD_TC(tp, revoke_before_zero);
    ATF_TP_ADD_TC(tp, alias_last_close);
    ATF_TP_ADD_TC(tp, fork_last_close);
    ATF_TP_ADD_TC(tp, client_sigkill);
    ATF_TP_ADD_TC(tp, inflight_scm_capability);
    ATF_TP_ADD_TC(tp, transferred_watch);
    ATF_TP_ADD_TC(tp, claim_then_zero);
    ATF_TP_ADD_TC(tp, claim_then_owner_exit);
    ATF_TP_ADD_TC(tp, authority_and_types);
    ATF_TP_ADD_TC(tp, raw_validation_and_copyout);
    ATF_TP_ADD_TC(tp, failed_connect_has_no_epoch);
    ATF_TP_ADD_TC(tp, watch_close_and_orphan);
    ATF_TP_ADD_TC(tp, unref_coexistence);
    ATF_TP_ADD_TC(tp, register_close_race);
    return (atf_no_error());
}
