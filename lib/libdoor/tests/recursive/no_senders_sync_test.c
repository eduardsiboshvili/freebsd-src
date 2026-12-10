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
#include <stdlib.h>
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

static void
close_service(int fd)
{
    (void)door_revoke(fd);
    close(fd);
}


static uint64_t
issued(int service)
{
    uint64_t n = UINT64_MAX;
    ATF_REQUIRE_MSG(door_client_issuance(service, &n) == 0, "issuance errno=%d (%s)", errno, strerror(errno));
    return (n);
}
static int
observe(int service, uint64_t threshold)
{
    int fd = door_no_senders_watch_sync(service, threshold);
    ATF_REQUIRE_MSG(fd >= 0, "sync watch errno=%d (%s)", errno, strerror(errno));
    ATF_REQUIRE((fcntl(fd, F_GETFD) & FD_CLOEXEC) != 0);
    return (fd);
}
static door_no_senders_sync_status_t
status(int watch, unsigned state, uint64_t threshold, uint64_t count)
{
    door_no_senders_sync_status_t s;
    door_no_senders_status_t old;
    ATF_REQUIRE(door_no_senders_status_sync(watch, &s) == 0);
    ATF_REQUIRE_MSG(s.dnss_status.dns_state == state && s.dnss_sync == threshold && s.dnss_issued == count,
        "state=%u threshold=%ju issued=%ju expected=%u/%ju/%ju", s.dnss_status.dns_state,
        (uintmax_t)s.dnss_sync, (uintmax_t)s.dnss_issued, state, (uintmax_t)threshold, (uintmax_t)count);
    ATF_REQUIRE_EQ(s.dnss_status.dns_error, state == DOOR_NO_SENDERS_DEAD ? EBADF : 0);
    ATF_REQUIRE_EQ(s.dnss_status.dns_reserved, 0);
    ATF_REQUIRE(door_no_senders_status(watch, &old) == 0);
    ATF_REQUIRE(old.dns_state == s.dnss_status.dns_state && old.dns_generation == s.dnss_status.dns_generation);
    return (s);
}
static void
ready(int watch, unsigned state)
{
    struct pollfd p = { .fd = watch, .events = POLLIN };
    bool terminal = state != DOOR_NO_SENDERS_WAITING;
    ATF_REQUIRE_EQ(poll(&p, 1, terminal ? 5000 : 0), terminal ? 1 : 0);
    if (terminal) {
        ATF_REQUIRE(p.revents & POLLIN);
        ATF_REQUIRE_EQ((p.revents & POLLHUP) != 0, state == DOOR_NO_SENDERS_DEAD);
    }
}

ATF_TC_WITHOUT_HEAD(register_before_first_client);
ATF_TC_BODY(register_before_first_client, tc)
{
    int service = endpoint(), watch = observe(service, 1), a, q = kqueue();
    struct kevent ev;
    struct timespec zero = {0, 0}, timeout = {5, 0};
    (void)tc;
    ATF_REQUIRE(q >= 0 && issued(service) == 0);
    ready(watch, DOOR_NO_SENDERS_WAITING);
    status(watch, DOOR_NO_SENDERS_WAITING, 1, 0);
    EV_SET(&ev, watch, EVFILT_READ, EV_ADD, 0, 0, NULL);
    ATF_REQUIRE(kevent(q, &ev, 1, NULL, 0, NULL) == 0);
    ATF_REQUIRE(kevent(q, NULL, 0, &ev, 1, &zero) == 0);
    a = exported(service, 0);
    ATF_REQUIRE_EQ(issued(service), 1);
    ready(watch, DOOR_NO_SENDERS_WAITING);
    close(a);
    ready(watch, DOOR_NO_SENDERS_FIRED);
    door_no_senders_sync_status_t s = status(watch, DOOR_NO_SENDERS_FIRED, 1, 1);
    ATF_REQUIRE(s.dnss_event_issued == 1 && s.dnss_status.dns_generation == 1);
    ATF_REQUIRE(kevent(q, NULL, 0, &ev, 1, &timeout) == 1 && ev.data == 1 && !(ev.flags & EV_EOF));
    close(watch); close(q); close_service(service);
}

ATF_TC_WITHOUT_HEAD(skipped_epochs_and_reopen);
ATF_TC_BODY(skipped_epochs_and_reopen, tc)
{
    int service = endpoint(), watch = observe(service, 3);
    (void)tc;
    for (unsigned i = 1; i <= 4; i++) {
        int a = exported(service, 0);
        close(a);
        status(watch, i < 3 ? DOOR_NO_SENDERS_WAITING : DOOR_NO_SENDERS_FIRED, 3, i);
        ready(watch, i < 3 ? DOOR_NO_SENDERS_WAITING : DOOR_NO_SENDERS_FIRED);
    }
    door_no_senders_sync_status_t s = status(watch, DOOR_NO_SENDERS_FIRED, 3, 4);
    ATF_REQUIRE(s.dnss_event_issued == 3 && s.dnss_status.dns_generation == 3);
    int a = exported(service, 0), next = observe(service, 5);
    status(next, DOOR_NO_SENDERS_WAITING, 5, 5); /* Prior zero is not replayed while reopened. */
    close(a);
    ATF_REQUIRE_EQ(status(next, DOOR_NO_SENDERS_FIRED, 5, 5).dnss_event_issued, 5);
    close(next); close(watch); close_service(service);
}

ATF_TC_WITHOUT_HEAD(initial_zero_and_legacy_status);
ATF_TC_BODY(initial_zero_and_legacy_status, tc)
{
    int service = endpoint(), zero = observe(service, 0), old = door_no_senders_watch(service);
    int future = observe(service, 1);
    (void)tc;
    ATF_REQUIRE(old >= 0);
    status(zero, DOOR_NO_SENDERS_FIRED, 0, 0);
    status(old, DOOR_NO_SENDERS_FIRED, 0, 0);
    status(future, DOOR_NO_SENDERS_WAITING, 1, 0);
    int a = exported(service, 0); close(a);
    ATF_REQUIRE_EQ(status(old, DOOR_NO_SENDERS_FIRED, 0, 1).dnss_event_issued, 0);
    ATF_REQUIRE_EQ(status(future, DOOR_NO_SENDERS_FIRED, 1, 1).dnss_event_issued, 1);
    int late = observe(service, 1);
    status(late, DOOR_NO_SENDERS_FIRED, 1, 1);
    close(late); close(zero); close(old); close(future); close_service(service);
}

ATF_TC_WITHOUT_HEAD(alias_fork_and_scm_do_not_issue);
ATF_TC_BODY(alias_fork_and_scm_do_not_issue, tc)
{
    int service = endpoint(), watch = observe(service, 1), a = exported(service, 0), alias = dup(a), sockets[2];
    (void)tc;
    ATF_REQUIRE(alias >= 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    pid_t child = fork(); ATF_REQUIRE(child >= 0);
    if (child == 0) _exit(0);
    wait_child(child);
    ATF_REQUIRE_EQ(issued(service), 1);
    send_fd(sockets[0], a); close(a); close(alias);
    ATF_REQUIRE_EQ(issued(service), 1);
    status(watch, DOOR_NO_SENDERS_WAITING, 1, 1);
    a = recv_fd(sockets[1]); close(a);
    ready(watch, DOOR_NO_SENDERS_FIRED);
    ATF_REQUIRE_EQ(status(watch, DOOR_NO_SENDERS_FIRED, 1, 1).dnss_event_issued, 1);
    close(watch); close(sockets[0]); close(sockets[1]); close_service(service);
}

ATF_TC_WITHOUT_HEAD(named_connect_issues);
ATF_TC_BODY(named_connect_issues, tc)
{
    int service = endpoint(), watch = observe(service, 1), a;
    char name[96];
    (void)tc;
    snprintf(name, sizeof(name), "no.senders.sync.%ld", (long)getpid());
    ATF_REQUIRE(door_named_register(service, name, 0) == 0);
    ATF_REQUIRE_EQ(issued(service), 0);
    a = door_named_connect(name, 0, NULL); ATF_REQUIRE(a >= 0);
    ATF_REQUIRE_EQ(issued(service), 1);
    close(a); ready(watch, DOOR_NO_SENDERS_FIRED);
    status(watch, DOOR_NO_SENDERS_FIRED, 1, 1);
    ATF_REQUIRE(door_named_unregister(service, name, 0) == 0);
    close(watch); close_service(service);
}

ATF_TC_WITHOUT_HEAD(pathname_open_issues);
ATF_TC_BODY(pathname_open_issues, tc)
{
    (void)tc;
    if (geteuid() != 0) atf_tc_skip("namefs attach needs root");
    char path[] = "/tmp/door-sync.XXXXXX";
    int file = mkstemp(path), service = endpoint(), watch = observe(service, 1), a;
    ATF_REQUIRE(file >= 0); close(file);
    ATF_REQUIRE(fattach(service, path) == 0);
    ATF_REQUIRE_EQ(issued(service), 0);
    a = open(path, O_RDWR); ATF_REQUIRE(a >= 0);
    ATF_REQUIRE_EQ(issued(service), 1);
    close(a); ready(watch, DOOR_NO_SENDERS_FIRED);
    status(watch, DOOR_NO_SENDERS_FIRED, 1, 1);
    ATF_REQUIRE(fdetach(path) == 0 && unlink(path) == 0);
    close(watch); close_service(service);
}

ATF_TC_WITHOUT_HEAD(claim_preserves_issuance);
ATF_TC_BODY(claim_preserves_issuance, tc)
{
    int service = endpoint(), a = exported(service, 0), watch = observe(service, 2);
    int offer = door_receive_offer(service), sockets[2], b, other;
    (void)tc;
    ATF_REQUIRE(offer >= 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    pid_t child = fork(); ATF_REQUIRE(child >= 0);
    if (child == 0) {
        close(sockets[0]); close(a);
        int receiver = door_receive_claim(offer);
        ATF_REQUIRE(receiver >= 0 && issued(receiver) == 1);
        b = exported(receiver, 0);
        ATF_REQUIRE_EQ(issued(receiver), 2);
        other = observe(receiver, 2);
        send_fd(sockets[1], b); send_fd(sockets[1], other);
        close(b); close(other); byte_recv(sockets[1]); _exit(0);
    }
    close(sockets[1]); b = recv_fd(sockets[0]); other = recv_fd(sockets[0]);
    uint64_t untouched = 123;
    ATF_REQUIRE_ERRNO(EPERM, door_client_issuance(service, &untouched) == -1);
    ATF_REQUIRE_EQ(untouched, 123);
    status(watch, DOOR_NO_SENDERS_WAITING, 2, 2);
    close(a); close(b); ready(watch, DOOR_NO_SENDERS_FIRED);
    status(other, DOOR_NO_SENDERS_FIRED, 2, 2);
    byte_send(sockets[0]); wait_child(child);
    ready(watch, DOOR_NO_SENDERS_FIRED);
    close(watch); close(other); close(offer); close(sockets[0]); close(service);
}

ATF_TC_WITHOUT_HEAD(transferred_future_watch);
ATF_TC_BODY(transferred_future_watch, tc)
{
    int service = endpoint(), watch = observe(service, 1), sockets[2], a;
    (void)tc;
    ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    pid_t child = fork(); ATF_REQUIRE(child >= 0);
    if (child == 0) {
        close(sockets[0]); close(watch); close(service);
        watch = recv_fd(sockets[1]);
        status(watch, DOOR_NO_SENDERS_WAITING, 1, 0);
        byte_send(sockets[1]); ready(watch, DOOR_NO_SENDERS_FIRED);
        status(watch, DOOR_NO_SENDERS_FIRED, 1, 1); _exit(0);
    }
    close(sockets[1]); send_fd(sockets[0], watch); byte_recv(sockets[0]);
    close(watch); a = exported(service, 0); close(a); wait_child(child);
    close(sockets[0]); close_service(service);
}

ATF_TC_WITHOUT_HEAD(authority_and_unchanged_outputs);
ATF_TC_BODY(authority_and_unchanged_outputs, tc)
{
    int service = endpoint(), limited = dup(service), watch = observe(service, 1);
    cap_rights_t rights;
    uint64_t n = 123;
    door_no_senders_sync_status_t s = { .dnss_issued = 456 };
    (void)tc;
    ATF_REQUIRE(limited >= 0);
    cap_rights_init(&rights, CAP_EVENT);
    ATF_REQUIRE(cap_rights_limit(limited, &rights) == 0);
    ATF_REQUIRE_ERRNO(ENOTCAPABLE, door_client_issuance(limited, &n) == -1);
    ATF_REQUIRE_ERRNO(ENOTCAPABLE, door_no_senders_watch_sync(limited, 1) == -1);
    ATF_REQUIRE_EQ(n, 123); close(limited);
    limited = dup(service); ATF_REQUIRE(limited >= 0);
    cap_rights_init(&rights, CAP_DOOR_ADMIN);
    ATF_REQUIRE(cap_rights_limit(limited, &rights) == 0);
    ATF_REQUIRE(door_client_issuance(limited, &n) == 0 && n == 0);
    ATF_REQUIRE_ERRNO(ENOTCAPABLE, door_no_senders_watch_sync(limited, 1) == -1);
    close(limited);
    cap_rights_init(&rights, CAP_EVENT);
    ATF_REQUIRE(cap_rights_limit(watch, &rights) == 0);
    status(watch, DOOR_NO_SENDERS_WAITING, 1, 0);
    limited = dup(watch); ATF_REQUIRE(limited >= 0);
    cap_rights_init(&rights); /* No rights; status must fail without writing output. */
    ATF_REQUIRE(cap_rights_limit(limited, &rights) == 0);
    ATF_REQUIRE_ERRNO(ENOTCAPABLE, door_no_senders_status_sync(limited, &s) == -1);
    ATF_REQUIRE_EQ(s.dnss_issued, 456);
    ATF_REQUIRE_ERRNO(EINVAL, door_client_issuance(service, NULL) == -1);
    ATF_REQUIRE_ERRNO(EINVAL, door_no_senders_status_sync(watch, NULL) == -1);
    ATF_REQUIRE_ERRNO(EINVAL, door_no_senders_watch_sync(-1, 1) == -1);
    close(limited); close(watch); close_service(service);
}

ATF_TC_WITHOUT_HEAD(failure_does_not_issue);
ATF_TC_BODY(failure_does_not_issue, tc)
{
    int service = endpoint(), watch = observe(service, 1), result, error;
    struct rlimit old, limit;
    (void)tc;
    ATF_REQUIRE(getrlimit(RLIMIT_NOFILE, &old) == 0);
    limit = old; limit.rlim_cur = 0;
    ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &limit) == 0);
    result = door_client_export(service, 0); error = errno;
    ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &old) == 0);
    ATF_REQUIRE(result == -1 && error == EMFILE && issued(service) == 0);
    ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &limit) == 0);
    result = door_no_senders_watch_sync(service, 1); error = errno;
    ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &old) == 0);
    ATF_REQUIRE(result == -1 && error == EMFILE && issued(service) == 0);
    status(watch, DOOR_NO_SENDERS_WAITING, 1, 0);
    pid_t child = fork(); ATF_REQUIRE(child >= 0);
    if (child == 0) {
        ATF_REQUIRE_ERRNO(EPERM, door_client_export(service, 0) == -1);
        ATF_REQUIRE_ERRNO(EPERM, door_no_senders_watch_sync(service, 1) == -1);
        _exit(0);
    }
    wait_child(child);
    ATF_REQUIRE_EQ(issued(service), 0);
    int a = exported(service, 0); close(a);
    ready(watch, DOOR_NO_SENDERS_FIRED); close(watch); close_service(service);
}

ATF_TC_WITHOUT_HEAD(raw_validation_and_copyout);
ATF_TC_BODY(raw_validation_and_copyout, tc)
{
    int service = endpoint(), watch;
    struct door_ioc_no_senders_sync arg;
    size_t page = (size_t)getpagesize();
    struct door_ioc_no_senders_sync *mapped = mmap(NULL, page, PROT_READ | PROT_WRITE,
        MAP_ANON | MAP_PRIVATE, -1, 0);
    (void)tc;
    ATF_REQUIRE(mapped != MAP_FAILED);
    ATF_REQUIRE_ERRNO(EFAULT, raw_op(DOOR_SC_NO_SENDERS_SYNC, service, 1, 0, 0, 0) == -1);
    for (int i = 0; i < 10; i++) {
        arg = (struct door_ioc_no_senders_sync){ .dins_version = DOOR_ABI_VERSION };
        if (i == 0) arg.dins_version++;
        if (i == 1) arg.dins_flags = 3;
        if (i == 2) arg.dins_sync = 1;
        if (i == 3) arg.dins_state = 1;
        if (i == 4) arg.dins_error = 1;
        if (i == 5) arg.dins_generation = 1;
        if (i == 6) arg.dins_issued = 1;
        if (i == 7) arg.dins_event_issued = 1;
        if (i == 8) arg.dins_clients = 1;
        if (i == 9) arg.dins_reserved = 1;
        ATF_REQUIRE_ERRNO(EINVAL, raw_op(DOOR_SC_NO_SENDERS_SYNC, service,
            (long)(uintptr_t)&arg, 0, 0, 0) == -1);
    }
    *mapped = (struct door_ioc_no_senders_sync){ .dins_version = DOOR_ABI_VERSION,
        .dins_flags = DOOR_NO_SENDERS_SYNC_CREATE, .dins_sync = UINT64_C(0x100000000) };
    ATF_REQUIRE(mprotect(mapped, page, PROT_READ) == 0);
    watch = (int)raw_op(DOOR_SC_NO_SENDERS_SYNC, service, (long)(uintptr_t)mapped, 0, 0, 0);
    ATF_REQUIRE(watch >= 0);
    status(watch, DOOR_NO_SENDERS_WAITING, UINT64_C(0x100000000), 0);
    for (int i = 0; i < 2; i++) {
        ATF_REQUIRE(mprotect(mapped, page, PROT_READ | PROT_WRITE) == 0);
        *mapped = (struct door_ioc_no_senders_sync){ .dins_version = DOOR_ABI_VERSION,
            .dins_flags = i == 0 ? DOOR_NO_SENDERS_SYNC_ISSUANCE : 0 };
        ATF_REQUIRE(mprotect(mapped, page, PROT_READ) == 0);
        ATF_REQUIRE_ERRNO(EFAULT, raw_op(DOOR_SC_NO_SENDERS_SYNC, i == 0 ? service : watch,
            (long)(uintptr_t)mapped, 0, 0, 0) == -1);
    }
    ATF_REQUIRE_EQ(issued(service), 0);
    close(watch); ATF_REQUIRE(munmap(mapped, page) == 0); close_service(service);
}

ATF_TC_WITHOUT_HEAD(death_before_threshold);
ATF_TC_BODY(death_before_threshold, tc)
{
    int service = endpoint(), waiting = observe(service, 2), fired = observe(service, 1);
    (void)tc;
    int a = exported(service, 0); close(a);
    status(waiting, DOOR_NO_SENDERS_WAITING, 2, 1);
    status(fired, DOOR_NO_SENDERS_FIRED, 1, 1);
    ATF_REQUIRE(door_revoke(service) == 0);
    ready(waiting, DOOR_NO_SENDERS_DEAD); ready(fired, DOOR_NO_SENDERS_FIRED);
    status(waiting, DOOR_NO_SENDERS_DEAD, 2, 1);
    status(fired, DOOR_NO_SENDERS_FIRED, 1, 1);
    int late = observe(service, 0);
    status(late, DOOR_NO_SENDERS_DEAD, 0, 1);
    ATF_REQUIRE_EQ(issued(service), 1);
    close(late); close(waiting); close(fired); close(service);
}

struct race { int service, result; };
static void *
issue_and_close(void *cookie)
{
    struct race *r = cookie;
    int a = door_client_export(r->service, 0);
    r->result = a < 0 ? -1 : close(a);
    return (NULL);
}
ATF_TC_WITHOUT_HEAD(register_issue_close_race);
ATF_TC_BODY(register_issue_close_race, tc)
{
    (void)tc;
    for (int i = 0; i < 64; i++) {
        int service = endpoint(), watch;
        struct race r = { .service = service, .result = -1 };
        pthread_t thread;
        ATF_REQUIRE(pthread_create(&thread, NULL, issue_and_close, &r) == 0);
        watch = observe(service, 1);
        ATF_REQUIRE(pthread_join(thread, NULL) == 0 && r.result == 0);
        ready(watch, DOOR_NO_SENDERS_FIRED);
        door_no_senders_sync_status_t s = status(watch, DOOR_NO_SENDERS_FIRED, 1, 1);
        ATF_REQUIRE(s.dnss_event_issued == 1 && s.dnss_status.dns_generation == 1);
        close(watch); close_service(service);
    }
}

ATF_TP_ADD_TCS(tp)
{
    ATF_TP_ADD_TC(tp, register_before_first_client);
    ATF_TP_ADD_TC(tp, skipped_epochs_and_reopen);
    ATF_TP_ADD_TC(tp, initial_zero_and_legacy_status);
    ATF_TP_ADD_TC(tp, alias_fork_and_scm_do_not_issue);
    ATF_TP_ADD_TC(tp, named_connect_issues);
    ATF_TP_ADD_TC(tp, pathname_open_issues);
    ATF_TP_ADD_TC(tp, claim_preserves_issuance);
    ATF_TP_ADD_TC(tp, transferred_future_watch);
    ATF_TP_ADD_TC(tp, authority_and_unchanged_outputs);
    ATF_TP_ADD_TC(tp, failure_does_not_issue);
    ATF_TP_ADD_TC(tp, raw_validation_and_copyout);
    ATF_TP_ADD_TC(tp, death_before_threshold);
    ATF_TP_ADD_TC(tp, register_issue_close_race);
    return (atf_no_error());
}
