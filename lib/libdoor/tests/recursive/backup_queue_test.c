/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include "door_raw.h"
#include <sys/capsicum.h>
#include <sys/resource.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct peer { pid_t pid; int socket, observer; bool callback; };
struct report { int error; };
static void echo(void *cookie, char *data, size_t size, door_desc_t *fds, uint_t count)
{
    (void)cookie; (void)data; (void)size; (void)fds; (void)count;
    char reply[] = "ok";
    (void)door_return(reply, 2, NULL, 0);
}
static void ready(int fd)
{
    struct pollfd p = { .fd = fd, .events = POLLIN };
    ATF_REQUIRE_MSG(poll(&p, 1, 10000) == 1 && (p.revents & POLLIN),
        "fd=%d revents=%x errno=%d", fd, p.revents, errno);
}
static bool send_report(int socket, int observer, int error)
{
    struct report report = { .error = error };
    struct iovec io = { .iov_base = &report, .iov_len = sizeof(report) };
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } control;
    memset(&control, 0, sizeof(control));
    struct msghdr message = { .msg_iov = &io, .msg_iovlen = 1 };
    if (observer >= 0) {
        message.msg_control = control.bytes;
        message.msg_controllen = sizeof(control);
        struct cmsghdr *c = CMSG_FIRSTHDR(&message);
        c->cmsg_level = SOL_SOCKET; c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(c), &observer, sizeof(observer));
    }
    return sendmsg(socket, &message, 0) == (ssize_t)sizeof(report);
}
static int receive_report(int socket, bool observer)
{
    ready(socket);
    struct report report;
    struct iovec io = { .iov_base = &report, .iov_len = sizeof(report) };
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } control;
    memset(&control, 0, sizeof(control));
    struct msghdr message = { .msg_iov = &io, .msg_iovlen = 1,
        .msg_control = control.bytes, .msg_controllen = sizeof(control) };
    ATF_REQUIRE(recvmsg(socket, &message, 0) == (ssize_t)sizeof(report));
    ATF_REQUIRE_MSG(report.error == 0, "child errno=%d", report.error);
    ATF_REQUIRE(!(message.msg_flags & MSG_CTRUNC));
    if (!observer) return -1;
    struct cmsghdr *c = CMSG_FIRSTHDR(&message);
    ATF_REQUIRE(c != NULL && c->cmsg_level == SOL_SOCKET &&
        c->cmsg_type == SCM_RIGHTS && c->cmsg_len == CMSG_LEN(sizeof(int)));
    int fd; memcpy(&fd, CMSG_DATA(c), sizeof(fd)); return fd;
}
static struct peer spawn(int target, bool callback, bool observe)
{
    alarm(40);
    int sockets[2]; ATF_REQUIRE(socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sockets) == 0);
    pid_t pid = fork(); ATF_REQUIRE(pid >= 0);
    if (pid == 0) {
        close(sockets[0]);
        int source = callback ? door_create(echo, NULL, 0) :
            door_receive_create_desc(DOOR_ALLOW_FORWARD);
        int observer = -1, error = source < 0 ? errno : 0;
        if (!error) {
            observer = callback ? door_callback_backup_queue_create(source, target, 0xfedcba9876543210ULL) :
                door_receive_backup_queue_create(source, target, 0xfedcba9876543210ULL);
            if (observer < 0) error = errno;
        }
        if (!error && !callback) {
            int once = door_send_once_create(source, 0);
            if (once < 0 || door_send_once_send(once, "p", 1) != 0) error = errno;
            if (once >= 0) close(once);
        }
        if (!send_report(sockets[1], observe && !error ? observer : -1, error)) _exit(2);
        if (error) _exit(3);
        close(observer); /* The prepared notification must retain the token. */
        for (;;) {
            char command; if (read(sockets[1], &command, 1) != 1) _exit(4);
            if (command == 'x') _exit(0);
            if (command == 'r') {
                int rc = door_revoke(source), e = rc == 0 ? 0 : errno;
                if (!send_report(sockets[1], -1, e)) _exit(5);
            }
        }
    }
    close(sockets[1]);
    struct peer p = { .pid = pid, .socket = sockets[0], .callback = callback };
    p.observer = receive_report(p.socket, observe); return p;
}
static void leave(struct peer *p, bool killed)
{
    if (killed) ATF_REQUIRE(kill(p->pid, SIGKILL) == 0);
    else { char command = 'x'; ATF_REQUIRE(write(p->socket, &command, 1) == 1); }
    int status; ATF_REQUIRE(waitpid(p->pid, &status, 0) == p->pid);
    ATF_REQUIRE(killed ? (WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL) :
        (WIFEXITED(status) && WEXITSTATUS(status) == 0));
}
static void finish(struct peer *p)
{ if (p->observer >= 0) close(p->observer); close(p->socket); }
static void stop(int fd)
{ ATF_REQUIRE(door_revoke(fd) == 0); close(fd); }
static void empty(int fd)
{
    char data[64]; door_received_t request; door_desc_t out; uint_t count;
    ATF_REQUIRE_ERRNO(EAGAIN, door_receive_desc(fd, data, sizeof(data), &request,
        &out, 1, &count, DOOR_RECEIVE_NONBLOCK) == -1);
}
static void check_source(int owned, bool callback)
{
    ATF_REQUIRE(fcntl(owned, F_GETFD) & FD_CLOEXEC);
    door_info_t info; ATF_REQUIRE(door_info(owned, &info) == 0 && info.di_target == getpid());
    if (callback) {
        ATF_REQUIRE(door_callback_attach(owned, echo, NULL) == 0);
        char query[] = "q", reply[8];
        door_arg_t arg = { .data_ptr = query, .data_size = 1, .rbuf = reply, .rsize = sizeof(reply) };
        ATF_REQUIRE(door_call(owned, &arg) == 0 && arg.data_size == 2 && !memcmp(arg.data_ptr, "ok", 2));
    } else {
        char data; door_received_t request;
        ATF_REQUIRE(door_receive(owned, &data, 1, &request, DOOR_RECEIVE_NONBLOCK) == 0 &&
            data == 'p' && request.dr_reply_fd == -1);
    }
}
static void raw_fault(int fd, unsigned mode)
{
    door_backup_message_t message; struct door_kdesc out;
    struct door_ioc_receive_desc a = { .dird_receive = { .direc_version = DOOR_ABI_VERSION,
        .direc_flags = DOOR_RECEIVE_NONBLOCK | DOOR_RECEIVE_CLAIM_RIGHTS,
        .direc_ptr = mode == 0 ? 1 : (uintptr_t)&message, .direc_capacity = sizeof(message) },
        .dird_desc_ptr = mode == 1 ? 1 : (uintptr_t)&out, .dird_capacity = 1 };
    size_t page = (size_t)getpagesize();
    void *record = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    ATF_REQUIRE(record != MAP_FAILED); memcpy(record, &a, sizeof(a));
    if (mode == 2) ATF_REQUIRE(mprotect(record, page, PROT_READ) == 0);
    int slot = fcntl(fd, F_DUPFD_CLOEXEC, 0); ATF_REQUIRE(slot >= 0); close(slot);
    ATF_REQUIRE_ERRNO(EFAULT, raw_op(DOOR_SC_RECEIVE_DESC, fd, (long)(uintptr_t)record, 0, 0, 0) == -1);
    int after = fcntl(fd, F_DUPFD_CLOEXEC, 0); ATF_REQUIRE(after == slot); close(after);
    ATF_REQUIRE(munmap(record, page) == 0);
}
static void delivery(unsigned mode)
{
    bool callback = mode == 5 || mode == 6, observe = mode != 4 && mode != 6;
    int target = door_receive_create_desc(0); ATF_REQUIRE(target >= 0);
    struct peer p = spawn(target, callback, observe);
    if (mode == 12) empty(target); /* WAITING does not publish a message. */
    int set = -1;
    if (mode == 3) { set = door_receive_set_create(0); ATF_REQUIRE(set >= 0 && door_receive_set_add(set, target, 101) == 0); }
    unsigned filled = 0;
    if (mode == 13) {
        for (;;) {
            int once = door_send_once_create(target, 0); ATF_REQUIRE(once >= 0);
            int rc = door_send_once_send(once, "f", 1), error = errno; close(once);
            if (rc != 0) { ATF_REQUIRE(error == EAGAIN); break; }
            ATF_REQUIRE(++filled < 100000);
        }
        ATF_REQUIRE(filled != 0);
    }
    leave(&p, mode == 7); ready(target);
    while (filled) {
        char byte; door_received_t request; door_desc_t out; uint_t count;
        ATF_REQUIRE(door_receive_desc(target, &byte, 1, &request, &out, 1, &count, 0) == 0 &&
            byte == 'f' && count == 0 && request.dr_reply_fd == -1); filled--;
    }
    door_backup_message_t message; door_received_t request; door_desc_t out; uint_t count;
    if (mode == 8) {
        ATF_REQUIRE_ERRNO(EMSGSIZE, door_receive_desc(target, &message, sizeof(message), &request,
            NULL, 0, &count, DOOR_RECEIVE_NONBLOCK | DOOR_RECEIVE_CLAIM_RIGHTS) == -1);
        ATF_REQUIRE(count == 1 && request.dr_size == sizeof(message));
    }
    if (mode >= 9 && mode <= 11) raw_fault(target, mode - 9);
    unsigned flags = DOOR_RECEIVE_NONBLOCK | (mode == 0 || callback ? 0 : DOOR_RECEIVE_CLAIM_RIGHTS);
    int rc;
    door_receive_trailer_t trailer;
    if (mode == 2) {
        door_receive_selection_t selection = {0};
        rc = door_receive_set_desc(&target, 1, &message, sizeof(message), &request, &out, 1, &count, &selection, flags);
        ATF_REQUIRE(rc == 0 && selection.drs_index == 0);
    } else if (mode == 3) {
        door_receive_set_source_t source;
        rc = door_receive_set_wait_desc(set, &message, sizeof(message), &request, &out, 1, &count, &source, flags);
        ATF_REQUIRE(rc == 0 && source.drss_cookie == 101);
    } else if (mode == 14) {
        rc = door_receive_desc_trailer(target, &message, sizeof(message), &request, &out, 1, &count, &trailer, flags);
        ATF_REQUIRE(rc == 0 && trailer.drt_fd_count == 1);
    } else rc = door_receive_desc(target, &message, sizeof(message), &request, &out, 1, &count, flags);
    ATF_REQUIRE_MSG(rc == 0, "receive errno=%d", errno);
    ATF_REQUIRE(count == 1 && request.dr_reply_fd == -1 && request.dr_size == sizeof(message));
    ATF_REQUIRE(request.dr_cred.dc_pid == p.pid && message.dbm_version == DOOR_BACKUP_MESSAGE_VERSION &&
        message.dbm_cookie == 0xfedcba9876543210ULL && message.dbm_epoch > 0 &&
        message.dbm_flags == (callback ? DOOR_BACKUP_MESSAGE_CALLBACK : 0));
    int owned = out.d_descriptor;
    if (mode == 0 || callback) {
        owned = callback ? door_callback_backup_claim(out.d_descriptor) : door_receive_backup_claim(out.d_descriptor);
        ATF_REQUIRE(owned >= 0); close(out.d_descriptor);
    }
    door_info_t info; ATF_REQUIRE(door_info(owned, &info) == 0 && info.di_uniquifier == message.dbm_endpoint);
    check_source(owned, callback);
    if (p.observer >= 0) {
        door_receive_backup_status_t status; ATF_REQUIRE(door_receive_backup_query(p.observer, &status) == 0 &&
            status.drb_state == DOOR_RECEIVE_BACKUP_CLAIMED);
        ATF_REQUIRE_ERRNO(EALREADY, door_receive_backup_queue_cancel(p.observer) == -1);
    }
    empty(target); stop(owned); if (set >= 0) close(set); finish(&p); stop(target);
}
static void cancellation(unsigned mode)
{
    int target = door_receive_create_desc(0); ATF_REQUIRE(target >= 0);
    struct peer p = spawn(target, false, true);
    if (mode == 0) ATF_REQUIRE(door_receive_backup_queue_cancel(p.observer) == 0);
    if (mode == 1) { char command = 'r'; ATF_REQUIRE(write(p.socket, &command, 1) == 1); (void)receive_report(p.socket, false); }
    if (mode == 2) ATF_REQUIRE(door_revoke(target) == 0);
    leave(&p, false);
    if (mode == 1) {
        door_receive_backup_status_t status; ATF_REQUIRE(door_receive_backup_query(p.observer, &status) == 0 && status.drb_state == DOOR_RECEIVE_BACKUP_DEAD);
    } else {
        int owned = door_receive_backup_claim(p.observer); ATF_REQUIRE(owned >= 0); check_source(owned, false); stop(owned);
    }
    if (mode != 2) empty(target);
    finish(&p); if (mode == 2) close(target); else stop(target);
}
static void rejected(unsigned mode)
{
    alarm(40);
    int source = door_receive_create_desc(0), target = door_receive_create_desc(0);
    ATF_REQUIRE(source >= 0 && target >= 0);
    int expected = EINVAL, alternate = -1, held = -1;
    if (mode == 0) alternate = open("/dev/null", O_RDONLY);
    if (mode == 1) { stop(target); target = door_receive_create(0); ATF_REQUIRE(target >= 0); expected = ENOTSUP; }
    if (mode == 2) { stop(target); target = door_create(echo, NULL, 0); ATF_REQUIRE(target >= 0); expected = EOPNOTSUPP; }
    if (mode == 3) { ATF_REQUIRE(door_revoke(target) == 0); expected = EBADF; }
    if (mode == 4) expected = ELOOP;
    if (mode == 5) { ATF_REQUIRE(door_setparam(target, DOOR_PARAM_DATA_MAX, 1) == 0); expected = ENOBUFS; }
    if (mode == 6) { ATF_REQUIRE(door_setparam(target, DOOR_PARAM_DESC_MAX, 0) == 0); expected = ENFILE; }
    if (mode == 7) { cap_rights_t rights; cap_rights_init(&rights, CAP_EVENT, CAP_FSTAT); alternate = dup(target); ATF_REQUIRE(alternate >= 0 && cap_rights_limit(alternate, &rights) == 0); expected = ENOTCAPABLE; }
    if (mode == 8) { cap_rights_t rights; cap_rights_init(&rights, CAP_EVENT, CAP_FSTAT); alternate = dup(source); ATF_REQUIRE(alternate >= 0 && cap_rights_limit(alternate, &rights) == 0); expected = ENOTCAPABLE; }
    if (mode == 9) { held = door_receive_backup_create(source); ATF_REQUIRE(held >= 0); expected = EBUSY; }
    if (mode == 10) {
        for (unsigned n = 0;; n++) {
            int once = door_send_once_create(target, 0); ATF_REQUIRE(once >= 0);
            int rc = door_send_once_send(once, "f", 1), error = errno; close(once);
            if (rc) { ATF_REQUIRE(error == EAGAIN); break; } ATF_REQUIRE(n < 100000);
        }
        expected = EAGAIN;
    }
    int result = door_receive_backup_queue_create(mode == 8 ? alternate : source,
        mode == 4 ? source : (mode == 0 || mode == 7 ? alternate : target), 99);
    int error = errno;
    ATF_REQUIRE_MSG(result == -1 && error == expected, "mode=%u result=%d errno=%d expected=%d", mode, result, error, expected);
    if (alternate >= 0) close(alternate);
    if (held >= 0) close(held);
    int backup = door_receive_backup_create(source); ATF_REQUIRE_MSG(backup >= 0, "failed registration leaked backup errno=%d", errno); close(backup);
    stop(source); if (mode == 3) close(target); else stop(target);
}
#define CASE(name, ...) ATF_TC_WITHOUT_HEAD(name); ATF_TC_BODY(name, tc) { (void)tc; __VA_ARGS__; }
CASE(explicit_claim, delivery(0))
CASE(automatic_claim, delivery(1))
CASE(vector_receive, delivery(2))
CASE(persistent_receive, delivery(3))
CASE(observer_close, delivery(4))
CASE(callback_source, delivery(5))
CASE(callback_observer_close, delivery(6))
CASE(owner_sigkill, delivery(7))
CASE(capacity_retry, delivery(8))
CASE(data_fault_retry, delivery(9))
CASE(descriptor_fault_retry, delivery(10))
CASE(record_fault_retry, delivery(11))
CASE(waiting_is_not_queued, delivery(12))
CASE(reserved_capacity, delivery(13))
CASE(receive_trailer, delivery(14))
CASE(cancel_waiting, cancellation(0))
CASE(source_revoke, cancellation(1))
CASE(supervisor_revoke, cancellation(2))
CASE(opaque_target, rejected(0))
CASE(data_only_target, rejected(1))
CASE(callback_target, rejected(2))
CASE(dead_target, rejected(3))
CASE(self_cycle, rejected(4))
CASE(data_limit, rejected(5))
CASE(descriptor_limit, rejected(6))
CASE(target_rights, rejected(7))
CASE(source_rights, rejected(8))
CASE(existing_backup, rejected(9))
CASE(full_queue, rejected(10))
CASE(raw_validation, {
    struct door_ioc_backup_queue a = { .dibq_version = DOOR_ABI_VERSION, .dibq_operation = DOOR_BACKUP_QUEUE_MANUAL, .dibq_source = 1, .dibq_target = 2 };
    for (unsigned mode = 0; mode < 5; mode++) { struct door_ioc_backup_queue b = a;
        if (mode == 0) b.dibq_version++;
        if (mode == 1) b.dibq_flags = 1;
        if (mode == 2) b.dibq_reserved = 1;
        if (mode == 3) b.dibq_source = -1;
        if (mode == 4) b.dibq_operation = 0;
        ATF_REQUIRE_ERRNO(EINVAL, raw_op(DOOR_SC_BACKUP_QUEUE, (long)(uintptr_t)&b, 0, 0, 0, 0) == -1);
    }
    ATF_REQUIRE_ERRNO(EFAULT, raw_op(DOOR_SC_BACKUP_QUEUE, 1, 0, 0, 0, 0) == -1);
})
CASE(cancel_types, {
    int source = door_receive_create_desc(0); ATF_REQUIRE(source >= 0);
    ATF_REQUIRE_ERRNO(EINVAL, door_receive_backup_queue_cancel(source) == -1);
    int backup = door_receive_backup_create(source); ATF_REQUIRE(backup >= 0);
    ATF_REQUIRE_ERRNO(EALREADY, door_receive_backup_queue_cancel(backup) == -1);
    close(backup); stop(source);
})
CASE(layout, {
    ATF_REQUIRE(sizeof(door_backup_message_t) == 32 && sizeof(struct door_ioc_backup_queue) == 32);
    ATF_REQUIRE(offsetof(door_backup_message_t, dbm_cookie) == 8 && offsetof(door_backup_message_t, dbm_epoch) == 24);
})
CASE(non_owner, {
    int source = door_receive_create_desc(0), target = door_receive_create_desc(0), sockets[2];
    ATF_REQUIRE(source >= 0 && target >= 0 && socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sockets) == 0);
    pid_t pid = fork(); ATF_REQUIRE(pid >= 0);
    if (pid == 0) { close(sockets[0]); int rc = door_receive_backup_queue_create(source, target, 0);
        int error = rc == -1 && errno == EPERM ? 0 : (errno ? errno : EINVAL);
        if (!send_report(sockets[1], -1, error)) _exit(2);
        _exit(error ? 3 : 0);
    }
    close(sockets[1]); (void)receive_report(sockets[0], false); int status;
    ATF_REQUIRE(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    close(sockets[0]); stop(source); stop(target);
})
CASE(supervisor_exit, {
    alarm(40); int sockets[2]; ATF_REQUIRE(socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sockets) == 0);
    pid_t pid = fork(); ATF_REQUIRE(pid >= 0);
    if (pid == 0) { close(sockets[0]); int target = door_receive_create_desc(0);
        if (!send_report(sockets[1], target, target < 0 ? errno : 0)) _exit(2);
        char command; if (read(sockets[1], &command, 1) != 1) _exit(3); _exit(0);
    }
    close(sockets[1]); int target = receive_report(sockets[0], true);
    int source = door_receive_create_desc(0); ATF_REQUIRE(source >= 0);
    int backup = door_receive_backup_queue_create(source, target, 0); ATF_REQUIRE(backup >= 0);
    char command = 'x'; ATF_REQUIRE(write(sockets[0], &command, 1) == 1); int status;
    ATF_REQUIRE(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    door_receive_backup_status_t state; ATF_REQUIRE(door_receive_backup_query(backup, &state) == 0 && state.drb_state == DOOR_RECEIVE_BACKUP_WAITING);
    door_info_t info; ATF_REQUIRE(door_info(source, &info) == 0 && info.di_target == getpid());
    stop(source); close(backup); close(target); close(sockets[0]);
})
CASE(cancel_rights, {
    int target = door_receive_create_desc(0); ATF_REQUIRE(target >= 0); struct peer p = spawn(target, false, true);
    int limited = dup(p.observer); ATF_REQUIRE(limited >= 0); cap_rights_t rights;
    cap_rights_init(&rights, CAP_EVENT, CAP_FSTAT); ATF_REQUIRE(cap_rights_limit(limited, &rights) == 0);
    ATF_REQUIRE_ERRNO(ENOTCAPABLE, door_receive_backup_queue_cancel(limited) == -1); close(limited);
    ATF_REQUIRE(door_receive_backup_queue_cancel(p.observer) == 0); leave(&p, false);
    int owned = door_receive_backup_claim(p.observer); ATF_REQUIRE(owned >= 0); check_source(owned, false);
    empty(target); stop(owned); finish(&p); stop(target);
})
CASE(cross_cycle, {
    int a = door_receive_create_desc(0), b = door_receive_create_desc(0); ATF_REQUIRE(a >= 0 && b >= 0);
    int backup = door_receive_backup_queue_create(a, b, 1); ATF_REQUIRE(backup >= 0);
    ATF_REQUIRE_ERRNO(ELOOP, door_receive_backup_queue_create(b, a, 2) == -1);
    int plain = door_receive_backup_create(b); ATF_REQUIRE(plain >= 0); close(plain);
    ATF_REQUIRE(door_receive_backup_queue_cancel(backup) == 0); stop(a); stop(b); close(backup);
})
CASE(fd_limit_cleanup, {
    int source = door_receive_create_desc(0), target = door_receive_create_desc(0); ATF_REQUIRE(source >= 0 && target >= 0);
    struct rlimit old; ATF_REQUIRE(getrlimit(RLIMIT_NOFILE, &old) == 0); struct rlimit small = old; small.rlim_cur = 64;
    ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &small) == 0); int fillers[128]; unsigned count = 0;
    while (count < 128) { int fd = open("/dev/null", O_RDONLY); if (fd < 0) break; fillers[count++] = fd; }
    int fill_error = errno, rc = door_receive_backup_queue_create(source, target, 0), error = errno;
    while (count) close(fillers[--count]);
    ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &old) == 0);
    ATF_REQUIRE(fill_error == EMFILE && rc == -1 && error == EMFILE);
    int backup = door_receive_backup_create(source); ATF_REQUIRE(backup >= 0); close(backup); stop(source); stop(target);
})
CASE(cancel_releases_reserved_slot, {
    alarm(40); int target = door_receive_create_desc(0); ATF_REQUIRE(target >= 0); struct peer p = spawn(target, false, true);
    unsigned filled = 0;
    for (;;) { int once = door_send_once_create(target, 0); ATF_REQUIRE(once >= 0);
        int rc = door_send_once_send(once, "f", 1), error = errno; close(once);
        if (rc) { ATF_REQUIRE(error == EAGAIN); break; } ATF_REQUIRE(++filled < 100000);
    }
    int watch = door_send_possible_watch(target, DOOR_SEND_POSSIBLE_REQUEST); ATF_REQUIRE(watch >= 0);
    struct pollfd pollfd = { .fd = watch, .events = POLLIN }; ATF_REQUIRE(poll(&pollfd, 1, 0) == 0);
    ATF_REQUIRE(door_receive_backup_queue_cancel(p.observer) == 0); ready(watch);
    int once = door_send_once_create(target, 0); ATF_REQUIRE(once >= 0 && door_send_once_send(once, "f", 1) == 0); close(once);
    leave(&p, false); int owned = door_receive_backup_claim(p.observer); ATF_REQUIRE(owned >= 0); check_source(owned, false);
    close(watch); stop(owned); finish(&p); stop(target);
})
ATF_TP_ADD_TCS(tp)
{
#define ADD(n) ATF_TP_ADD_TC(tp,n)
    ADD(explicit_claim); ADD(automatic_claim); ADD(vector_receive); ADD(persistent_receive);
    ADD(observer_close); ADD(callback_source); ADD(callback_observer_close); ADD(owner_sigkill);
    ADD(capacity_retry); ADD(data_fault_retry); ADD(descriptor_fault_retry); ADD(record_fault_retry);
    ADD(waiting_is_not_queued); ADD(reserved_capacity); ADD(receive_trailer); ADD(cancel_waiting);
    ADD(source_revoke); ADD(supervisor_revoke); ADD(opaque_target); ADD(data_only_target);
    ADD(callback_target); ADD(dead_target); ADD(self_cycle); ADD(data_limit); ADD(descriptor_limit);
    ADD(target_rights); ADD(source_rights); ADD(existing_backup); ADD(full_queue); ADD(raw_validation);
    ADD(cancel_types); ADD(layout);
    ADD(non_owner); ADD(supervisor_exit); ADD(cancel_rights); ADD(cross_cycle);
    ADD(fd_limit_cleanup); ADD(cancel_releases_reserved_slot);
#undef ADD
    return atf_no_error();
}
