/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include <sys/capsicum.h>
#include <sys/resource.h>
#include <sys/uio.h>
#include <fcntl.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int
snapshot(size_t size, uint_t flags)
{
    size_t page = (size_t)getpagesize(), rounded = ((size + page - 1) / page) * page;
    unsigned char *base = mmap(NULL, rounded + 2 * page, PROT_NONE,
        MAP_PRIVATE | MAP_ANON, -1, 0);
    ATF_REQUIRE(base != MAP_FAILED);
    unsigned char *source = base + page;
    ATF_REQUIRE(mmap(source, rounded, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0) == source);
    memset(source, 0x73, rounded);
    int fd = door_ool_create_flags(source, size, flags);
    ATF_REQUIRE_MSG(fd >= 0, "snapshot flags=%u errno=%d (%s)", flags, errno, strerror(errno));
    memset(source, 0x19, rounded);
    ATF_REQUIRE(munmap(base, rounded + 2 * page) == 0);
    return (fd);
}
static void bytes_equal(const void *address, size_t size, unsigned char value)
{
    const unsigned char *p = address;
    for (size_t i = 0; i < size; i++) ATF_REQUIRE(p[i] == value);
}
static void check_snapshot(int fd, size_t size, unsigned char value)
{
    door_ool_t view;
    ATF_REQUIRE(door_ool_map(fd, &view) == 0 && view.dol_size == size);
    bytes_equal(view.dol_addr, size, value);
    ATF_REQUIRE(door_ool_release(&view) == 0);
}
static void isolation(uint_t flags)
{
    size_t page = (size_t)getpagesize();
    size_t size = flags == DOOR_OOL_CREATE_REQUIRE_COW ? 8 * page : page + 37;
    int fd = snapshot(size, flags);
    door_ool_private_t a, b;
    door_ool_t read;
    ATF_REQUIRE(door_ool_map(fd, &read) == 0);
    ATF_REQUIRE(door_ool_map_private(fd, &a) == 0);
    ATF_REQUIRE(door_ool_map_private(fd, &b) == 0);
    ATF_REQUIRE(a.dop_size == size && b.dop_size == size);
    ATF_REQUIRE((fcntl(a.dop_fd, F_GETFD) & FD_CLOEXEC) != 0);
    memset(a.dop_addr, 0x29, size);
    bytes_equal(b.dop_addr, size, 0x73); bytes_equal(read.dol_addr, size, 0x73);
    memset(b.dop_addr, 0x39, size);
    bytes_equal(a.dop_addr, size, 0x29); bytes_equal(read.dol_addr, size, 0x73);
    /* A view's FD is still the immutable snapshot, never its private edits. */
    check_snapshot(a.dop_fd, size, 0x73);
    ATF_REQUIRE(pwrite(a.dop_fd, "x", 1, 0) == -1);
    ATF_REQUIRE(ftruncate(a.dop_fd, 0) == -1);
    close(fd);
    ATF_REQUIRE(door_ool_private_release(&a) == 0);
    ATF_REQUIRE(door_ool_private_release(&b) == 0);
    ATF_REQUIRE(door_ool_release(&read) == 0);
}
#define CASE(name, action) ATF_TC_WITHOUT_HEAD(name); \
ATF_TC_BODY(name, tc) { (void)tc; action; }
CASE(copy_snapshot_isolation, isolation(DOOR_OOL_CREATE_FORCE_COPY))
CASE(cow_snapshot_isolation, isolation(DOOR_OOL_CREATE_REQUIRE_COW))
ATF_TC_WITHOUT_HEAD(protection);
ATF_TC_BODY(protection, tc)
{
    (void)tc;
    size_t n = (size_t)getpagesize();
    int fd = snapshot(n, DOOR_OOL_CREATE_FORCE_COPY);
    door_ool_t read;
    door_ool_private_t write;
    ATF_REQUIRE(door_ool_map(fd, &read) == 0);
    ATF_REQUIRE(mprotect((void *)(uintptr_t)read.dol_addr, n, PROT_READ | PROT_WRITE) == -1 && errno == EACCES);
    void *raw_read = mmap(NULL, n, PROT_READ, MAP_PRIVATE, fd, 0);
    ATF_REQUIRE(raw_read != MAP_FAILED);
    ATF_REQUIRE(mprotect(raw_read, n, PROT_READ | PROT_WRITE) == -1 && errno == EACCES);
    ATF_REQUIRE(mmap(NULL, n, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) == MAP_FAILED);
    ATF_REQUIRE(mmap(NULL, n, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE, fd, 0) == MAP_FAILED);
    ATF_REQUIRE(door_ool_map_private(fd, &write) == 0);
    ATF_REQUIRE(mprotect(write.dop_addr, n, PROT_READ) == 0);
    ATF_REQUIRE(mprotect(write.dop_addr, n, PROT_READ | PROT_WRITE) == 0);
    ((unsigned char *)write.dop_addr)[0] = 0x29;
    ATF_REQUIRE(mprotect(write.dop_addr, n, PROT_READ | PROT_EXEC) == -1 && errno == EACCES);
    check_snapshot(fd, n, 0x73);
    ATF_REQUIRE(munmap(raw_read, n) == 0);
    ATF_REQUIRE(door_ool_release(&read) == 0);
    ATF_REQUIRE(door_ool_private_release(&write) == 0); close(fd);
}
ATF_TC_WITHOUT_HEAD(fork_isolation);
ATF_TC_BODY(fork_isolation, tc)
{
    (void)tc;
    size_t size = 8 * (size_t)getpagesize();
    int fd = snapshot(size, DOOR_OOL_CREATE_REQUIRE_COW), status;
    door_ool_private_t view;
    ATF_REQUIRE(door_ool_map_private(fd, &view) == 0);
    memset(view.dop_addr, 0x29, size);
    pid_t child = fork(); ATF_REQUIRE(child >= 0);
    if (child == 0) {
        bytes_equal(view.dop_addr, size, 0x29);
        memset(view.dop_addr, 0x39, size);
        check_snapshot(view.dop_fd, size, 0x73);
        ATF_REQUIRE(door_ool_private_release(&view) == 0);
        _exit(0);
    }
    ATF_REQUIRE(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    bytes_equal(view.dop_addr, size, 0x29); check_snapshot(fd, size, 0x73);
    ATF_REQUIRE(door_ool_private_release(&view) == 0); close(fd);
}
ATF_TC_WITHOUT_HEAD(mapping_outlives_all_fds);
ATF_TC_BODY(mapping_outlives_all_fds, tc)
{
    (void)tc;
    size_t size = 8 * (size_t)getpagesize();
    int fd = snapshot(size, DOOR_OOL_CREATE_FORCE_COPY);
    door_ool_private_t view;
    ATF_REQUIRE(door_ool_map_private(fd, &view) == 0);
    close(fd); close(view.dop_fd); /* Deliberately exercise the raw VM lifetime. */
    bytes_equal(view.dop_addr, size, 0x73);
    memset(view.dop_addr, 0x29, size); bytes_equal(view.dop_addr, size, 0x29);
    ATF_REQUIRE(munmap(view.dop_addr, size) == 0); /* FD already closed: no release(). */
}
ATF_TC_WITHOUT_HEAD(capsicum);
ATF_TC_BODY(capsicum, tc)
{
    (void)tc;
    size_t size = (size_t)getpagesize();
    int fd = snapshot(size, DOOR_OOL_CREATE_FORCE_COPY);
    int limited = fcntl(fd, F_DUPFD_CLOEXEC, 0); ATF_REQUIRE(limited >= 0);
    cap_rights_t rights;
    cap_rights_init(&rights, CAP_FSTAT, CAP_MMAP_R);
    ATF_REQUIRE(cap_rights_limit(limited, &rights) == 0);
    door_ool_t read;
    door_ool_private_t write;
    ATF_REQUIRE(door_ool_map(limited, &read) == 0);
    ATF_REQUIRE(door_ool_map_private(limited, &write) == -1);
    ATF_REQUIRE((errno == EACCES || errno == ENOTCAPABLE) && write.dop_fd == -1);
    ATF_REQUIRE(fcntl(limited, F_GETFD) >= 0);
    ATF_REQUIRE(door_ool_release(&read) == 0); close(limited);
    limited = fcntl(fd, F_DUPFD_CLOEXEC, 0); ATF_REQUIRE(limited >= 0);
    cap_rights_init(&rights, CAP_FSTAT, CAP_MMAP_W);
    ATF_REQUIRE(cap_rights_limit(limited, &rights) == 0);
    ATF_REQUIRE(mmap(NULL, size, PROT_WRITE, MAP_PRIVATE, limited, 0) == MAP_FAILED);
    close(limited);
    cap_rights_init(&rights, CAP_FSTAT, CAP_MMAP_RW);
    ATF_REQUIRE(cap_rights_limit(fd, &rights) == 0);
    ATF_REQUIRE(door_ool_map_private(fd, &write) == 0);
    memset(write.dop_addr, 0x29, size); check_snapshot(write.dop_fd, size, 0x73);
    ATF_REQUIRE(door_ool_private_release(&write) == 0); close(fd);
}
ATF_TC_WITHOUT_HEAD(empty_and_validation);
ATF_TC_BODY(empty_and_validation, tc)
{
    (void)tc;
    door_ool_private_t view;
    int fd = door_ool_create(NULL, 0); ATF_REQUIRE(fd >= 0);
    ATF_REQUIRE(door_ool_map_private(fd, &view) == 0 && view.dop_fd >= 0);
    ATF_REQUIRE(view.dop_addr == NULL && view.dop_size == 0); close(fd);
    ATF_REQUIRE(door_ool_private_release(&view) == 0);
    ATF_REQUIRE(view.dop_fd == -1 && view.dop_addr == NULL && view.dop_size == 0);
    ATF_REQUIRE(door_ool_private_release(&view) == -1 && errno == EINVAL);
    ATF_REQUIRE(door_ool_map_private(-1, &view) == -1 && view.dop_fd == -1);
    ATF_REQUIRE(door_ool_map_private(-1, NULL) == -1 && errno == EINVAL);
    ATF_REQUIRE(door_ool_private_release(NULL) == -1 && errno == EINVAL);
    fd = memfd_create("foreign-private", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    ATF_REQUIRE(fd >= 0 && ftruncate(fd, 4096) == 0);
    ATF_REQUIRE(fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL) == 0);
    ATF_REQUIRE(door_ool_map_private(fd, &view) == -1 && errno == EINVAL);
    ATF_REQUIRE(view.dop_fd == -1 && fcntl(fd, F_GETFD) >= 0); close(fd);
}
ATF_TC_WITHOUT_HEAD(fd_limit_cleanup);
ATF_TC_BODY(fd_limit_cleanup, tc)
{
    (void)tc;
    int fd = snapshot((size_t)getpagesize(), DOOR_OOL_CREATE_FORCE_COPY);
    struct rlimit original, limited;
    ATF_REQUIRE(getrlimit(RLIMIT_NOFILE, &original) == 0);
    limited = original; limited.rlim_cur = (rlim_t)fd + 1;
    ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &limited) == 0);
    door_ool_private_t view;
    int result = door_ool_map_private(fd, &view), saved = errno;
    ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &original) == 0);
    ATF_REQUIRE(result == -1 && saved == EMFILE && view.dop_fd == -1);
    ATF_REQUIRE(door_ool_map_private(fd, &view) == 0);
    ATF_REQUIRE(door_ool_private_release(&view) == 0); close(fd);
}
ATF_TC_WITHOUT_HEAD(subrange_and_padding);
ATF_TC_BODY(subrange_and_padding, tc)
{
    (void)tc;
    size_t page = (size_t)getpagesize(), size = page + 37;
    int fd = snapshot(size, DOOR_OOL_CREATE_FORCE_COPY);
    door_ool_private_t view;
    door_ool_t read;
    ATF_REQUIRE(door_ool_map_private(fd, &view) == 0 && door_ool_map(fd, &read) == 0);
    unsigned char *p = view.dop_addr;
    bytes_equal(p + size, page * 2 - size, 0);
    p[page * 2 - 1] = 0x39;
    ATF_REQUIRE(((const unsigned char *)read.dol_addr)[page * 2 - 1] == 0);
    ATF_REQUIRE(mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, (off_t)(page * 2)) == MAP_FAILED);
    ATF_REQUIRE(door_ool_private_release(&view) == 0 && door_ool_release(&read) == 0); close(fd);

    unsigned char *base = mmap(NULL, page * 10, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
    ATF_REQUIRE(base != MAP_FAILED);
    unsigned char *source = base + page;
    ATF_REQUIRE(mmap(source, page * 8, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0) == source);
    memset(source, 0x73, page * 8);
    fd = door_ool_create_flags(source + page, page * 3, DOOR_OOL_CREATE_REQUIRE_COW);
    ATF_REQUIRE(fd >= 0 && door_ool_map_private(fd, &view) == 0);
    memset(view.dop_addr, 0x29, page * 3);
    bytes_equal(source + page, page * 3, 0x73);
    memset(source + page, 0x19, page * 3);
    bytes_equal(view.dop_addr, page * 3, 0x29); check_snapshot(fd, page * 3, 0x73);
    ATF_REQUIRE(mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, (off_t)(page * 3)) == MAP_FAILED);
    ATF_REQUIRE(munmap(base, page * 10) == 0);
    ATF_REQUIRE(door_ool_private_release(&view) == 0); close(fd);
}
ATF_TC_WITHOUT_HEAD(publish_edits);
ATF_TC_BODY(publish_edits, tc)
{
    (void)tc;
    size_t size = 8 * (size_t)getpagesize();
    int fd = snapshot(size, DOOR_OOL_CREATE_REQUIRE_COW);
    door_ool_private_t view;
    ATF_REQUIRE(door_ool_map_private(fd, &view) == 0);
    memset(view.dop_addr, 0x29, size);
    int changed = door_ool_create_flags(view.dop_addr, size, DOOR_OOL_CREATE_REQUIRE_COW);
    ATF_REQUIRE_MSG(changed >= 0, "publish COW errno=%d (%s)", errno, strerror(errno));
    int copied = door_ool_create_flags(view.dop_addr, size, DOOR_OOL_CREATE_FORCE_COPY);
    ATF_REQUIRE(copied >= 0);
    memset(view.dop_addr, 0x19, size);
    check_snapshot(changed, size, 0x29); check_snapshot(copied, size, 0x29);
    check_snapshot(view.dop_fd, size, 0x73);
    ATF_REQUIRE(door_ool_private_release(&view) == 0); close(fd); close(changed); close(copied);
}

ATF_TC_WITHOUT_HEAD(sender_exit);
ATF_TC_BODY(sender_exit, tc)
{
    (void)tc;
    size_t size = 8 * (size_t)getpagesize();
    int sockets[2], status;
    ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    pid_t child = fork(); ATF_REQUIRE(child >= 0);
    char byte = 'x';
    struct iovec iov = { .iov_base = &byte, .iov_len = 1 };
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } control;
    memset(&control, 0, sizeof(control));
    struct msghdr message;
    memset(&message, 0, sizeof(message));
    message.msg_iov = &iov; message.msg_iovlen = 1;
    message.msg_control = control.bytes; message.msg_controllen = sizeof(control.bytes);
    if (child == 0) {
        close(sockets[0]);
        int fd = snapshot(size, DOOR_OOL_CREATE_REQUIRE_COW);
        struct cmsghdr *c = CMSG_FIRSTHDR(&message);
        c->cmsg_level = SOL_SOCKET; c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(sizeof(fd)); memcpy(CMSG_DATA(c), &fd, sizeof(fd));
        ATF_REQUIRE(sendmsg(sockets[1], &message, 0) == 1);
        _exit(0);
    }
    close(sockets[1]);
    struct pollfd event = { .fd = sockets[0], .events = POLLIN };
    ATF_REQUIRE(poll(&event, 1, 10000) > 0);
    ATF_REQUIRE(recvmsg(sockets[0], &message, 0) == 1 && !(message.msg_flags & MSG_CTRUNC));
    struct cmsghdr *c = CMSG_FIRSTHDR(&message);
    ATF_REQUIRE(c != NULL && c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS);
    ATF_REQUIRE(c->cmsg_len == CMSG_LEN(sizeof(int)));
    int fd; memcpy(&fd, CMSG_DATA(c), sizeof(fd));
    ATF_REQUIRE(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    door_ool_private_t view;
    ATF_REQUIRE(door_ool_map_private(fd, &view) == 0);
    memset(view.dop_addr, 0x29, size);
    check_snapshot(view.dop_fd, size, 0x73);
    ATF_REQUIRE(door_ool_private_release(&view) == 0); close(fd); close(sockets[0]);
}
ATF_TP_ADD_TCS(tp)
{
    ATF_TP_ADD_TC(tp, copy_snapshot_isolation);
    ATF_TP_ADD_TC(tp, sender_exit);
    ATF_TP_ADD_TC(tp, cow_snapshot_isolation);
    ATF_TP_ADD_TC(tp, protection);
    ATF_TP_ADD_TC(tp, fork_isolation);
    ATF_TP_ADD_TC(tp, mapping_outlives_all_fds);
    ATF_TP_ADD_TC(tp, capsicum);
    ATF_TP_ADD_TC(tp, empty_and_validation);
    ATF_TP_ADD_TC(tp, fd_limit_cleanup);
    ATF_TP_ADD_TC(tp, subrange_and_padding);
    ATF_TP_ADD_TC(tp, publish_edits);
    return (atf_no_error());
}
