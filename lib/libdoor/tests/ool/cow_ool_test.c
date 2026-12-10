/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include <sys/resource.h>
#include <sys/uio.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct area { unsigned char *base, *data; size_t size, page; };
static struct area
area(size_t pages)
{
    struct area a = { .page = (size_t)getpagesize() };
    a.size = pages * a.page;
    a.base = mmap(NULL, a.size + 2 * a.page, PROT_NONE,
        MAP_PRIVATE | MAP_ANON, -1, 0);
    ATF_REQUIRE(a.base != MAP_FAILED);
    a.data = a.base + a.page;
    /* mprotect would clip the reservation and retain the SAME anonymous
     * object in both guards. Replace the middle instead: three entries,
     * but a separate object for the source after its first write fault. */
    ATF_REQUIRE(mmap(a.data, a.size, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0) == a.data);
    /* Populate the private source; neither guard references its object. */
    memset(a.data, 0x73, a.size);
    return (a);
}
static void destroy(struct area a)
{
    ATF_REQUIRE(munmap(a.base, a.size + 2 * a.page) == 0);
}
static int capture(struct area a)
{
    int fd = door_ool_create_flags(a.data, a.size, DOOR_OOL_CREATE_REQUIRE_COW);
    ATF_REQUIRE_MSG(fd >= 0, "COW create: errno=%d (%s)", errno, strerror(errno));
    return (fd);
}
static void check(int fd, size_t size, unsigned char value)
{
    door_ool_t view;
    ATF_REQUIRE(door_ool_map(fd, &view) == 0 && view.dol_size == size);
    const unsigned char *p = view.dol_addr;
    for (size_t i = 0; i < size; i++) ATF_REQUIRE(p[i] == value);
    ATF_REQUIRE(mprotect((void *)(uintptr_t)view.dol_addr, size,
        PROT_READ | PROT_WRITE) == -1 && errno == EACCES);
    ATF_REQUIRE(door_ool_release(&view) == 0);
}
ATF_TC_WITHOUT_HEAD(source_write);
ATF_TC_BODY(source_write, tc)
{
    (void)tc;
    struct area a = area(512);
    int fd = capture(a);
    ATF_REQUIRE(mprotect(a.data, a.size, PROT_READ) == 0);
    ATF_REQUIRE(mprotect(a.data, a.size, PROT_READ | PROT_WRITE) == 0);
    memset(a.data, 0x19, a.size);
    check(fd, a.size, 0x73);
    destroy(a);
    check(fd, a.size, 0x73);
    close(fd);
}
ATF_TC_WITHOUT_HEAD(subrange_and_bounds);
ATF_TC_BODY(subrange_and_bounds, tc)
{
    (void)tc;
    struct area a = area(8);
    memset(a.data, 0x11, a.page);
    int fd = door_ool_create_flags(a.data + a.page, 3 * a.page,
        DOOR_OOL_CREATE_REQUIRE_COW);
    ATF_REQUIRE(fd >= 0);
    memset(a.data, 0x19, a.size);
    check(fd, 3 * a.page, 0x73);
    ATF_REQUIRE(mmap(NULL, a.page, PROT_READ, MAP_SHARED, fd,
        (off_t)(3 * a.page)) == MAP_FAILED);
    destroy(a); close(fd);
}
ATF_TC_WITHOUT_HEAD(fork_after_capture);
ATF_TC_BODY(fork_after_capture, tc)
{
    (void)tc;
    struct area a = area(16);
    int fd = capture(a), status;
    pid_t child = fork(); ATF_REQUIRE(child >= 0);
    if (child == 0) {
        memset(a.data, 0x29, a.size);
        check(fd, a.size, 0x73);
        destroy(a); close(fd); _exit(0);
    }
    memset(a.data, 0x39, a.size);
    ATF_REQUIRE(waitpid(child, &status, 0) == child &&
        WIFEXITED(status) && WEXITSTATUS(status) == 0);
    check(fd, a.size, 0x73);
    destroy(a); close(fd);
}
ATF_TC_WITHOUT_HEAD(mapping_outlives_source_and_fd);
ATF_TC_BODY(mapping_outlives_source_and_fd, tc)
{
    (void)tc;
    struct area a = area(16);
    int fd = capture(a);
    door_ool_t view;
    ATF_REQUIRE(door_ool_map(fd, &view) == 0);
    close(fd); destroy(a);
    const unsigned char *p = view.dol_addr;
    for (size_t i = 0; i < view.dol_size; i++) ATF_REQUIRE(p[i] == 0x73);
    ATF_REQUIRE(door_ool_release(&view) == 0);
}
ATF_TC_WITHOUT_HEAD(advice_preserves_snapshot);
ATF_TC_BODY(advice_preserves_snapshot, tc)
{
    (void)tc;
    struct area a = area(32);
    int fd = capture(a);
    ATF_REQUIRE(madvise(a.data, a.size, MADV_FREE) == 0);
    ATF_REQUIRE(madvise(a.data, a.size, MADV_DONTNEED) == 0);
    check(fd, a.size, 0x73);
    memset(a.data, 0x19, a.size);
    check(fd, a.size, 0x73);
    destroy(a); close(fd);
}
ATF_TC_WITHOUT_HEAD(fallback_and_policy);
ATF_TC_BODY(fallback_and_policy, tc)
{
    (void)tc;
    struct area a = area(8);
    ATF_REQUIRE(door_ool_create_flags(a.data + 1, a.page,
        DOOR_OOL_CREATE_REQUIRE_COW) == -1 && errno == ENOTSUP);
    ATF_REQUIRE(door_ool_create_flags(a.data, a.page - 1,
        DOOR_OOL_CREATE_REQUIRE_COW) == -1 && errno == ENOTSUP);
    int fd = door_ool_create(a.data + 1, a.page - 1);
    ATF_REQUIRE(fd >= 0);
    memset(a.data, 0x19, a.size); check(fd, a.page - 1, 0x73); close(fd);
    ATF_REQUIRE(door_ool_create_flags(a.data, a.page, 3) == -1 && errno == EINVAL);
    ATF_REQUIRE(door_ool_create_flags(a.data, a.page, 0x80000000U) == -1 && errno == EINVAL);
    ATF_REQUIRE(door_ool_create_flags(NULL, 0, DOOR_OOL_CREATE_REQUIRE_COW) == -1 && errno == ENOTSUP);
    fd = door_ool_create_flags(a.data, a.size, DOOR_OOL_CREATE_FORCE_COPY);
    ATF_REQUIRE(fd >= 0);
    memset(a.data, 0x29, a.size); check(fd, a.size, 0x19);
    destroy(a); close(fd);
}
ATF_TC_WITHOUT_HEAD(shared_and_file_fallback);
ATF_TC_BODY(shared_and_file_fallback, tc)
{
    (void)tc;
    size_t n = (size_t)getpagesize();
    int backing = memfd_create("cow-fallback", MFD_CLOEXEC);
    ATF_REQUIRE(backing >= 0 && ftruncate(backing, (off_t)n) == 0);
    for (int mode = 0; mode < 2; mode++) {
        unsigned char *p = mmap(NULL, n, PROT_READ | PROT_WRITE,
            mode == 0 ? MAP_SHARED : MAP_PRIVATE, backing, 0);
        ATF_REQUIRE(p != MAP_FAILED); memset(p, 0x73, n);
        ATF_REQUIRE(door_ool_create_flags(p, n, DOOR_OOL_CREATE_REQUIRE_COW) == -1 && errno == ENOTSUP);
        int fd = door_ool_create(p, n); ATF_REQUIRE(fd >= 0);
        memset(p, 0x19, n); check(fd, n, 0x73);
        ATF_REQUIRE(munmap(p, n) == 0); close(fd);
    }
    close(backing);
}
ATF_TC_WITHOUT_HEAD(wired_fallback);
ATF_TC_BODY(wired_fallback, tc)
{
    (void)tc;
    struct area a = area(2);
    if (mlock(a.data, a.size) == -1) {
        destroy(a); atf_tc_skip("mlock unavailable: %s", strerror(errno));
    }
    ATF_REQUIRE(door_ool_create_flags(a.data, a.size, DOOR_OOL_CREATE_REQUIRE_COW) == -1 && errno == ENOTSUP);
    int fd = door_ool_create(a.data, a.size); ATF_REQUIRE(fd >= 0);
    memset(a.data, 0x19, a.size); check(fd, a.size, 0x73);
    ATF_REQUIRE(munlock(a.data, a.size) == 0);
    destroy(a); close(fd);
}
ATF_TC_WITHOUT_HEAD(repeated_capture);
ATF_TC_BODY(repeated_capture, tc)
{
    (void)tc;
    struct area a = area(8);
    for (unsigned i = 0; i < 32; i++) {
        int fd = capture(a); check(fd, a.size, 0x73); close(fd);
    }
    int first = capture(a);
    /* An existing native snapshot proves this shared range immutable. */
    int second = door_ool_create_flags(a.data, a.size, DOOR_OOL_CREATE_REQUIRE_COW);
    ATF_REQUIRE_MSG(second >= 0, "repeat COW errno=%d (%s)", errno, strerror(errno));
    memset(a.data, 0x19, a.size);
    check(first, a.size, 0x73); check(second, a.size, 0x73);
    close(first); close(second); destroy(a);
}

ATF_TC_WITHOUT_HEAD(clipped_mapping_fallback);
ATF_TC_BODY(clipped_mapping_fallback, tc)
{
    (void)tc;
    size_t page = (size_t)getpagesize(), size = 8 * page;
    unsigned char *base = mmap(NULL, size + 2 * page, PROT_NONE,
        MAP_PRIVATE | MAP_ANON, -1, 0);
    ATF_REQUIRE(base != MAP_FAILED);
    unsigned char *source = base + page;
    /* Clipping creates a backing object before the entries split. Both
     * guards retain references: this does NOT prove exclusive ownership. */
    ATF_REQUIRE(mprotect(source, size, PROT_READ | PROT_WRITE) == 0);
    memset(source, 0x73, size);
    ATF_REQUIRE(door_ool_create_flags(source, size,
        DOOR_OOL_CREATE_REQUIRE_COW) == -1 && errno == ENOTSUP);
    int fd = door_ool_create(source, size);
    ATF_REQUIRE(fd >= 0);
    memset(source, 0x19, size);
    check(fd, size, 0x73);
    ATF_REQUIRE(munmap(base, size + 2 * page) == 0);
    check(fd, size, 0x73);
    close(fd);
}
ATF_TC_WITHOUT_HEAD(sender_exit);
ATF_TC_BODY(sender_exit, tc)
{
    (void)tc;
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
        struct area a = area(16);
        int fd = capture(a);
        struct cmsghdr *c = CMSG_FIRSTHDR(&message);
        c->cmsg_level = SOL_SOCKET; c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(sizeof(fd));
        memcpy(CMSG_DATA(c), &fd, sizeof(fd));
        ATF_REQUIRE(sendmsg(sockets[1], &message, 0) == 1);
        /* Exit destroys the original source mapping and creator's file ref. */
        _exit(0);
    }
    close(sockets[1]);
    ATF_REQUIRE(recvmsg(sockets[0], &message, 0) == 1 && !(message.msg_flags & MSG_CTRUNC));
    struct cmsghdr *c = CMSG_FIRSTHDR(&message);
    ATF_REQUIRE(c != NULL && c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS);
    ATF_REQUIRE(c->cmsg_len == CMSG_LEN(sizeof(int)));
    int fd; memcpy(&fd, CMSG_DATA(c), sizeof(fd));
    ATF_REQUIRE(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    check(fd, 16 * (size_t)getpagesize(), 0x73);
    close(fd); close(sockets[0]);
}
ATF_TP_ADD_TCS(tp)
{
    ATF_TP_ADD_TC(tp, source_write);
    ATF_TP_ADD_TC(tp, clipped_mapping_fallback);
    ATF_TP_ADD_TC(tp, sender_exit);
    ATF_TP_ADD_TC(tp, subrange_and_bounds);
    ATF_TP_ADD_TC(tp, fork_after_capture);
    ATF_TP_ADD_TC(tp, mapping_outlives_source_and_fd);
    ATF_TP_ADD_TC(tp, advice_preserves_snapshot);
    ATF_TP_ADD_TC(tp, fallback_and_policy);
    ATF_TP_ADD_TC(tp, shared_and_file_fallback);
    ATF_TP_ADD_TC(tp, wired_fallback);
    ATF_TP_ADD_TC(tp, repeated_capture);
    return (atf_no_error());
}
