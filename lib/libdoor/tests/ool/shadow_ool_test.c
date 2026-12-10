/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include <sys/uio.h>
#include <sys/resource.h>
#include <fcntl.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct area { unsigned char *base, *data; size_t size, page; };
static struct area area(unsigned pages)
{
    struct area a = { .page = (size_t)getpagesize() };
    a.size = pages * a.page;
    a.base = mmap(NULL, a.size + 2 * a.page, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
    ATF_REQUIRE(a.base != MAP_FAILED); a.data = a.base + a.page;
    ATF_REQUIRE(mmap(a.data, a.size, PROT_READ | PROT_WRITE,
        MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0) == a.data);
    memset(a.data, 0x73, a.size);
    return (a);
}
static void release(struct area a) { ATF_REQUIRE(munmap(a.base, a.size + 2 * a.page) == 0); }
static int capture(const void *address, size_t size)
{
    int fd = door_ool_create_flags(address, size, DOOR_OOL_CREATE_REQUIRE_COW);
    ATF_REQUIRE_MSG(fd >= 0, "REQUIRE_COW address=%p size=%zu errno=%d (%s)", address, size, errno, strerror(errno));
    return (fd);
}
static int initial(uint_t policy)
{
    struct area a = area(8);
    int fd = door_ool_create_flags(a.data, a.size, policy);
    ATF_REQUIRE(fd >= 0); release(a); return (fd);
}
static void check(int fd, size_t size, unsigned char byte)
{
    door_ool_t v;
    ATF_REQUIRE(door_ool_map(fd, &v) == 0 && v.dol_size == size);
    for (size_t i = 0; i < size; i++) ATF_REQUIRE(((const unsigned char *)v.dol_addr)[i] == byte);
    ATF_REQUIRE(door_ool_release(&v) == 0);
}
static void private_case(uint_t policy, bool write_all)
{
    size_t size = 8 * (size_t)getpagesize();
    int original = initial(policy);
    door_ool_private_t a, b;
    ATF_REQUIRE(door_ool_map_private(original, &a) == 0);
    ATF_REQUIRE(door_ool_map_private(original, &b) == 0);
    if (write_all) memset(a.dop_addr, 0x29, size);
    else ((unsigned char *)a.dop_addr)[0] = 0x29;
    int changed = capture(a.dop_addr, size);
    memset(a.dop_addr, 0x19, size);
    door_ool_t v;
    ATF_REQUIRE(door_ool_map(changed, &v) == 0);
    const unsigned char *p = v.dol_addr;
    for (size_t i = 0; i < size; i++) ATF_REQUIRE(p[i] == (write_all || i == 0 ? 0x29 : 0x73));
    ATF_REQUIRE(door_ool_release(&v) == 0);
    check(original, size, 0x73);
    for (size_t i = 0; i < size; i++) ATF_REQUIRE(((const unsigned char *)b.dop_addr)[i] == 0x73);
    ATF_REQUIRE(door_ool_private_release(&b) == 0);
    ATF_REQUIRE(door_ool_private_release(&a) == 0);
    close(original);
    /* The captured shadow chain survives every source FD and mapping. */
    ATF_REQUIRE(door_ool_map(changed, &v) == 0);
    ATF_REQUIRE(((const unsigned char *)v.dol_addr)[0] == 0x29);
    ATF_REQUIRE(door_ool_release(&v) == 0); close(changed);
}
#define CASE(name, action) ATF_TC_WITHOUT_HEAD(name); \
ATF_TC_BODY(name, tc) { (void)tc; alarm(30); action; }
CASE(private_copy_base, private_case(DOOR_OOL_CREATE_FORCE_COPY, false))
CASE(private_cow_base, private_case(DOOR_OOL_CREATE_REQUIRE_COW, false))
CASE(private_full_write, private_case(DOOR_OOL_CREATE_REQUIRE_COW, true))

ATF_TC_WITHOUT_HEAD(clean_private_view);
ATF_TC_BODY(clean_private_view, tc)
{
    (void)tc; alarm(30);
    size_t size = 8 * (size_t)getpagesize();
    int original = initial(DOOR_OOL_CREATE_REQUIRE_COW);
    door_ool_private_t view; ATF_REQUIRE(door_ool_map_private(original, &view) == 0);
    int one = capture(view.dop_addr, size), two = capture(view.dop_addr, size);
    memset(view.dop_addr, 0x19, size);
    check(one, size, 0x73); check(two, size, 0x73); check(original, size, 0x73);
    ATF_REQUIRE(door_ool_private_release(&view) == 0);
    close(original); close(one); close(two);
}
ATF_TC_WITHOUT_HEAD(versioned_source);
ATF_TC_BODY(versioned_source, tc)
{
    (void)tc; alarm(30);
    struct area a = area(12);
    int snapshots[8];
    for (unsigned version = 0; version < 8; version++) {
        a.data[version * a.page] = (unsigned char)(0x20 + version);
        snapshots[version] = capture(a.data, a.size);
    }
    memset(a.data, 0xee, a.size); release(a);
    for (unsigned version = 0; version < 8; version++) {
        door_ool_t v; ATF_REQUIRE(door_ool_map(snapshots[version], &v) == 0);
        for (size_t i = 0; i < a.size; i++) {
            size_t page = i / a.page;
            unsigned char expected = i % a.page == 0 && page <= version ? (unsigned char)(0x20 + page) : 0x73;
            ATF_REQUIRE(((const unsigned char *)v.dol_addr)[i] == expected);
        }
        ATF_REQUIRE(door_ool_release(&v) == 0); close(snapshots[version]);
    }
}
ATF_TC_WITHOUT_HEAD(subrange_offsets);
ATF_TC_BODY(subrange_offsets, tc)
{
    (void)tc; alarm(30);
    struct area a = area(10);
    int original = capture(a.data + 2 * a.page, 6 * a.page);
    release(a);
    door_ool_private_t view; ATF_REQUIRE(door_ool_map_private(original, &view) == 0);
    unsigned char *p = view.dop_addr;
    memset(p + a.page, 0x29, 2 * a.page);
    int changed = capture(p + a.page, 2 * a.page);
    memset(p, 0xee, view.dop_size);
    check(original, 6 * a.page, 0x73); check(changed, 2 * a.page, 0x29);
    ATF_REQUIRE(door_ool_private_release(&view) == 0); close(original);
    check(changed, 2 * a.page, 0x29); close(changed);
}
ATF_TC_WITHOUT_HEAD(advice_preserves_versions);
ATF_TC_BODY(advice_preserves_versions, tc)
{
    (void)tc; alarm(30);
    size_t size = 8 * (size_t)getpagesize();
    int original = initial(DOOR_OOL_CREATE_REQUIRE_COW);
    door_ool_private_t view; ATF_REQUIRE(door_ool_map_private(original, &view) == 0);
    memset(view.dop_addr, 0x29, size);
    ATF_REQUIRE(madvise(view.dop_addr, size, MADV_FREE) == 0);
    int changed = capture(view.dop_addr, size);
    ATF_REQUIRE(madvise(view.dop_addr, size, MADV_FREE) == 0);
    ATF_REQUIRE(madvise(view.dop_addr, size, MADV_DONTNEED) == 0);
    check(changed, size, 0x29); check(original, size, 0x73);
    ATF_REQUIRE(door_ool_private_release(&view) == 0); close(original); close(changed);
}
ATF_TC_WITHOUT_HEAD(fork_private_version);
ATF_TC_BODY(fork_private_version, tc)
{
    (void)tc; alarm(30);
    size_t size = 8 * (size_t)getpagesize();
    int original = initial(DOOR_OOL_CREATE_REQUIRE_COW);
    door_ool_private_t view; ATF_REQUIRE(door_ool_map_private(original, &view) == 0);
    memset(view.dop_addr, 0x29, size);
    int published = capture(view.dop_addr, size);
    pid_t child = fork(); ATF_REQUIRE(child >= 0);
    if (child == 0) {
        ((unsigned char *)view.dop_addr)[0] = 0x55;
        int own = capture(view.dop_addr, size);
        ((unsigned char *)view.dop_addr)[0] = 0x66;
        door_ool_t v; ATF_REQUIRE(door_ool_map(own, &v) == 0);
        ATF_REQUIRE(((const unsigned char *)v.dol_addr)[0] == 0x55);
        check(published, size, 0x29); check(original, size, 0x73);
        _exit(0);
    }
    memset(view.dop_addr, 0x19, size);
    int status; ATF_REQUIRE(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    check(published, size, 0x29); check(original, size, 0x73);
    ATF_REQUIRE(door_ool_private_release(&view) == 0); close(published); close(original);
}
static void pass(int socket, int fd)
{
    char byte = 'x'; struct iovec iov = { .iov_base = &byte, .iov_len = 1 };
    union {struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))];} control;
    struct msghdr msg; memset(&msg, 0, sizeof(msg)); memset(&control, 0, sizeof(control));
    msg.msg_iov = &iov; msg.msg_iovlen = 1; msg.msg_control = control.bytes; msg.msg_controllen = sizeof(control.bytes);
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c->cmsg_level = SOL_SOCKET; c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(fd)); memcpy(CMSG_DATA(c), &fd, sizeof(fd));
    ATF_REQUIRE(sendmsg(socket, &msg, 0) == 1);
}
static int take(int socket)
{
    char byte; struct iovec iov = { .iov_base = &byte, .iov_len = 1 };
    union {struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))];} control;
    struct msghdr msg; memset(&msg, 0, sizeof(msg)); memset(&control, 0, sizeof(control));
    msg.msg_iov = &iov; msg.msg_iovlen = 1; msg.msg_control = control.bytes; msg.msg_controllen = sizeof(control.bytes);
    ATF_REQUIRE(recvmsg(socket, &msg, 0) == 1 && !(msg.msg_flags & MSG_CTRUNC));
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    ATF_REQUIRE(c != NULL && c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS && c->cmsg_len == CMSG_LEN(sizeof(int)));
    int fd; memcpy(&fd, CMSG_DATA(c), sizeof(fd)); return (fd);
}
ATF_TC_WITHOUT_HEAD(creator_exit);
ATF_TC_BODY(creator_exit, tc)
{
    (void)tc; alarm(30);
    int sockets[2]; ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    pid_t child = fork(); ATF_REQUIRE(child >= 0);
    if (child == 0) {
        close(sockets[0]);
        int original = initial(DOOR_OOL_CREATE_REQUIRE_COW);
        door_ool_private_t view; ATF_REQUIRE(door_ool_map_private(original, &view) == 0);
        memset(view.dop_addr, 0x29, view.dop_size);
        int changed = capture(view.dop_addr, view.dop_size);
        pass(sockets[1], changed); _exit(0);
    }
    close(sockets[1]); int fd = take(sockets[0]); close(sockets[0]);
    int status; ATF_REQUIRE(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    check(fd, 8 * (size_t)getpagesize(), 0x29); close(fd);
}
ATF_TC_WITHOUT_HEAD(file_shadow_fallback);
ATF_TC_BODY(file_shadow_fallback, tc)
{
    (void)tc; alarm(30);
    size_t size = 8 * (size_t)getpagesize(); char path[] = "/tmp/door-shadow.XXXXXX";
    int file = mkstemp(path); ATF_REQUIRE(file >= 0); unlink(path);
    ATF_REQUIRE(ftruncate(file, size) == 0);
    unsigned char *p = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE, file, 0);
    ATF_REQUIRE(p != MAP_FAILED); p[0] = 0x29;
    ATF_REQUIRE(door_ool_create_flags(p, size, DOOR_OOL_CREATE_REQUIRE_COW) == -1 && errno == ENOTSUP);
    int copied = door_ool_create(p, size); ATF_REQUIRE(copied >= 0);
    p[0] = 0x55; ATF_REQUIRE(munmap(p, size) == 0); close(file);
    door_ool_t v; ATF_REQUIRE(door_ool_map(copied, &v) == 0 && ((const unsigned char *)v.dol_addr)[0] == 0x29);
    ATF_REQUIRE(door_ool_release(&v) == 0); close(copied);
}
ATF_TC_WITHOUT_HEAD(install_failure_retry);
ATF_TC_BODY(install_failure_retry, tc)
{
    (void)tc; alarm(30);
    size_t size = 8 * (size_t)getpagesize();
    int original = initial(DOOR_OOL_CREATE_REQUIRE_COW);
    door_ool_private_t view; ATF_REQUIRE(door_ool_map_private(original, &view) == 0);
    ((unsigned char *)view.dop_addr)[0] = 0x29;
    struct rlimit old, small;
    ATF_REQUIRE(getrlimit(RLIMIT_NOFILE, &old) == 0); small = old;
    if (small.rlim_cur > 64) small.rlim_cur = 64;
    ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &small) == 0);
    int filled[64]; unsigned count = 0;
    while (count < 64) {
        int fd = open("/dev/null", O_RDONLY);
        if (fd < 0) break;
        filled[count++] = fd;
    }
    ATF_REQUIRE(errno == EMFILE);
    ATF_REQUIRE(door_ool_create_flags(view.dop_addr, size,
        DOOR_OOL_CREATE_REQUIRE_COW) == -1 && errno == EMFILE);
    ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &old) == 0);
    for (unsigned i = 0; i < count; i++) close(filled[i]);
    int changed = capture(view.dop_addr, size);
    ((unsigned char *)view.dop_addr)[0] = 0x55;
    door_ool_t v; ATF_REQUIRE(door_ool_map(changed, &v) == 0);
    ATF_REQUIRE(((const unsigned char *)v.dol_addr)[0] == 0x29);
    ATF_REQUIRE(door_ool_release(&v) == 0);
    check(original, size, 0x73);
    ATF_REQUIRE(door_ool_private_release(&view) == 0); close(original); close(changed);
}
ATF_TC_WITHOUT_HEAD(unknown_fork_fallback);
ATF_TC_BODY(unknown_fork_fallback, tc)
{
    (void)tc; alarm(30);
    struct area a = area(8);
    int gate[2]; ATF_REQUIRE(pipe(gate) == 0);
    pid_t child = fork(); ATF_REQUIRE(child >= 0);
    if (child == 0) {
        close(gate[1]); char c;
        ATF_REQUIRE(read(gate[0], &c, 1) == 1);
        for (size_t i = 0; i < a.size; i++) ATF_REQUIRE(a.data[i] == 0x73);
        _exit(0);
    }
    close(gate[0]);
    ATF_REQUIRE(door_ool_create_flags(a.data, a.size,
        DOOR_OOL_CREATE_REQUIRE_COW) == -1 && errno == ENOTSUP);
    int copied = door_ool_create(a.data, a.size); ATF_REQUIRE(copied >= 0);
    memset(a.data, 0x19, a.size); check(copied, a.size, 0x73);
    ATF_REQUIRE(write(gate[1], "x", 1) == 1); close(gate[1]);
    int status; ATF_REQUIRE(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    release(a); close(copied);
}
ATF_TP_ADD_TCS(tp)
{
    ATF_TP_ADD_TC(tp, private_copy_base);
    ATF_TP_ADD_TC(tp, private_cow_base);
    ATF_TP_ADD_TC(tp, private_full_write);
    ATF_TP_ADD_TC(tp, clean_private_view);
    ATF_TP_ADD_TC(tp, versioned_source);
    ATF_TP_ADD_TC(tp, subrange_offsets);
    ATF_TP_ADD_TC(tp, advice_preserves_versions);
    ATF_TP_ADD_TC(tp, fork_private_version);
    ATF_TP_ADD_TC(tp, creator_exit);
    ATF_TP_ADD_TC(tp, file_shadow_fallback);
    ATF_TP_ADD_TC(tp, install_failure_retry);
    ATF_TP_ADD_TC(tp, unknown_fork_fallback);
    return (atf_no_error());
}
