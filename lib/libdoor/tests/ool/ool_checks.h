/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef DOOR_OOL_CHECKS_H
#define DOOR_OOL_CHECKS_H
#include <sys/mman.h>
#include <sys/wait.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <door.h>
#ifndef OOL_REQUIRE
#define OOL_REQUIRE(x) assert(x)
#endif
static void
ool_check_snapshot(void)
{
    size_t page = (size_t)getpagesize(), size = page + 37;
    unsigned char *source = mmap(NULL, page * 3, PROT_READ | PROT_WRITE,
        MAP_ANON | MAP_PRIVATE, -1, 0);
    OOL_REQUIRE(source != MAP_FAILED);
    memset(source, 0xa7, page * 3);
    int fd = door_ool_create(source + 13, size);
    OOL_REQUIRE(fd >= 0 && (fcntl(fd, F_GETFD) & FD_CLOEXEC) != 0);
    memset(source, 0x19, page * 3);
    OOL_REQUIRE(munmap(source, page * 3) == 0);
    door_ool_t view;
    OOL_REQUIRE(door_ool_map(fd, &view) == 0 && view.dol_size == size);
    const unsigned char *bytes = view.dol_addr;
    for (size_t i = 0; i < size; i++)
        OOL_REQUIRE(bytes[i] == 0xa7);
    /* New object page tails must not disclose bytes adjacent to the source. */
    for (size_t i = size; i < page * 2; i++)
        OOL_REQUIRE(bytes[i] == 0);
    OOL_REQUIRE(pwrite(fd, "x", 1, 0) == -1);
    OOL_REQUIRE(ftruncate(fd, 0) == -1);
    OOL_REQUIRE(ftruncate(fd, (off_t)size + 1) == -1);
    void *writable = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    OOL_REQUIRE(writable == MAP_FAILED);
    OOL_REQUIRE(mprotect((void *)(uintptr_t)view.dol_addr, size, PROT_READ | PROT_WRITE) == -1);
    void *private_write = mmap(NULL, size, PROT_READ | PROT_WRITE,
        MAP_PRIVATE, fd, 0);
    OOL_REQUIRE(private_write != MAP_FAILED);
    ((unsigned char *)private_write)[0] = 0x42;
    OOL_REQUIRE(bytes[0] == 0xa7);
    OOL_REQUIRE(munmap(private_write, size) == 0);
    void *executable = mmap(NULL, size, PROT_READ | PROT_EXEC, MAP_SHARED, fd, 0);
    OOL_REQUIRE(executable == MAP_FAILED);
    void *beyond = mmap(NULL, page, PROT_READ, MAP_SHARED, fd, (off_t)(page * 2));
    OOL_REQUIRE(beyond == MAP_FAILED);
    /* A VM mapping has its own reference, independent of every file alias. */
    void *independent = mmap(NULL, size, PROT_READ, MAP_SHARED, fd, 0);
    OOL_REQUIRE(independent != MAP_FAILED);
    OOL_REQUIRE(close(fd) == 0);
    OOL_REQUIRE(close(view.dol_fd) == 0);
    OOL_REQUIRE(bytes[0] == 0xa7 && ((const unsigned char *)independent)[0] == 0xa7);
    OOL_REQUIRE(munmap(independent, size) == 0);
    OOL_REQUIRE(munmap((void *)(uintptr_t)view.dol_addr, size) == 0);
    fd = door_ool_create("release", 7);
    OOL_REQUIRE(fd >= 0 && door_ool_map(fd, &view) == 0);
    bytes = view.dol_addr;
    OOL_REQUIRE(close(fd) == 0);
    OOL_REQUIRE(bytes[0] == 'r' && door_ool_release(&view) == 0);
    OOL_REQUIRE(view.dol_fd == -1 && view.dol_addr == NULL && view.dol_size == 0);
}
static void
ool_check_empty_and_errors(void)
{
    door_ool_t view;
    size_t size = 99;
    int fd = door_ool_create(NULL, 0);
    OOL_REQUIRE(fd >= 0 && door_ool_size(fd, &size) == 0 && size == 0);
    OOL_REQUIRE(door_ool_map(fd, &view) == 0 && view.dol_addr == NULL && view.dol_size == 0);
    close(fd);
    OOL_REQUIRE(door_ool_release(&view) == 0);
    OOL_REQUIRE(door_ool_release(&view) == -1 && errno == EINVAL);
    OOL_REQUIRE(door_ool_create(NULL, 1) == -1 && errno == EINVAL);
    OOL_REQUIRE(door_ool_create("x", (size_t)DOOR_OOL_MAX_SIZE + 1) == -1 && errno == EMSGSIZE);
    OOL_REQUIRE(door_ool_create((void *)(UINTPTR_MAX - 3), 16) == -1 && errno == EINVAL);
    OOL_REQUIRE(door_ool_create((void *)1, 4096) == -1 && errno == EFAULT);
    OOL_REQUIRE(door_ool_map(-1, &view) == -1 && view.dol_fd == -1);
    OOL_REQUIRE(door_ool_size(-1, &size) == -1);
}
static void
ool_check_unsealed(void)
{
    int fd = memfd_create("unsealed-ool", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    door_ool_t view;
    size_t size;
    OOL_REQUIRE(fd >= 0 && ftruncate(fd, 4096) == 0);
    OOL_REQUIRE(door_ool_size(fd, &size) == -1 && errno == EINVAL);
    OOL_REQUIRE(door_ool_map(fd, &view) == -1 && view.dol_fd == -1);
    OOL_REQUIRE(fcntl(fd, F_ADD_SEALS, F_SEAL_GROW | F_SEAL_SHRINK) == 0);
    OOL_REQUIRE(door_ool_map(fd, &view) == -1 && errno == EINVAL);
    OOL_REQUIRE(fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_SEAL) == 0);
    /* Even a completely sealed SHM file cannot forge a native capability. */
    OOL_REQUIRE(door_ool_size(fd, &size) == -1 && errno == EINVAL);
    OOL_REQUIRE(door_ool_map(fd, &view) == -1 && view.dol_fd == -1);
    close(fd);
}
static void
ool_check_fork_lifetime(void)
{
    int fd = door_ool_create("independent", 12), status;
    OOL_REQUIRE(fd >= 0);
    pid_t child = fork();
    OOL_REQUIRE(child >= 0);
    if (child == 0) {
        door_ool_t view;
        OOL_REQUIRE(door_ool_map(fd, &view) == 0);
        close(fd);
        OOL_REQUIRE(view.dol_size == 12 && memcmp(view.dol_addr, "independent", 12) == 0);
        OOL_REQUIRE(door_ool_release(&view) == 0);
        _exit(0);
    }
    close(fd);
    OOL_REQUIRE(waitpid(child, &status, 0) == child);
    OOL_REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}
static unsigned
ool_open_count(void)
{
    unsigned count = 0;
    for (int fd = 0; fd < 512; fd++)
        if (fcntl(fd, F_GETFD) >= 0)
            count++;
    return (count);
}
static void
ool_check_fault_cleanup(void)
{
    unsigned before = ool_open_count();
    for (unsigned i = 0; i < 128; i++) {
        OOL_REQUIRE(door_ool_create((void *)1, 32) == -1 && errno == EFAULT);
        int fd = door_ool_create("good", 4);
        OOL_REQUIRE(fd >= 0);
        door_ool_t view;
        OOL_REQUIRE(door_ool_map(fd, &view) == 0);
        close(fd);
        OOL_REQUIRE(door_ool_release(&view) == 0);
    }
    size_t page = (size_t)getpagesize();
    unsigned char *partial = mmap(NULL, page * 2, PROT_READ | PROT_WRITE,
        MAP_ANON | MAP_PRIVATE, -1, 0);
    OOL_REQUIRE(partial != MAP_FAILED);
    memset(partial, 0x4c, page);
    OOL_REQUIRE(mprotect(partial + page, page, PROT_NONE) == 0);
    OOL_REQUIRE(door_ool_create(partial, page * 2) == -1 && errno == EFAULT);
    OOL_REQUIRE(munmap(partial, page * 2) == 0);
    OOL_REQUIRE(ool_open_count() == before);
}
#endif
