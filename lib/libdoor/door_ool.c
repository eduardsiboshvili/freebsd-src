/*-
 * Copyright (c) 2026 Eduard Siboshvili
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <sys/types.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>
#include <door.h>

#include "libdoor_impl.h"

int
door_ool_create_flags(const void *data, size_t size, uint_t flags)
{
    struct door_ioc_ool_create arg = {
        .dioc_version = DOOR_ABI_VERSION,
        .dioc_flags = flags,
        .dioc_data_ptr = (uintptr_t)data,
        .dioc_size = size,
    };
    if ((flags & ~(DOOR_OOL_CREATE_REQUIRE_COW | DOOR_OOL_CREATE_FORCE_COPY |
        DOOR_OOL_CREATE_CONSUME)) != 0 ||
        (flags & (DOOR_OOL_CREATE_REQUIRE_COW | DOOR_OOL_CREATE_FORCE_COPY)) ==
        (DOOR_OOL_CREATE_REQUIRE_COW | DOOR_OOL_CREATE_FORCE_COPY) ||
        (flags & (DOOR_OOL_CREATE_CONSUME | DOOR_OOL_CREATE_FORCE_COPY)) ==
        (DOOR_OOL_CREATE_CONSUME | DOOR_OOL_CREATE_FORCE_COPY)) {
        errno = EINVAL;
        return (-1);
    }
    if (size > DOOR_OOL_MAX_SIZE) {
        errno = EMSGSIZE;
        return (-1);
    }
    if ((size != 0 && data == NULL) ||
        (uintptr_t)data > UINTPTR_MAX - size) {
        errno = EINVAL;
        return (-1);
    }
    return ((int)__door_syscall(DOOR_SC_OOL_CREATE,
        (long)(uintptr_t)&arg, 0, 0, 0, 0));
}

int
door_ool_create_consume(void *data, size_t size)
{
    return (door_ool_create_flags(data, size, DOOR_OOL_CREATE_CONSUME));
}

int
door_ool_create(const void *data, size_t size)
{
    return (door_ool_create_flags(data, size, 0));
}

int
door_ool_size(int fd, size_t *size)
{
    struct door_ioc_ool_info arg = { .dioi_version = DOOR_ABI_VERSION };
    if (fd < 0 || size == NULL) {
        errno = EINVAL;
        return (-1);
    }
    if (__door_syscall(DOOR_SC_OOL_INFO, fd,
        (long)(uintptr_t)&arg, 0, 0, 0) == -1)
        return (-1);
    if (arg.dioi_flags != DOOR_OOL_F_IMMUTABLE ||
        arg.dioi_size > DOOR_OOL_MAX_SIZE) {
        errno = EPROTO;
        return (-1);
    }
    *size = (size_t)arg.dioi_size;
    return (0);
}

static int
door_ool_map_common(int fd, bool writable, void **out_address,
    size_t *out_size, int *out_fd)
{
    size_t size;
    void *address;
    int owned, saved;
    /* Pin the same file through validation and mapping, despite caller reuse. */
    owned = fcntl(fd, F_DUPFD_CLOEXEC, 0);
    if (owned == -1)
        return (-1);
    if (door_ool_size(owned, &size) == -1)
        goto fail;
    address = NULL;
    if (size != 0) {
        address = mmap(NULL, size, writable ? PROT_READ | PROT_WRITE : PROT_READ,
            writable ? MAP_PRIVATE : MAP_SHARED, owned, 0);
        if (address == MAP_FAILED)
            goto fail;
    }
    *out_address = address;
    *out_size = size;
    *out_fd = owned;
    return (0);
fail:
    saved = errno;
    close(owned);
    errno = saved;
    return (-1);
}

int
door_ool_map(int fd, door_ool_t *view)
{
    void *address;
    size_t size;
    int owned;
    if (view == NULL) {
        errno = EINVAL;
        return (-1);
    }
    *view = (door_ool_t){ .dol_fd = -1 };
    if (door_ool_map_common(fd, false, &address, &size, &owned) == -1)
        return (-1);
    *view = (door_ool_t){ .dol_addr = address, .dol_size = size, .dol_fd = owned };
    return (0);
}

int
door_ool_map_private(int fd, door_ool_private_t *view)
{
    void *address;
    size_t size;
    int owned;
    if (view == NULL) {
        errno = EINVAL;
        return (-1);
    }
    *view = (door_ool_private_t){ .dop_fd = -1 };
    if (door_ool_map_common(fd, true, &address, &size, &owned) == -1)
        return (-1);
    *view = (door_ool_private_t){ .dop_addr = address, .dop_size = size, .dop_fd = owned };
    return (0);
}

int
door_ool_private_release(door_ool_private_t *view)
{
    int result, saved;
    if (view == NULL || view->dop_fd < 0) {
        errno = EINVAL;
        return (-1);
    }
    if (view->dop_size != 0 && munmap(view->dop_addr, view->dop_size) == -1)
        return (-1);
    result = close(view->dop_fd);
    saved = errno;
    *view = (door_ool_private_t){ .dop_fd = -1 };
    errno = saved;
    return (result);
}

int
door_ool_release(door_ool_t *view)
{
    int result, saved;
    if (view == NULL || view->dol_fd < 0) {
        errno = EINVAL;
        return (-1);
    }
    if (view->dol_size != 0 && munmap((void *)(uintptr_t)view->dol_addr, view->dol_size) == -1)
        return (-1);
    result = close(view->dol_fd);
    saved = errno;
    *view = (door_ool_t){ .dol_fd = -1 };
    errno = saved;
    return (result);
}

int
door_ool_create_consumev(const door_ool_source_t *sources, uint_t count, int *fds)
{
    struct door_ool_range ranges[DOOR_OOL_CONSUMEV_MAX];
    struct door_ioc_ool_consumev arg = { .diocv_version = DOOR_ABI_VERSION,
        .diocv_ranges = (uintptr_t)ranges, .diocv_fds = (uintptr_t)fds,
        .diocv_count = count };

    if (count > DOOR_OOL_CONSUMEV_MAX) { errno = E2BIG; return (-1); }
    if (count != 0 && (sources == NULL || fds == NULL)) { errno = EINVAL; return (-1); }
    for (uint_t i = 0; i < count; i++) {
        ranges[i].dor_address = (uintptr_t)sources[i].dos_addr;
        ranges[i].dor_size = sources[i].dos_size;
    }
    return ((int)__door_syscall(DOOR_SC_OOL_CONSUMEV, (long)(uintptr_t)&arg,
        0, 0, 0, 0));
}
