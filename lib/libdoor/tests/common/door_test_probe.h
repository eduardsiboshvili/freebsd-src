/*-
 * Copyright (c) 2026 Eduard Siboshvili
 * SPDX-License-Identifier: BSD-2-Clause
 */
#ifndef LIBDOOR_TEST_PROBE_H
#define LIBDOOR_TEST_PROBE_H
#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>

/* Missing/inaccessible private instrumentation is a missing prerequisite.
 * Once opened, ioctl and invariant failures remain test failures. */
static inline int
test_doorfs_probe_open(void)
{
    int fd, error;

    fd = open("/dev/door_test", O_RDWR | O_CLOEXEC);
    if (fd == -1) {
        error = errno;
        atf_tc_skip("Cannot open /dev/door_test: %s (errno=%d); "
            "requires accessible DOORFS_TEST instrumentation", strerror(error), error);
    }
    return (fd);
}
#endif
