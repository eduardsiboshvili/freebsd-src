/*-
 * Copyright (c) 2026 Eduard Siboshvili
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <sys/syscall.h>
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>
#include "libdoor_impl.h"

static int
door_create_kernel(uintptr_t cookie, uint32_t attributes, uint32_t flags)
{
    return ((int)__door_syscall(
        DOOR_SC_CREATE, attributes, cookie, flags, 0, 0));
}

void
__door_entry_pool_destroy(struct door_entry *entry)
{
    if (entry == NULL)
        return;

    (void)pthread_cond_destroy(&entry->de_pool_cv);
    (void)pthread_mutex_destroy(&entry->de_pool_lock);
    free(entry);
}

int
__door_create_common(door_server_procedure_t *proc, void *cookie,
    uint_t attributes, uint32_t create_flags, struct door_entry **entryp)
{
    struct door_entry *entry;
    struct door_ioc_callback_control generation = {
        .dicb_version = DOOR_ABI_VERSION, .dicb_operation = DOOR_CALLBACK_QUERY };
    int door_fd, error;

    if (entryp != NULL)
        *entryp = NULL;

    if (proc == NULL || (attributes & ~DOOR_CREATE_MASK) != 0 ||
        (attributes & DOOR_PRIVCREATE) != 0 ||
        (create_flags != DOOR_CREATE_F_NORMAL &&
        create_flags != DOOR_CREATE_F_XCREATE)) {
        errno = EINVAL;
        return (-1);
    }

    if (create_flags == DOOR_CREATE_F_XCREATE)
        attributes |= DOOR_PRIVATE;

    if ((attributes & DOOR_UNREF_MULTI) != 0)
        attributes |= DOOR_UNREF;

    if ((attributes & DOOR_ONEWAY) != 0)
        attributes |= DOOR_REFUSE_DESC;

    door_fd = door_create_kernel((uintptr_t)cookie, attributes,
        create_flags);
    if (door_fd == -1)
        return (-1);

    if (__door_syscall(DOOR_SC_CALLBACK_CONTROL, door_fd,
        (long)(uintptr_t)&generation, 0, 0, 0) == -1) {
        error = errno;
        (void)close(door_fd);
        errno = error;
        return (-1);
    }
    entry = calloc(1, sizeof(*entry));
    if (entry == NULL) {
        error = errno;
        (void)close(door_fd);
        errno = error;
        return (-1);
    }

    entry->de_receive_epoch = generation.dicb_epoch;
    entry->de_fd = door_fd;
    entry->de_proc = proc;
    entry->de_cookie = cookie;
    entry->de_attributes = attributes;
    entry->de_pool_type = create_flags == DOOR_CREATE_F_XCREATE ?
        DOOR_POOL_XCREATE_PRIVATE :
        ((attributes & DOOR_PRIVATE) != 0 ?
        DOOR_POOL_LEGACY_PRIVATE : DOOR_POOL_SHARED);
    error = pthread_mutex_init(&entry->de_pool_lock, NULL);
    if (error != 0)
        goto fail_entry;

    error = pthread_cond_init(&entry->de_pool_cv, NULL);
    if (error != 0) {
        (void)pthread_mutex_destroy(&entry->de_pool_lock);
        goto fail_entry;
    }

    (void)__door_entry_add(entry);
    if (entryp != NULL)
        *entryp = entry;

    return (door_fd);

fail_entry:
    (void)close(door_fd);
    free(entry);
    errno = error;
    return (-1);
}

int
door_create(door_server_procedure_t *proc, void *cookie, uint_t attributes)
{
    struct door_entry *entry;
    int fd, error;

    fd = __door_create_common(proc, cookie, attributes,
        DOOR_CREATE_F_NORMAL, &entry);
    if (fd == -1)
        return (-1);

    if (__door_spawn_server(entry) == -1) {
        error = errno;
        (void)door_revoke(fd);
        (void)close(fd);
        errno = error;
        return (-1);
    }

    /*
     * pthread_create() only proves that a thread object was created.  Do not
     * expose the door until its initial worker has allocated all loop buffers,
     * successfully bound to the kernel door, and published the ready state.
     */
    pthread_mutex_lock(&entry->de_pool_lock);
    while (entry->de_start_error == 0 && entry->de_workers_ready == 0 &&
        entry->de_workers_exited == 0)
        pthread_cond_wait(&entry->de_pool_cv, &entry->de_pool_lock);

    if (entry->de_start_error != 0)
        error = entry->de_start_error;
    else if (entry->de_workers_ready == 0)
        error = EPIPE;
    else
        error = 0;

    pthread_mutex_unlock(&entry->de_pool_lock);

    if (error != 0) {
        (void)door_revoke(fd);
        (void)close(fd);
        errno = error;
        return (-1);
    }

    return (fd);
}

/* Ownership is already returned by callback_claim. Startup failure must never
 * revoke that queue or close the caller's FD; attach may be retried. Entries
 * remain process-lifetime objects, including a failed worker unwinding startup. */
static int
door_callback_attach_common(int fd, door_server_procedure_t *proc, void *cookie,
    bool xcreate, door_xcreate_server_func_t *factory,
    door_xcreate_thrsetup_func_t *setup, void *setup_cookie, int nthreads)
{
    struct door_ioc_callback_control query = {
        .dicb_version = DOOR_ABI_VERSION, .dicb_operation = DOOR_CALLBACK_QUERY };
    struct door_ioc_callback_control configure;
    struct door_entry *entry, *old;
    int error, rc, launched = 0;
    bool configured = false;

    if (fd < 0 || proc == NULL || (xcreate && (factory == NULL || nthreads < 1))) {
        errno = EINVAL;
        return (-1);
    }
    if (__door_syscall(DOOR_SC_CALLBACK_CONTROL, fd,
        (long)(uintptr_t)&query, 0, 0, 0) == -1)
        return (-1);
    if (((query.dicb_attributes & DOOR_PRIVCREATE) != 0) != xcreate) {
        errno = EOPNOTSUPP;
        return (-1);
    }
    entry = calloc(1, sizeof(*entry));
    if (entry == NULL)
        return (-1);
    entry->de_fd = fd;
    entry->de_receive_epoch = query.dicb_epoch;
    entry->de_proc = proc;
    entry->de_cookie = cookie;
    entry->de_attributes = query.dicb_attributes;
    entry->de_pool_type = xcreate ? DOOR_POOL_XCREATE_PRIVATE :
        (entry->de_attributes & DOOR_PRIVATE) != 0 ?
        DOOR_POOL_LEGACY_PRIVATE : DOOR_POOL_SHARED;
    entry->de_xcreate_server = factory;
    entry->de_thrsetup = setup;
    entry->de_setup_cookie = setup_cookie;
    entry->de_initial_threads = xcreate ? nthreads : 1;
    error = pthread_mutex_init(&entry->de_pool_lock, NULL);
    if (error != 0) {
        free(entry);
        errno = error;
        return (-1);
    }
    error = pthread_cond_init(&entry->de_pool_cv, NULL);
    if (error != 0) {
        (void)pthread_mutex_destroy(&entry->de_pool_lock);
        free(entry);
        errno = error;
        return (-1);
    }
    pthread_mutex_lock(&__door_lock);
    for (old = __door_entries; old != NULL; old = old->de_next) {
        if (old->de_fd == fd && old->de_attach_pending) {
            pthread_mutex_unlock(&__door_lock);
            __door_entry_pool_destroy(entry);
            errno = EBUSY;
            return (-1);
        }
    }
    entry->de_attach_pending = true;
    entry->de_next = __door_entries;
    __door_entries = entry;
    pthread_mutex_unlock(&__door_lock);
    configure = (struct door_ioc_callback_control){
        .dicb_version = DOOR_ABI_VERSION,
        .dicb_operation = xcreate ? DOOR_CALLBACK_CONFIGURE_POOL : DOOR_CALLBACK_CONFIGURE,
        .dicb_epoch = query.dicb_epoch, .dicb_cookie = (uintptr_t)cookie,
        .dicb_attributes = xcreate ? (uint32_t)nthreads : 0 };
    error = 0;
    if (__door_syscall(DOOR_SC_CALLBACK_CONTROL, fd,
        (long)(uintptr_t)&configure, 0, 0, 0) == -1)
        error = errno;
    else {
        configured = true;
        pthread_mutex_lock(&__door_lock);
        /* Returning to this process must not revive its prior handler/pool. */
        for (old = __door_entries; old != NULL; old = old->de_next) {
            if (old != entry && old->de_fd == fd && !old->de_revoked) {
                pthread_mutex_lock(&old->de_pool_lock);
                old->de_revoked = true;
                old->de_pool_stopping = true;
                pthread_mutex_unlock(&old->de_pool_lock);
            }
        }
        pthread_mutex_unlock(&__door_lock);
        if (xcreate) {
            for (int i = 0; i < nthreads; i++) {
                rc = __door_xcreate_launch(entry, false, &error);
                if (rc != 1) {
                    if (error == 0)
                        error = rc == 0 ? EINVAL : EPIPE;
                    break;
                }
                launched++;
            }
        } else if (__door_launch_managed_worker(entry, false) == -1)
            error = errno;
        if (error == 0) {
            pthread_mutex_lock(&entry->de_pool_lock);
            while (entry->de_start_error == 0 &&
                entry->de_workers_ready < (unsigned)(xcreate ? nthreads : 1) &&
                entry->de_workers_exited == 0)
                pthread_cond_wait(&entry->de_pool_cv, &entry->de_pool_lock);
            error = entry->de_start_error != 0 ? entry->de_start_error :
                entry->de_workers_ready < (unsigned)(xcreate ? nthreads : 1) ? EPIPE : 0;
            pthread_mutex_unlock(&entry->de_pool_lock);
        }
        if (error == 0 && xcreate) {
            configure = (struct door_ioc_callback_control){
                .dicb_version = DOOR_ABI_VERSION,
                .dicb_operation = DOOR_CALLBACK_ACTIVATE_POOL,
                .dicb_epoch = query.dicb_epoch };
            if (__door_syscall(DOOR_SC_CALLBACK_CONTROL, fd,
                (long)(uintptr_t)&configure, 0, 0, 0) == -1)
                error = errno;
        }
    }
    if (error != 0 && xcreate && configured) {
        configure = (struct door_ioc_callback_control){
            .dicb_version = DOOR_ABI_VERSION,
            .dicb_operation = DOOR_CALLBACK_ABORT_POOL,
            .dicb_epoch = query.dicb_epoch };
        /* Abort retires the paused generation without revoking the queue.
         * A concurrent revoke/abort may have already performed that wake. */
        (void)__door_syscall(DOOR_SC_CALLBACK_CONTROL, fd,
            (long)(uintptr_t)&configure, 0, 0, 0);
        pthread_mutex_lock(&entry->de_pool_lock);
        while (entry->de_workers_exited < (unsigned)launched)
            pthread_cond_wait(&entry->de_pool_cv, &entry->de_pool_lock);
        pthread_mutex_unlock(&entry->de_pool_lock);
    }
    pthread_mutex_lock(&__door_lock);
    pthread_mutex_lock(&entry->de_pool_lock);
    entry->de_attach_pending = false;
    if (error != 0) {
        entry->de_revoked = true;
        entry->de_pool_stopping = true;
    }
    pthread_mutex_unlock(&entry->de_pool_lock);
    pthread_mutex_unlock(&__door_lock);
    if (error != 0) {
        errno = error;
        return (-1);
    }
    return (0);
}

int
door_callback_attach(int fd, door_server_procedure_t *proc, void *cookie)
{
    return (door_callback_attach_common(fd, proc, cookie, false, NULL, NULL, NULL, 1));
}

int
door_callback_xattach(int fd, door_server_procedure_t *proc, void *cookie,
    door_xcreate_server_func_t *factory, door_xcreate_thrsetup_func_t *setup,
    void *setup_cookie, int nthreads)
{
    return (door_callback_attach_common(fd, proc, cookie, true, factory, setup,
        setup_cookie, nthreads));
}
