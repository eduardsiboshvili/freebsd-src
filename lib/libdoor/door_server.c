/*-
 * Copyright (c) 2026 Eduard Siboshvili
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <sys/syscall.h>
#include <sys/types.h>
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "libdoor_impl.h"

static __inline int
door_return_kernel(struct door_ioc_return_shm *ret)
{
    return ((int)__door_syscall(
        DOOR_SC_RETURN, (long)(uintptr_t)ret, 0, 0, 0, 0));
}

static __inline int
door_bind_kernel(int fd, uint64_t epoch)
{
    struct door_ioc_callback_control arg = {
        .dicb_version = DOOR_ABI_VERSION, .dicb_operation = DOOR_CALLBACK_BIND,
        .dicb_epoch = epoch };
    return ((int)__door_syscall(DOOR_SC_CALLBACK_CONTROL, fd,
        (long)(uintptr_t)&arg, 0, 0, 0));
}

static __inline int
door_fast_return_kernel(struct door_ioc_return_shm *ret)
{
    struct door_sys_fast_return_out out;
    struct door_sys_fast_return_io io;
    struct door_ioc_return *base;
    uint64_t packed;
    int64_t rc;

#if ULONG_MAX < UINT64_MAX
    return (door_return_kernel(ret));
#endif
    base = &ret->dirs_return;
    if (base->dir_reply_size == 0) {
        rc = __door_syscall(
            DOOR_SC_EMPTY_RETURN, base->dir_call_id,
            base->dir_request_ptr, base->dir_request_size,
            (long)(uintptr_t)&out, 0);
    } else {
        io.dsfri_request_capacity = base->dir_request_size;
        io.dsfri_out_ptr = (uint64_t)(uintptr_t)&out;
        rc = __door_syscall(
            DOOR_SC_FAST_RETURN, base->dir_call_id,
            base->dir_reply_ptr, base->dir_reply_size,
            (long)base->dir_request_ptr, (long)(uintptr_t)&io);
    }

    if (rc == -1)
        return (-1);

    packed = (uint64_t)rc;
    if ((packed & DOOR_FAST_RETURN_F_REGISTER) != 0) {
        base->dir_call_id = packed & DOOR_FAST_RETURN_CALL_MASK;
        base->dir_flags = DOOR_RETURN_F_CRED_LAZY;
        base->dir_request_size = 0;
        base->dir_request_desc_count = 0;
        base->dir_request_fd = -1;
        return (0);
    }

    base->dir_call_id = out.dsfro_call_id;
    base->dir_request_size = out.dsfro_request_size;
    base->dir_request_desc_count = out.dsfro_request_desc_count;
    base->dir_flags = out.dsfro_flags;
    ret->dirs_shm = out.dsfro_shm;
    ret->dirs_shm_ptr = out.dsfro_shm_ptr;
    return (0);
}


static void
door_xcreate_default_setup(void)
{
    (void)pthread_setcanceltype(PTHREAD_CANCEL_DEFERRED, NULL);
    (void)pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, NULL);
}

/* Keep retry policy separate from the public RETURN error result. */
static bool
door_server_recover(struct door_entry *entry, struct door_tls *tls,
    int error, bool reset_call)
{
    switch (error) {
    case EINTR:
        tls->dt_bound = false;
        if (door_bind_kernel(entry->de_fd, entry->de_receive_epoch) == -1)
            return (false);

        tls->dt_bound = true;
        if (!reset_call)
            return (true);

        break;
    case EMSGSIZE:
    case ENOBUFS:
    case ENOTSUP:
    case ENFILE:
    case ELOOP:
    case ENOSPC:
        break;
    default:
        errno = error;
        return (false);
    }

    tls->dt_call_id = 0;
    tls->dt_is_unref = false;
    return (true);
}

static void
door_pool_worker_bound(struct door_entry *entry, struct door_tls *tls)
{
    pthread_mutex_lock(&entry->de_pool_lock);
    if (entry->de_workers_starting != 0)
        entry->de_workers_starting--;

    entry->de_workers_ready++;
    entry->de_workers_live++;
    entry->de_workers_idle++;
    entry->de_depletion_in_progress = false;
    entry->de_depletion_armed = true;
    tls->dt_pool_idle = true;
    tls->dt_pool_active = false;
    pthread_cond_broadcast(&entry->de_pool_cv);
    pthread_mutex_unlock(&entry->de_pool_lock);
}

static bool
door_pool_dispatch_begin(struct door_entry *entry, struct door_tls *tls)
{
    bool trigger;

    trigger = false;
    /*
     * Dynamic depletion is a per-door private-pool policy.  A normal
     * door_create() door still uses the stable single per-door worker path;
     * automatically growing those workers changes pending-call semantics
     * and is not a true process-wide shared pool.
     */
    if (entry->de_pool_type != DOOR_POOL_XCREATE_PRIVATE &&
        entry->de_pool_type != DOOR_POOL_LEGACY_PRIVATE)
        return (false);

    pthread_mutex_lock(&entry->de_pool_lock);
    if (tls->dt_pool_idle && entry->de_workers_idle != 0) {
        entry->de_workers_idle--;
        entry->de_workers_active++;
        tls->dt_pool_idle = false;
        tls->dt_pool_active = true;
    }

    if (!entry->de_pool_stopping &&
        (entry->de_attributes & DOOR_NO_DEPLETION_CB) == 0 &&
        entry->de_workers_idle == 0 && entry->de_depletion_armed &&
        !entry->de_depletion_in_progress) {
        entry->de_depletion_in_progress = true;
        entry->de_depletion_armed = false;
        trigger = true;
    }

    pthread_mutex_unlock(&entry->de_pool_lock);
    return (trigger);
}

static void
door_pool_callback_end(struct door_entry *entry, struct door_tls *tls)
{
    if (entry->de_pool_type != DOOR_POOL_XCREATE_PRIVATE &&
        entry->de_pool_type != DOOR_POOL_LEGACY_PRIVATE)
        return;

    pthread_mutex_lock(&entry->de_pool_lock);
    if (tls->dt_pool_active && entry->de_workers_active != 0) {
        entry->de_workers_active--;
        entry->de_workers_idle++;
        tls->dt_pool_active = false;
        tls->dt_pool_idle = true;
        entry->de_depletion_armed = true;
        entry->de_depletion_in_progress = false;
    }

    pthread_cond_broadcast(&entry->de_pool_cv);
    pthread_mutex_unlock(&entry->de_pool_lock);
}

static void
door_pool_worker_exited(struct door_entry *entry, struct door_tls *tls)
{
    pthread_mutex_lock(&entry->de_pool_lock);
    if (tls->dt_pool_active && entry->de_workers_active != 0)
        entry->de_workers_active--;

    if (tls->dt_pool_idle && entry->de_workers_idle != 0)
        entry->de_workers_idle--;

    if (entry->de_workers_live != 0)
        entry->de_workers_live--;

    tls->dt_pool_active = false;
    tls->dt_pool_idle = false;
    entry->de_workers_exited++;
    entry->de_depletion_in_progress = false;
    pthread_cond_broadcast(&entry->de_pool_cv);
    pthread_mutex_unlock(&entry->de_pool_lock);
}

static int
door_server_wait(struct door_tls *tls, char *reply_data, size_t reply_size,
    door_desc_t *reply_desc, uint_t reply_count, char *request_data,
    size_t request_capacity, struct door_kdesc *request_desc,
    uint32_t request_desc_capacity, bool force_full,
    struct door_ioc_return_shm *result)
{
    struct door_ioc_return *ret;
    struct door_kdesc *kernel_reply;
    uint32_t kernel_reply_count;
    int rc;

    kernel_reply = NULL;
    kernel_reply_count = 0;
    if (reply_count != 0 &&
        __door_desc_export(reply_desc, reply_count, &kernel_reply,
        &kernel_reply_count) == -1)
        return (-1);

    ret = &result->dirs_return;
    ret->dir_call_id = tls->dt_call_id;
    ret->dir_reply_ptr = (uint64_t)(uintptr_t)reply_data;
    ret->dir_reply_size = reply_size;
    ret->dir_request_ptr = (uint64_t)(uintptr_t)request_data;
    ret->dir_request_size = request_capacity;

    /*
     * The extended DOOR_SC_RETURN payload adds SHM receive fields. Ordinary
     * requests still use the preallocated buffer; SHM returns a validated
     * server-local pointer in dirs_shm_ptr. It is not a separate selector.
     */
#if ULONG_MAX < UINT64_MAX
    /* The generic RETURN needs initialized descriptor capacities and flags. */
    force_full = true;
#endif
    if (kernel_reply_count == 0 && !force_full &&
        ret->dir_call_id <= DOOR_FAST_RETURN_CALL_MASK)
        rc = door_fast_return_kernel(result);
    else {
        ret->dir_version = DOOR_ABI_VERSION;
        ret->dir_flags = DOOR_RETURN_F_RESIZABLE;
        ret->dir_reply_fd = -1;
        ret->dir_reply_desc_ptr = (uint64_t)(uintptr_t)kernel_reply;
        ret->dir_reply_desc_count = kernel_reply_count;
        ret->dir_request_fd = -1;
        ret->dir_request_desc_ptr = (uint64_t)(uintptr_t)request_desc;
        ret->dir_request_desc_count = request_desc_capacity;
        rc = door_return_kernel(result);
    }

    free(kernel_reply);

    return (rc);
}


static int
door_server_resize_receive(struct door_tls *tls, size_t data_need,
    uint32_t desc_need)
{
    char *new_data;
    struct door_kdesc *new_kernel;
    door_desc_t *new_public;
    size_t new_data_cap;
    uint32_t new_desc_cap;

    if (data_need > tls->dt_request_capacity) {
        new_data_cap = tls->dt_request_capacity;
        if (new_data_cap == 0)
            new_data_cap = LIBDOOR_SERVER_DATA_CAP;

        while (new_data_cap < data_need) {
            if (new_data_cap > SIZE_MAX / 2) {
                new_data_cap = data_need;
                break;
            }

            new_data_cap *= 2;
        }

        new_data = realloc(tls->dt_request_data, new_data_cap);
        if (new_data == NULL)
            return (-1);

        tls->dt_request_data = new_data;
        tls->dt_request_capacity = new_data_cap;
    }

    if (desc_need > tls->dt_request_desc_capacity) {
        new_desc_cap = tls->dt_request_desc_capacity;
        if (new_desc_cap == 0)
            new_desc_cap = LIBDOOR_SERVER_DESC_CAP;

        while (new_desc_cap < desc_need) {
            if (new_desc_cap > UINT32_MAX / 2) {
                new_desc_cap = desc_need;
                break;
            }

            new_desc_cap *= 2;
        }

        new_kernel = reallocarray(tls->dt_request_desc, new_desc_cap,
            sizeof(*new_kernel));
        if (new_kernel == NULL)
            return (-1);

        tls->dt_request_desc = new_kernel;

        new_public = reallocarray(tls->dt_public_desc, new_desc_cap,
            sizeof(*new_public));
        if (new_public == NULL)
            return (-1);

        tls->dt_public_desc = new_public;
        tls->dt_request_desc_capacity = new_desc_cap;
        tls->dt_public_desc_capacity = new_desc_cap;
    }

    return (0);
}

/*
 * Only successful RETURN outputs are authoritative. Preserve COMPLETED and
 * clear call_id before resizing on NEED_BUFS, so retry receives without
 * replaying the reply. EMSGSIZE compatibility retry is limited to pure wait
 * and never reads error outputs.
 */
static int
door_server_wait_resizable(struct door_tls *tls, char *reply_data,
    size_t reply_size, door_desc_t *reply_desc, uint_t reply_count,
    struct door_ioc_return_shm *result)
{
    bool completed, force_full;

    completed = false;
    force_full = false;
    for (;;) {
        if (door_server_wait(tls,
            completed ? NULL : reply_data,
            completed ? 0 : reply_size,
            completed ? NULL : reply_desc,
            completed ? 0 : reply_count,
            tls->dt_request_data, tls->dt_request_capacity,
            tls->dt_request_desc, tls->dt_request_desc_capacity,
            force_full, result) == 0) {
            if ((result->dirs_return.dir_flags &
                DOOR_RETURN_F_COMPLETED) != 0) {
                completed = true;
                tls->dt_call_id = 0;
            }

            if ((result->dirs_return.dir_flags &
                DOOR_RETURN_F_NEED_BUFS) == 0)
                return (0);

#if SIZE_MAX < UINT64_MAX
            if (result->dirs_return.dir_request_size > SIZE_MAX) {
                errno = EOVERFLOW;
                return (-1);
            }
#endif
            /* Scalar FAST_RETURN has no descriptor-buffer arguments. */
            if (result->dirs_return.dir_request_desc_count != 0)
                force_full = true;

            if (door_server_resize_receive(tls,
                (size_t)result->dirs_return.dir_request_size,
                result->dirs_return.dir_request_desc_count) == -1)
                return (-1);

            continue;
        }

        /*
         * Compatibility fallback for older kernels.  On a syscall error we do
         * not trust output flags/sizes.  Only a pure wait can safely retry.
         */
        if (errno == EMSGSIZE && tls->dt_call_id == 0)
            continue;

        return (-1);
    }
}

void *
__door_server_main(void *arg)
{
    struct door_server_context *context;
    struct door_entry *entry;
    struct door_tls *tls;
    struct door_ioc_return_shm ret;
    struct door_kdesc *kernel_desc;
    door_desc_t *public_desc;
    char *request_data;
    bool have_request;
    int error;

    request_data = NULL;
    kernel_desc = NULL;
    public_desc = NULL;
    have_request = false;

    context = arg;
    entry = context->dsc_entry;
    tls = __door_tls_get(true);
    if (tls == NULL) {
        error = errno != 0 ? errno : ENOMEM;
        (void)close(context->dsc_worker_fd);
        pthread_mutex_lock(&entry->de_pool_lock);
        if (entry->de_workers_starting != 0)
            entry->de_workers_starting--;

        if (entry->de_start_error == 0)
            entry->de_start_error = error;

        entry->de_workers_exited++;
        pthread_cond_broadcast(&entry->de_pool_cv);
        pthread_mutex_unlock(&entry->de_pool_lock);
        free(context);
        errno = error;
        return (NULL);
    }

    tls->dt_entry = entry;
    tls->dt_worker_fd = context->dsc_worker_fd;
    tls->dt_pid = getpid();
    tls->dt_is_unref = false;
    tls->dt_return_error = 0;
    tls->dt_next_ready = false;
    tls->dt_exit_after_return = false;
    tls->dt_in_callback = false;
    tls->dt_reply_submitted = false;
    if (context->dsc_xcreate) {
        if (entry->de_thrsetup != NULL)
            entry->de_thrsetup(entry->de_setup_cookie);
        else
            door_xcreate_default_setup();
    }

    free(context);

    request_data = malloc(LIBDOOR_SERVER_DATA_CAP);
    kernel_desc = calloc(LIBDOOR_SERVER_DESC_CAP, sizeof(*kernel_desc));
    public_desc = calloc(LIBDOOR_SERVER_DESC_CAP, sizeof(*public_desc));
    tls->dt_request_data = request_data;
    tls->dt_request_capacity = LIBDOOR_SERVER_DATA_CAP;
    tls->dt_request_desc = kernel_desc;
    tls->dt_request_desc_capacity = LIBDOOR_SERVER_DESC_CAP;
    tls->dt_public_desc = public_desc;
    tls->dt_public_desc_capacity = LIBDOOR_SERVER_DESC_CAP;
    if (request_data == NULL || kernel_desc == NULL || public_desc == NULL) {
        error = errno != 0 ? errno : ENOMEM;
        pthread_mutex_lock(&entry->de_pool_lock);
        if (entry->de_workers_starting != 0)
            entry->de_workers_starting--;

        if (entry->de_start_error == 0)
            entry->de_start_error = error;

        pthread_cond_broadcast(&entry->de_pool_cv);
        pthread_mutex_unlock(&entry->de_pool_lock);
        errno = error;
        goto out;
    }

    /* door_return() uses the TLS-owned receive buffers directly. */

    if (door_bind_kernel(tls->dt_worker_fd, entry->de_receive_epoch) == -1) {
        error = errno;
        pthread_mutex_lock(&entry->de_pool_lock);
        if (entry->de_workers_starting != 0)
            entry->de_workers_starting--;

        if (entry->de_start_error == 0)
            entry->de_start_error = error;

        pthread_cond_broadcast(&entry->de_pool_cv);
        pthread_mutex_unlock(&entry->de_pool_lock);
        errno = error;
        goto out;
    }

    tls->dt_bound = true;
    (void)close(tls->dt_worker_fd);
    tls->dt_worker_fd = -1;
    door_pool_worker_bound(entry, tls);

    for (;;) {
        if (!have_request) {
            /* Initial wait, callback-return fallback, or recovery wait. */
            if (door_server_wait_resizable(tls, NULL, 0, NULL, 0,
                &ret) == -1) {
                if (door_server_recover(entry, tls, errno, false))
                    continue;

                break;
            }
        }

        have_request = false;

        /* RETURN can finish the previous callback without receiving a new
         * request. This includes the implicit empty reply after a callback
         * returns normally. Never dispatch its REWAIT/EXIT as an empty call. */
        if ((ret.dirs_return.dir_flags &
            (DOOR_RETURN_F_REWAIT | DOOR_RETURN_F_EXIT)) != 0) {
            tls->dt_call_id = 0;
            tls->dt_is_unref = false;
            tls->dt_cred_valid = false;
            if ((ret.dirs_return.dir_flags & DOOR_RETURN_F_EXIT) != 0) {
                tls->dt_bound = false;
                break;
            }
            continue;
        }
        if (ret.dirs_return.dir_call_id == 0) {
            errno = EPROTO;
            break;
        }

        tls->dt_call_id = ret.dirs_return.dir_call_id;
        tls->dt_is_unref = (ret.dirs_return.dir_flags & DOOR_RETURN_F_UNREF) != 0;
        tls->dt_cred_valid =
            (ret.dirs_return.dir_flags & DOOR_RETURN_F_CRED_LAZY) == 0;
        ret.dirs_return.dir_flags &= ~DOOR_RETURN_F_CRED_LAZY;
        if (tls->dt_cred_valid)
            tls->dt_cred = ret.dirs_return.dir_cred;

        if (door_pool_dispatch_begin(entry, tls)) {
            if (entry->de_pool_type == DOOR_POOL_XCREATE_PRIVATE)
                (void)__door_xcreate_launch(entry, true, NULL);
            else {
                __door_notify_factory(entry, true);
                (void)__door_launch_managed_worker(entry, true);
            }
        }

        if (!tls->dt_is_unref)
            __door_desc_import(tls->dt_public_desc, tls->dt_request_desc,
                ret.dirs_return.dir_request_desc_count);

        tls->dt_return_error = 0;
        tls->dt_next_ready = false;
        tls->dt_reply_submitted = false;
        tls->dt_in_callback = true;
        if (tls->dt_is_unref) {
            entry->de_proc(entry->de_cookie, DOOR_UNREF_DATA, 0, NULL, 0);
        } else if ((ret.dirs_return.dir_flags & DOOR_RETURN_F_SHM) != 0) {
            /*
             * The pointer is valid only in this server process and was
             * bounds/ownership validated by doorfs.  Preserve the normal
             * callback ABI: SHM request data simply arrives as data/size.
             */
            entry->de_proc(entry->de_cookie,
                (char *)(uintptr_t)ret.dirs_shm_ptr,
                (size_t)ret.dirs_shm.disr_size, NULL, 0);
        } else {
            entry->de_proc(entry->de_cookie, tls->dt_request_data,
                (size_t)ret.dirs_return.dir_request_size,
                ret.dirs_return.dir_request_desc_count == 0 ? NULL :
                tls->dt_public_desc,
                ret.dirs_return.dir_request_desc_count);
        }

        tls->dt_in_callback = false;

        if (!tls->dt_reply_submitted) {
            /*
             * Compatibility fallback: a callback that returns without
             * door_return() gets an empty reply on the next server wait.
             */
            door_pool_callback_end(entry, tls);
            continue;
        }


        /* door_return() ended callback accounting before entering the kernel. */
        if (tls->dt_exit_after_return) {
            tls->dt_exit_after_return = false;
            break;
        }

        if (tls->dt_return_error != 0) {
            error = tls->dt_return_error;
            tls->dt_return_error = 0;
            tls->dt_next_ready = false;
            if (door_server_recover(entry, tls, error, true))
                continue;

            break;
        }

        if (!tls->dt_next_ready) {
            if ((tls->dt_next_return.dirs_return.dir_flags &
                DOOR_RETURN_F_REWAIT) != 0) {
                tls->dt_call_id = 0;
                tls->dt_is_unref = false;
                continue;
            }

            errno = EPROTO;
            break;
        }

        ret.dirs_return.dir_call_id =
            tls->dt_next_return.dirs_return.dir_call_id;
        ret.dirs_return.dir_flags =
            tls->dt_next_return.dirs_return.dir_flags;
        ret.dirs_return.dir_request_size =
            tls->dt_next_return.dirs_return.dir_request_size;
        ret.dirs_return.dir_request_desc_count =
            tls->dt_next_return.dirs_return.dir_request_desc_count;
        if ((ret.dirs_return.dir_flags & DOOR_RETURN_F_CRED_LAZY) == 0)
            ret.dirs_return.dir_cred =
                tls->dt_next_return.dirs_return.dir_cred;

        if ((ret.dirs_return.dir_flags & DOOR_RETURN_F_SHM) != 0) {
            ret.dirs_shm = tls->dt_next_return.dirs_shm;
            ret.dirs_shm_ptr = tls->dt_next_return.dirs_shm_ptr;
        }

        tls->dt_next_ready = false;
        have_request = true;
        continue;
    }

out:
    free(tls->dt_public_desc);
    free(tls->dt_request_desc);
    free(tls->dt_request_data);
    tls->dt_public_desc = NULL;
    tls->dt_public_desc_capacity = 0;
    tls->dt_request_data = NULL;
    tls->dt_request_capacity = 0;
    tls->dt_request_desc = NULL;
    tls->dt_request_desc_capacity = 0;
    if (tls->dt_bound)
        (void)__door_syscall(tls->dt_call_id != 0 ?
            DOOR_SC_WORKER_EXIT : DOOR_SC_UNBIND, 0, 0, 0, 0, 0);

    tls->dt_bound = false;
    if (tls->dt_worker_fd >= 0)
        (void)close(tls->dt_worker_fd);

    tls->dt_worker_fd = -1;
    tls->dt_entry = NULL;
    tls->dt_call_id = 0;
    tls->dt_is_unref = false;
    tls->dt_exit_after_return = false;
    door_pool_worker_exited(entry, tls);
    return (NULL);
}

void
__door_notify_factory(struct door_entry *entry, bool depletion)
{
    door_server_func_t *factory;
    door_info_t info;

    pthread_mutex_lock(&__door_lock);
    factory = __door_server_factory;
    pthread_mutex_unlock(&__door_lock);
    if (factory == NULL)
        return;

    if (entry->de_pool_type == DOOR_POOL_SHARED) {
        factory(NULL);
        return;
    }

    memset(&info, 0, sizeof(info));
    info.di_target = getpid();
    info.di_proc = (door_ptr_t)(uintptr_t)entry->de_proc;
    info.di_data = (door_ptr_t)(uintptr_t)entry->de_cookie;
    info.di_attributes = entry->de_attributes | DOOR_LOCAL;
    if (depletion)
        info.di_attributes |= DOOR_DEPLETION_CB;

    factory(&info);
}

int
__door_launch_managed_worker(struct door_entry *entry, bool depletion)
{
    struct door_server_context *context;
    pthread_t thread;
    int error, worker_fd;

    worker_fd = dup(entry->de_fd);
    if (worker_fd == -1)
        return (-1);

    context = calloc(1, sizeof(*context));
    if (context == NULL) {
        error = errno;
        (void)close(worker_fd);
        errno = error;
        return (-1);
    }

    context->dsc_entry = entry;
    context->dsc_worker_fd = worker_fd;
    context->dsc_xcreate = false;

    pthread_mutex_lock(&entry->de_pool_lock);
    if (entry->de_pool_stopping) {
        pthread_mutex_unlock(&entry->de_pool_lock);
        free(context);
        (void)close(worker_fd);
        errno = EBADF;
        return (-1);
    }

    entry->de_workers_starting++;
    pthread_mutex_unlock(&entry->de_pool_lock);

    error = pthread_create(&thread, NULL, __door_server_main, context);
    if (error != 0) {
        pthread_mutex_lock(&entry->de_pool_lock);
        if (entry->de_workers_starting != 0)
            entry->de_workers_starting--;

        entry->de_depletion_in_progress = false;
        pthread_cond_broadcast(&entry->de_pool_cv);
        pthread_mutex_unlock(&entry->de_pool_lock);
        free(context);
        (void)close(worker_fd);
        errno = error;
        return (-1);
    }

    (void)pthread_detach(thread);
    (void)depletion;
    return (0);
}

int
__door_spawn_server(struct door_entry *entry)
{
    __door_notify_factory(entry, false);
    return (__door_launch_managed_worker(entry, false));
}

int
door_return(char *data_ptr, size_t data_size, door_desc_t *desc,
    uint_t desc_count)
{
    struct door_tls *tls;
    struct door_entry *entry;

    tls = __door_tls_get(false);
    if (tls == NULL || tls->dt_entry == NULL || !tls->dt_in_callback ||
        tls->dt_reply_submitted ||
        (data_size != 0 && data_ptr == NULL) ||
        (desc_count != 0 && desc == NULL) ||
        (tls->dt_is_unref && (data_size != 0 || desc_count != 0))) {
        errno = EINVAL;
        return (-1);
    }

    entry = tls->dt_entry;
    tls->dt_reply_submitted = true;

    /*
     * ONEWAY has no reply channel.  Keep existing callbacks reusable by
     * treating any door_return() payload as intentionally discarded and send
     * only the server-completion token to the kernel.
     */
    if ((entry->de_attributes & DOOR_ONEWAY) != 0) {
        data_ptr = NULL;
        data_size = 0;
        desc = NULL;
        desc_count = 0;
    }

    /*
     * Keep the callback frame alive until RETURN consumes its reply pointers.
     * Success may stage the next request, or report EXIT/REWAIT without one.
     */
    door_pool_callback_end(entry, tls);
    if (door_server_wait_resizable(tls, data_ptr, data_size, desc,
        desc_count, &tls->dt_next_return) == -1) {
        tls->dt_return_error = errno;
        tls->dt_next_ready = false;
    } else if ((tls->dt_next_return.dirs_return.dir_flags &
        DOOR_RETURN_F_EXIT) != 0) {
        /*
         * The current ONEWAY completion was accepted, but revoke removed
         * this worker binding instead of entering another wait.  This is a
         * successful door_return() for the callback and a graceful worker
         * termination condition for the pool.
         */
        tls->dt_return_error = 0;
        tls->dt_next_ready = false;
        tls->dt_exit_after_return = true;
        tls->dt_bound = false;
    } else if ((tls->dt_next_return.dirs_return.dir_flags &
        DOOR_RETURN_F_REWAIT) != 0) {
        tls->dt_return_error = 0;
        tls->dt_next_ready = false;
    } else {
        tls->dt_return_error = 0;
        tls->dt_next_ready = true;
    }

    /*
     * The callback can unwind after its reply was consumed. Only dt_next_ready
     * means a request is staged; EXIT/REWAIT follow the worker's separate paths.
     */
    if (tls->dt_return_error != 0)
        return (-1);

    return (0);
}

/* Failure preserves callback ownership so it can return a local reply. */
static int
door_forward_impl(int target_fd, const char *data, size_t size, int ool_fd,
    const door_forward_resource_t *resources, uint_t count, bool vector)
{
    struct door_ioc_forward_resources record;
    struct door_ioc_forward *arg = &record.difr_forward;
    struct door_tls *tls;

    tls = __door_tls_get(false);
    if (tls == NULL || tls->dt_entry == NULL || !tls->dt_in_callback ||
        tls->dt_reply_submitted || tls->dt_is_unref || target_fd < 0 ||
        (size != 0 && data == NULL)) {
        errno = EINVAL;
        return (-1);
    }

    if (count > DOOR_RECEIVE_MAX_DESC) {
        errno = E2BIG;
        return (-1);
    }
    if (count != 0 && resources == NULL) {
        errno = EINVAL;
        return (-1);
    }
    /* The kernel snapshots the vector once, pins files and validates types. */
    memset(&record, 0, sizeof(record));
    arg->dif_version = DOOR_ABI_VERSION;
    arg->dif_target_fd = target_fd;
    if (ool_fd >= 0) {
        arg->dif_flags = DOOR_FORWARD_F_OOL;
        arg->dif_reserved = (uint32_t)ool_fd;
    }
    arg->dif_call_id = tls->dt_call_id;
    arg->dif_request_ptr = (uintptr_t)data;
    arg->dif_request_size = size;
    record.difr_resources_ptr = count != 0 ? (uintptr_t)resources : 0;
    record.difr_count = count;
    if (__door_syscall(vector ? DOOR_SC_FORWARD_RESOURCES : DOOR_SC_FORWARD,
        (long)(uintptr_t)&record, 0, 0, 0, 0) == -1)
        return (-1);

    tls->dt_reply_submitted = true;
    door_pool_callback_end(tls->dt_entry, tls);
    memset(&tls->dt_next_return, 0, sizeof(tls->dt_next_return));
    tls->dt_next_return.dirs_return.dir_flags = DOOR_RETURN_F_REWAIT;
    tls->dt_next_ready = false;
    tls->dt_return_error = 0;
    return (0);
}

int
door_forward(int target_fd, const char *data, size_t size)
{
    return (door_forward_impl(target_fd, data, size, -1, NULL, 0, false));
}

int
door_forward_ool(int target_fd, const char *data, size_t size, int ool_fd)
{
    if (ool_fd < 0) {
        errno = EINVAL;
        return (-1);
    }
    return (door_forward_impl(target_fd, data, size, ool_fd, NULL, 0, false));
}

int
door_forward_resources(int target_fd, const char *data, size_t size,
    const door_forward_resource_t *resources, uint_t count)
{
    return (door_forward_impl(target_fd, data, size, -1, resources, count, true));
}

/* Acceptance-only forward: metadata/vector are input, never receive outputs. */
int
door_forward_ool_consumev(int target, const void *data, size_t size,
    const door_ool_source_t *sources, uint_t source_count,
    const door_forward_resource_t *resources, uint_t count)
{
    struct door_ioc_forward_oolv record;
    struct door_ool_range ranges[DOOR_OOL_CONSUMEV_MAX];
    struct door_ioc_forward_resources *vector = &record.difov_forward;
    struct door_ioc_forward *arg = &vector->difr_forward;
    struct door_tls *tls;

    tls = __door_tls_get(false);
    if (tls == NULL || tls->dt_entry == NULL || !tls->dt_in_callback ||
        tls->dt_reply_submitted || tls->dt_is_unref || target < 0 ||
        (size != 0 && data == NULL) || (source_count != 0 && sources == NULL)) {
        errno = EINVAL;
        return (-1);
    }
    if (size > DOOR_FORWARD_DATA_MAX) {
        errno = EMSGSIZE;
        return (-1);
    }
    if (source_count > DOOR_OOL_CONSUMEV_MAX || count > DOOR_RECEIVE_MAX_DESC - source_count) {
        errno = E2BIG;
        return (-1);
    }
    if (count != 0 && resources == NULL) {
        errno = EINVAL;
        return (-1);
    }
    for (uint_t i = 0; i < source_count; i++)
        ranges[i] = (struct door_ool_range){ (uintptr_t)sources[i].dos_addr, sources[i].dos_size };
    memset(&record, 0, sizeof(record));
    arg->dif_version = DOOR_ABI_VERSION;
    arg->dif_target_fd = target;
    arg->dif_call_id = tls->dt_call_id;
    arg->dif_request_ptr = (uintptr_t)data;
    arg->dif_request_size = size;
    vector->difr_resources_ptr = count != 0 ? (uintptr_t)resources : 0;
    vector->difr_count = count;
    record.difov_ranges = (uintptr_t)ranges;
    record.difov_count = source_count;
    if (__door_syscall(DOOR_SC_FORWARD_OOL_CONSUMEV,
        (long)(uintptr_t)&record, 0, 0, 0, 0) == -1)
        return (-1);
    tls->dt_reply_submitted = true;
    door_pool_callback_end(tls->dt_entry, tls);
    memset(&tls->dt_next_return, 0, sizeof(tls->dt_next_return));
    tls->dt_next_return.dirs_return.dir_flags = DOOR_RETURN_F_REWAIT;
    tls->dt_next_ready = false;
    tls->dt_return_error = 0;
    return (0);
}

int
door_forward_ool_consume(int target, const void *data, size_t size,
    void *source, size_t source_size,
    const door_forward_resource_t *resources, uint_t count)
{
    struct door_ioc_forward_ool record;
    struct door_ioc_forward_resources *vector = &record.difo_forward;
    struct door_ioc_forward *arg = &vector->difr_forward;
    struct door_tls *tls;

    tls = __door_tls_get(false);
    if (tls == NULL || tls->dt_entry == NULL || !tls->dt_in_callback ||
        tls->dt_reply_submitted || tls->dt_is_unref || target < 0 ||
        (size != 0 && data == NULL) || (source_size != 0 && source == NULL) ||
        (uintptr_t)source > UINTPTR_MAX - source_size) {
        errno = EINVAL;
        return (-1);
    }
    if (size > DOOR_FORWARD_DATA_MAX || source_size > DOOR_OOL_MAX_SIZE) {
        errno = EMSGSIZE;
        return (-1);
    }
    if (count >= DOOR_RECEIVE_MAX_DESC) {
        errno = E2BIG;
        return (-1);
    }
    if (count != 0 && resources == NULL) {
        errno = EINVAL;
        return (-1);
    }
    memset(&record, 0, sizeof(record));
    arg->dif_version = DOOR_ABI_VERSION;
    arg->dif_target_fd = target;
    arg->dif_call_id = tls->dt_call_id;
    arg->dif_request_ptr = (uintptr_t)data;
    arg->dif_request_size = size;
    vector->difr_resources_ptr = count != 0 ? (uintptr_t)resources : 0;
    vector->difr_count = count;
    record.difo_source = (uintptr_t)source;
    record.difo_size = source_size;
    if (__door_syscall(DOOR_SC_FORWARD_OOL_CONSUME,
        (long)(uintptr_t)&record, 0, 0, 0, 0) == -1)
        return (-1);
    tls->dt_reply_submitted = true;
    door_pool_callback_end(tls->dt_entry, tls);
    memset(&tls->dt_next_return, 0, sizeof(tls->dt_next_return));
    tls->dt_next_return.dirs_return.dir_flags = DOOR_RETURN_F_REWAIT;
    tls->dt_next_ready = false;
    tls->dt_return_error = 0;
    return (0);
}

/* Export succeeds without unwinding the C callback. Return from it promptly;
 * request bytes and credential caches remain callback-local borrowed state. */
int
door_reply_export(void)
{
    struct door_ioc_reply_export arg;
    struct door_tls *tls;
    int fd;

    tls = __door_tls_get(false);
    if (tls == NULL || tls->dt_entry == NULL || !tls->dt_in_callback ||
        tls->dt_reply_submitted || tls->dt_is_unref) {
        errno = EINVAL;
        return (-1);
    }

    memset(&arg, 0, sizeof(arg));
    arg.dire_version = DOOR_ABI_VERSION;
    arg.dire_call_id = tls->dt_call_id;
    fd = (int)__door_syscall(DOOR_SC_REPLY_EXPORT, (long)(uintptr_t)&arg,
        0, 0, 0, 0);
    if (fd == -1)
        return (-1);

    tls->dt_reply_submitted = true;
    door_pool_callback_end(tls->dt_entry, tls);
    memset(&tls->dt_next_return, 0, sizeof(tls->dt_next_return));
    tls->dt_next_return.dirs_return.dir_flags = DOOR_RETURN_F_REWAIT;
    tls->dt_next_ready = false;
    tls->dt_return_error = 0;
    return (fd);
}

int
door_reply_send(int fd, int status, const void *data, size_t size)
{
    struct door_ioc_reply_send arg;

    if (fd < 0 || status < 0 || (status != 0 && size != 0) ||
        (size != 0 && data == NULL)) {
        errno = EINVAL;
        return (-1);
    }

    memset(&arg, 0, sizeof(arg));
    arg.dirs_version = DOOR_ABI_VERSION;
    arg.dirs_status = status;
    arg.dirs_ptr = (uintptr_t)data;
    arg.dirs_size = size;
    return ((int)__door_syscall(DOOR_SC_REPLY_SEND, fd,
        (long)(uintptr_t)&arg, 0, 0, 0));
}

int
door_reply_send_fds(int fd, int status, const void *data, size_t size,
    const door_desc_t *descriptors, uint_t count)
{
    struct door_ioc_reply_send_desc arg;
    struct door_kdesc *native;
    uint32_t native_count;
    int result, saved;

    if (fd < 0 || status < 0 || (status != 0 && (size != 0 || count != 0)) ||
        (size != 0 && data == NULL)) {
        errno = EINVAL;
        return (-1);
    }
    if (count > DOOR_RECEIVE_MAX_DESC) {
        errno = E2BIG;
        return (-1);
    }
    if (__door_desc_export(descriptors, count, &native, &native_count) == -1)
        return (-1);
    memset(&arg, 0, sizeof(arg));
    arg.dirsd_reply.dirs_version = DOOR_ABI_VERSION;
    arg.dirsd_reply.dirs_status = status;
    arg.dirsd_reply.dirs_ptr = (uintptr_t)data;
    arg.dirsd_reply.dirs_size = size;
    arg.dirsd_desc_ptr = (uintptr_t)native;
    arg.dirsd_count = native_count;
    result = (int)__door_syscall(DOOR_SC_REPLY_SEND_DESC, fd,
        (long)(uintptr_t)&arg, 0, 0, 0);
    saved = errno;
    free(native);
    errno = saved;
    return (result);
}

/* Unlike fused RETURN, this acceptance-only transaction never receives the
 * next request. Keep callback accounting and borrowed request buffers alive
 * on failure; on success the normal worker loop performs a clean re-wait. */
int
door_return_ool_consumev(const void *data, size_t size,
    const door_ool_source_t *sources, uint_t source_count,
    const door_desc_t *descriptors, uint_t count)
{
    struct door_ioc_return_oolv arg;
    struct door_ool_range ranges[DOOR_OOL_CONSUMEV_MAX];
    struct door_kdesc *native;
    struct door_tls *tls;
    uint32_t native_count;
    int result, saved;

    tls = __door_tls_get(false);
    if (tls == NULL || tls->dt_entry == NULL || !tls->dt_in_callback ||
        tls->dt_reply_submitted || tls->dt_is_unref ||
        (size != 0 && data == NULL) || (source_count != 0 && sources == NULL)) {
        errno = EINVAL;
        return (-1);
    }
    if ((tls->dt_entry->de_attributes & DOOR_ONEWAY) != 0) {
        errno = ENOTSUP;
        return (-1);
    }
    if (size > DOOR_FORWARD_DATA_MAX) {
        errno = EMSGSIZE;
        return (-1);
    }
    if (source_count > DOOR_OOL_CONSUMEV_MAX || count > DOOR_RECEIVE_MAX_DESC - source_count) {
        errno = E2BIG;
        return (-1);
    }
    for (uint_t i = 0; i < source_count; i++)
        ranges[i] = (struct door_ool_range){ (uintptr_t)sources[i].dos_addr, sources[i].dos_size };
    if (__door_desc_export(descriptors, count, &native, &native_count) == -1)
        return (-1);
    memset(&arg, 0, sizeof(arg));
    arg.dirtv_call_id = tls->dt_call_id;
    arg.dirtv_reply.dirov_reply.dirsd_reply.dirs_version = DOOR_ABI_VERSION;
    arg.dirtv_reply.dirov_reply.dirsd_reply.dirs_ptr = (uintptr_t)data;
    arg.dirtv_reply.dirov_reply.dirsd_reply.dirs_size = size;
    arg.dirtv_reply.dirov_reply.dirsd_desc_ptr = (uintptr_t)native;
    arg.dirtv_reply.dirov_reply.dirsd_count = native_count;
    arg.dirtv_reply.dirov_ranges = (uintptr_t)ranges;
    arg.dirtv_reply.dirov_count = source_count;
    result = (int)__door_syscall(DOOR_SC_RETURN_OOL_CONSUMEV,
        (long)(uintptr_t)&arg, 0, 0, 0, 0);
    saved = errno;
    free(native);
    errno = saved;
    if (result == -1)
        return (-1);
    tls->dt_reply_submitted = true;
    door_pool_callback_end(tls->dt_entry, tls);
    memset(&tls->dt_next_return, 0, sizeof(tls->dt_next_return));
    tls->dt_next_return.dirs_return.dir_flags = DOOR_RETURN_F_REWAIT;
    tls->dt_next_ready = false;
    tls->dt_return_error = 0;
    return (0);
}

int
door_return_ool_consume(const void *data, size_t size, void *source,
    size_t source_size, const door_desc_t *descriptors, uint_t count)
{
    struct door_ioc_return_ool arg;
    struct door_kdesc *native;
    struct door_tls *tls;
    uint32_t native_count;
    int result, saved;

    tls = __door_tls_get(false);
    if (tls == NULL || tls->dt_entry == NULL || !tls->dt_in_callback ||
        tls->dt_reply_submitted || tls->dt_is_unref ||
        (size != 0 && data == NULL) || (source_size != 0 && source == NULL) ||
        (uintptr_t)source > UINTPTR_MAX - source_size) {
        errno = EINVAL;
        return (-1);
    }
    if ((tls->dt_entry->de_attributes & DOOR_ONEWAY) != 0) {
        errno = ENOTSUP;
        return (-1);
    }
    if (size > DOOR_FORWARD_DATA_MAX || source_size > DOOR_OOL_MAX_SIZE) {
        errno = EMSGSIZE;
        return (-1);
    }
    if (count >= DOOR_RECEIVE_MAX_DESC) {
        errno = E2BIG;
        return (-1);
    }
    if (__door_desc_export(descriptors, count, &native, &native_count) == -1)
        return (-1);
    memset(&arg, 0, sizeof(arg));
    arg.dirt_call_id = tls->dt_call_id;
    arg.dirt_reply.diroo_reply.dirsd_reply.dirs_version = DOOR_ABI_VERSION;
    arg.dirt_reply.diroo_reply.dirsd_reply.dirs_ptr = (uintptr_t)data;
    arg.dirt_reply.diroo_reply.dirsd_reply.dirs_size = size;
    arg.dirt_reply.diroo_reply.dirsd_desc_ptr = (uintptr_t)native;
    arg.dirt_reply.diroo_reply.dirsd_count = native_count;
    arg.dirt_reply.diroo_source = (uintptr_t)source;
    arg.dirt_reply.diroo_size = source_size;
    result = (int)__door_syscall(DOOR_SC_RETURN_OOL_CONSUME,
        (long)(uintptr_t)&arg, 0, 0, 0, 0);
    saved = errno;
    free(native);
    errno = saved;
    if (result == -1)
        return (-1);
    tls->dt_reply_submitted = true;
    door_pool_callback_end(tls->dt_entry, tls);
    memset(&tls->dt_next_return, 0, sizeof(tls->dt_next_return));
    tls->dt_next_return.dirs_return.dir_flags = DOOR_RETURN_F_REWAIT;
    tls->dt_next_ready = false;
    tls->dt_return_error = 0;
    return (0);
}

int
door_return_cap_array(const void *data, size_t size,
    const door_cap_array_entry_t *entries, uint_t count)
{
    struct door_ioc_return_cap_array arg;
    struct door_tls *tls = __door_tls_get(false);
    int result;

    if (tls == NULL || tls->dt_entry == NULL || !tls->dt_in_callback ||
        tls->dt_reply_submitted || tls->dt_is_unref ||
        (size != 0 && data == NULL) || (count == 0) != (entries == NULL)) {
        errno = EINVAL;
        return (-1);
    }
    if ((tls->dt_entry->de_attributes & DOOR_ONEWAY) != 0) {
        errno = ENOTSUP;
        return (-1);
    }
    if (count > DOOR_CAP_ARRAY_MAX) {
        errno = E2BIG;
        return (-1);
    }
    if (size > DOOR_FORWARD_DATA_MAX) {
        errno = EMSGSIZE;
        return (-1);
    }
    memset(&arg, 0, sizeof(arg));
    arg.dirtca_call_id = tls->dt_call_id;
    arg.dirtca_reply.dirca_version = DOOR_ABI_VERSION;
    arg.dirtca_reply.dirca_data = (uintptr_t)data;
    arg.dirtca_reply.dirca_size = size;
    arg.dirtca_reply.dirca_entries = (uintptr_t)entries;
    arg.dirtca_reply.dirca_count = count;
    result = (int)__door_syscall(DOOR_SC_RETURN_CAP_ARRAY,
        (long)(uintptr_t)&arg, 0, 0, 0, 0);
    if (result == -1)
        return (-1);
    tls->dt_reply_submitted = true;
    door_pool_callback_end(tls->dt_entry, tls);
    memset(&tls->dt_next_return, 0, sizeof(tls->dt_next_return));
    tls->dt_next_return.dirs_return.dir_flags = DOOR_RETURN_F_REWAIT;
    tls->dt_next_ready = false;
    tls->dt_return_error = 0;
    return (0);
}

int
door_forward_cap_array(int target, const void *data, size_t size,
    const door_cap_array_entry_t *entries, uint_t count)
{
    struct door_ioc_forward_cap_array arg;
    struct door_tls *tls = __door_tls_get(false);
    int result;

    if (tls == NULL || tls->dt_entry == NULL || !tls->dt_in_callback ||
        tls->dt_reply_submitted || tls->dt_is_unref || target < 0 ||
        (size != 0 && data == NULL) || (count == 0) != (entries == NULL)) {
        errno = EINVAL;
        return (-1);
    }
    if ((tls->dt_entry->de_attributes & DOOR_ONEWAY) != 0) {
        errno = ENOTSUP;
        return (-1);
    }
    if (count > DOOR_CAP_ARRAY_MAX) {
        errno = E2BIG;
        return (-1);
    }
    if (size > DOOR_FORWARD_DATA_MAX) {
        errno = EMSGSIZE;
        return (-1);
    }
    memset(&arg, 0, sizeof(arg));
    arg.difca_forward.dif_call_id = tls->dt_call_id;
    arg.difca_forward.dif_target_fd = target;
    arg.difca_forward.dif_version = DOOR_ABI_VERSION;
    arg.difca_forward.dif_request_ptr = (uintptr_t)data;
    arg.difca_forward.dif_request_size = size;
    arg.difca_entries = (uintptr_t)entries;
    arg.difca_count = count;
    result = (int)__door_syscall(DOOR_SC_FORWARD_CAP_ARRAY,
        (long)(uintptr_t)&arg, 0, 0, 0, 0);
    if (result == -1)
        return (-1);
    tls->dt_reply_submitted = true;
    door_pool_callback_end(tls->dt_entry, tls);
    memset(&tls->dt_next_return, 0, sizeof(tls->dt_next_return));
    tls->dt_next_return.dirs_return.dir_flags = DOOR_RETURN_F_REWAIT;
    tls->dt_next_ready = false;
    tls->dt_return_error = 0;
    return (0);
}

int
door_reply_send_ool_consumev(int fd, const void *data, size_t size,
    const door_ool_source_t *sources, uint_t source_count,
    const door_desc_t *descriptors, uint_t count)
{
    struct door_ool_range ranges[DOOR_OOL_CONSUMEV_MAX];
    struct door_ioc_reply_oolv arg;
    struct door_kdesc *native;
    uint32_t native_count;
    int result, saved;

    if (fd < 0 || (size != 0 && data == NULL) ||
        (source_count != 0 && sources == NULL)) { errno = EINVAL; return (-1); }
    if (source_count > DOOR_OOL_CONSUMEV_MAX || count > DOOR_RECEIVE_MAX_DESC - source_count) {
        errno = E2BIG; return (-1);
    }
    if (size > DOOR_FORWARD_DATA_MAX) { errno = EMSGSIZE; return (-1); }
    for (uint_t i = 0; i < source_count; i++) {
        ranges[i] = (struct door_ool_range){ (uintptr_t)sources[i].dos_addr, sources[i].dos_size };
    }
    if (__door_desc_export(descriptors, count, &native, &native_count) == -1)
        return (-1);
    memset(&arg, 0, sizeof(arg));
    arg.dirov_reply.dirsd_reply.dirs_version = DOOR_ABI_VERSION;
    arg.dirov_reply.dirsd_reply.dirs_ptr = (uintptr_t)data;
    arg.dirov_reply.dirsd_reply.dirs_size = size;
    arg.dirov_reply.dirsd_desc_ptr = (uintptr_t)native;
    arg.dirov_reply.dirsd_count = native_count;
    arg.dirov_ranges = (uintptr_t)ranges;
    arg.dirov_count = source_count;
    result = (int)__door_syscall(DOOR_SC_REPLY_OOL_CONSUMEV, fd,
        (long)(uintptr_t)&arg, 0, 0, 0);
    saved = errno;
    free(native);
    errno = saved;
    return (result);
}

int
door_reply_send_ool_consume(int fd, const void *data, size_t size,
    void *source, size_t source_size, const door_desc_t *descriptors, uint_t count)
{
    struct door_ioc_reply_ool arg;
    struct door_kdesc *native;
    uint32_t native_count;
    int result, saved;

    if (fd < 0 || (size != 0 && data == NULL) ||
        (source_size != 0 && source == NULL) ||
        (uintptr_t)source > UINTPTR_MAX - source_size) {
        errno = EINVAL; return (-1);
    }
    if (size > DOOR_FORWARD_DATA_MAX || source_size > DOOR_OOL_MAX_SIZE) {
        errno = EMSGSIZE; return (-1);
    }
    if (count >= DOOR_RECEIVE_MAX_DESC) { errno = E2BIG; return (-1); }
    if (__door_desc_export(descriptors, count, &native, &native_count) == -1)
        return (-1);
    memset(&arg, 0, sizeof(arg));
    arg.diroo_reply.dirsd_reply.dirs_version = DOOR_ABI_VERSION;
    arg.diroo_reply.dirsd_reply.dirs_ptr = (uintptr_t)data;
    arg.diroo_reply.dirsd_reply.dirs_size = size;
    arg.diroo_reply.dirsd_desc_ptr = (uintptr_t)native;
    arg.diroo_reply.dirsd_count = native_count;
    arg.diroo_source = (uintptr_t)source;
    arg.diroo_size = source_size;
    result = (int)__door_syscall(DOOR_SC_REPLY_OOL_CONSUME, fd,
        (long)(uintptr_t)&arg, 0, 0, 0);
    saved = errno;
    free(native);
    errno = saved;
    return (result);
}

int
door_reply_send_cap_array(int fd, const void *data, size_t size,
    const door_cap_array_entry_t *entries, uint_t count)
{
    struct door_ioc_reply_cap_array arg;

    if (fd < 0 || (size != 0 && data == NULL) || (count == 0) != (entries == NULL)) {
        errno = EINVAL;
        return (-1);
    }
    if (count > DOOR_CAP_ARRAY_MAX) {
        errno = E2BIG;
        return (-1);
    }
    if (size > DOOR_FORWARD_DATA_MAX) {
        errno = EMSGSIZE;
        return (-1);
    }
    memset(&arg, 0, sizeof(arg));
    arg.dirca_version = DOOR_ABI_VERSION;
    arg.dirca_data = (uintptr_t)data;
    arg.dirca_size = size;
    arg.dirca_entries = (uintptr_t)entries;
    arg.dirca_count = count;
    return ((int)__door_syscall(DOOR_SC_REPLY_CAP_ARRAY, fd,
        (long)(uintptr_t)&arg, 0, 0, 0));
}

int
door_reply_watch(int fd, door_reply_status_t *status)
{
    struct door_ioc_reply_watch arg;
    if (fd < 0 || status == NULL) {
        errno = EINVAL;
        return (-1);
    }
    memset(&arg, 0, sizeof(arg));
    arg.dirw_version = DOOR_ABI_VERSION;
    if (__door_syscall(DOOR_SC_REPLY_WATCH, fd, (long)(uintptr_t)&arg,
        0, 0, 0) == -1)
        return (-1);
    status->drs_state = arg.dirw_state;
    status->drs_error = arg.dirw_error;
    return (0);
}

int
door_endpoint_watch(int fd)
{
    struct door_ioc_endpoint_watch arg = { .diew_version = DOOR_ABI_VERSION,
        .diew_flags = DOOR_ENDPOINT_WATCH_CREATE };
    if (fd < 0) {
        errno = EINVAL;
        return (-1);
    }
    return ((int)__door_syscall(DOOR_SC_ENDPOINT_WATCH, fd,
        (long)(uintptr_t)&arg, 0, 0, 0));
}

int
door_endpoint_status(int fd, door_endpoint_status_t *status)
{
    struct door_ioc_endpoint_watch arg = { .diew_version = DOOR_ABI_VERSION };
    if (fd < 0 || status == NULL) {
        errno = EINVAL;
        return (-1);
    }
    if (__door_syscall(DOOR_SC_ENDPOINT_WATCH, fd,
        (long)(uintptr_t)&arg, 0, 0, 0) == -1)
        return (-1);
    status->des_state = arg.diew_state;
    status->des_error = arg.diew_error;
    return (0);
}

int
door_client_issuance(int fd, uint64_t *issued)
{
    struct door_ioc_no_senders_sync arg = { .dins_version = DOOR_ABI_VERSION,
        .dins_flags = DOOR_NO_SENDERS_SYNC_ISSUANCE };
    if (fd < 0 || issued == NULL) { errno = EINVAL; return (-1); }
    if (__door_syscall(DOOR_SC_NO_SENDERS_SYNC, fd, (long)(uintptr_t)&arg, 0, 0, 0) == -1)
        return (-1);
    *issued = arg.dins_issued;
    return (0);
}

int
door_no_senders_watch_sync(int fd, uint64_t sync)
{
    struct door_ioc_no_senders_sync arg = { .dins_version = DOOR_ABI_VERSION,
        .dins_flags = DOOR_NO_SENDERS_SYNC_CREATE, .dins_sync = sync };
    if (fd < 0) { errno = EINVAL; return (-1); }
    return ((int)__door_syscall(DOOR_SC_NO_SENDERS_SYNC, fd, (long)(uintptr_t)&arg, 0, 0, 0));
}

int
door_no_senders_status_sync(int fd, door_no_senders_sync_status_t *status)
{
    struct door_ioc_no_senders_sync arg = { .dins_version = DOOR_ABI_VERSION };
    if (fd < 0 || status == NULL) { errno = EINVAL; return (-1); }
    if (__door_syscall(DOOR_SC_NO_SENDERS_SYNC, fd, (long)(uintptr_t)&arg, 0, 0, 0) == -1)
        return (-1);
    *status = (door_no_senders_sync_status_t){
        .dnss_status = { .dns_state = arg.dins_state, .dns_error = arg.dins_error,
            .dns_generation = arg.dins_generation, .dns_clients = arg.dins_clients },
        .dnss_issued = arg.dins_issued, .dnss_sync = arg.dins_sync,
        .dnss_event_issued = arg.dins_event_issued };
    return (0);
}

int
door_client_export(int fd, uint_t flags)
{
    struct door_ioc_client_export arg = { .dice_version = DOOR_ABI_VERSION,
        .dice_flags = flags };
    if (fd < 0 || (flags & ~DOOR_CLIENT_NO_PASS) != 0) {
        errno = EINVAL;
        return (-1);
    }
    return ((int)__door_syscall(DOOR_SC_CLIENT_EXPORT, fd,
        (long)(uintptr_t)&arg, 0, 0, 0));
}

int
door_no_senders_watch(int fd)
{
    struct door_ioc_no_senders_watch arg = { .dins_version = DOOR_ABI_VERSION,
        .dins_flags = DOOR_NO_SENDERS_WATCH_CREATE };
    if (fd < 0) {
        errno = EINVAL;
        return (-1);
    }
    return ((int)__door_syscall(DOOR_SC_NO_SENDERS_WATCH, fd,
        (long)(uintptr_t)&arg, 0, 0, 0));
}

int
door_no_senders_status(int fd, door_no_senders_status_t *status)
{
    struct door_ioc_no_senders_watch arg = { .dins_version = DOOR_ABI_VERSION };
    if (fd < 0 || status == NULL) {
        errno = EINVAL;
        return (-1);
    }
    if (__door_syscall(DOOR_SC_NO_SENDERS_WATCH, fd,
        (long)(uintptr_t)&arg, 0, 0, 0) == -1)
        return (-1);
    status->dns_state = arg.dins_state;
    status->dns_error = arg.dins_error;
    status->dns_generation = arg.dins_generation;
    status->dns_clients = arg.dins_clients;
    status->dns_reserved = 0;
    return (0);
}

static int
door_receive_create_impl(uint_t attributes, uint_t mode)
{
    if ((attributes & ~(DOOR_ALLOW_FORWARD | DOOR_CROSS_JAIL |
        DOOR_NO_CANCEL)) != 0) {
        errno = EINVAL;
        return (-1);
    }

    return ((int)__door_syscall(DOOR_SC_CREATE, attributes, 0, mode, 0, 0));
}

int
door_receive_create(uint_t attributes)
{
    return (door_receive_create_impl(attributes, DOOR_CREATE_F_RECEIVER));
}

int
door_receive_create_desc(uint_t attributes)
{
    return (door_receive_create_impl(attributes, DOOR_CREATE_F_RECEIVER_DESC));
}

int
door_callback_offer(int fd)
{
    return ((int)__door_syscall(DOOR_SC_CALLBACK_OFFER, fd, 0, 0, 0, 0));
}

int
door_callback_claim(int fd)
{
    return ((int)__door_syscall(DOOR_SC_CALLBACK_CLAIM, fd, 0, 0, 0, 0));
}

int
door_receive_offer(int fd)
{
    return ((int)__door_syscall(DOOR_SC_RECEIVE_OFFER, fd, 0, 0, 0, 0));
}

int
door_receive_claim(int fd)
{
    return ((int)__door_syscall(DOOR_SC_RECEIVE_CLAIM, fd, 0, 0, 0, 0));
}

static int
door_backup_queue(int source, int target, uint64_t cookie, uint32_t operation)
{
    struct door_ioc_backup_queue record = { .dibq_version = DOOR_ABI_VERSION,
        .dibq_operation = operation, .dibq_source = source,
        .dibq_target = target, .dibq_cookie = cookie };
    return ((int)__door_syscall(DOOR_SC_BACKUP_QUEUE,
        (long)(uintptr_t)&record, 0, 0, 0, 0));
}

int
door_receive_backup_queue_create(int source, int target, uint64_t cookie)
{
    return (door_backup_queue(source, target, cookie, DOOR_BACKUP_QUEUE_MANUAL));
}

int
door_callback_backup_queue_create(int source, int target, uint64_t cookie)
{
    return (door_backup_queue(source, target, cookie, DOOR_BACKUP_QUEUE_CALLBACK));
}

int
door_receive_backup_queue_cancel(int token)
{
    return (door_backup_queue(token, -1, 0, DOOR_BACKUP_QUEUE_CANCEL));
}

int
door_receive_backup_create(int fd)
{
    return ((int)__door_syscall(DOOR_SC_RECEIVE_BACKUP_CREATE, fd, 0, 0, 0, 0));
}

int
door_receive_backup_claim(int fd)
{
    return ((int)__door_syscall(DOOR_SC_RECEIVE_BACKUP_CLAIM, fd, 0, 0, 0, 0));
}

int
door_callback_backup_create(int fd)
{
    return ((int)__door_syscall(DOOR_SC_CALLBACK_BACKUP_CREATE, fd, 0, 0, 0, 0));
}

int
door_callback_backup_claim(int fd)
{
    return ((int)__door_syscall(DOOR_SC_CALLBACK_BACKUP_CLAIM, fd, 0, 0, 0, 0));
}

int
door_callback_backup_query(int fd, door_receive_backup_status_t *status)
{
    return (door_receive_backup_query(fd, status));
}

int
door_receive_backup_query(int fd, door_receive_backup_status_t *status)
{
    struct door_ioc_receive_backup record;
    if (status == NULL) {
        errno = EINVAL;
        return (-1);
    }
    if (__door_syscall(DOOR_SC_RECEIVE_BACKUP_QUERY, fd,
        (long)(uintptr_t)&record, 0, 0, 0) == -1)
        return (-1);
    *status = (door_receive_backup_status_t){ .drb_state = record.dirb_state,
        .drb_reserved = 0, .drb_epoch = record.dirb_epoch };
    return (0);
}

static int
door_receive_impl(int fd, void *buffer, size_t capacity, door_received_t *request,
    door_desc_t *descriptors, uint_t desc_capacity, uint_t *desc_count,
    uint_t flags, int with_descriptors, const int *fds, uint_t count,
    door_receive_selection_t *selection, door_receive_set_source_t *source,
    door_receive_trailer_t *trailer, door_receive_ool_t *maps,
    uint_t map_capacity, uint_t *map_count)
{
    union {
        struct door_ioc_receive_desc_ool single;
        struct door_ioc_receive_set_ool vector;
        struct door_ioc_receive_set_wait_ool persistent;
    } records;
    struct door_ioc_receive_set *setp = &records.vector.dirso_receive.dirst_receive;
    struct door_ioc_receive_desc *recordp = &setp->dirs_receive;
    struct door_ioc_receive *arg = &recordp->dird_receive;
    struct door_receive_trailer *wire_trailer = source != NULL ?
        &records.persistent.dirswo_receive.dirswt_trailer : selection != NULL ?
        &records.vector.dirso_receive.dirst_trailer : &records.single.diro_receive.dirt_trailer;
    struct door_receive_ool_ctl *mapctl = source != NULL ?
        &records.persistent.dirswo_ool : selection != NULL ?
        &records.vector.dirso_ool : &records.single.diro_ool;
    struct door_kdesc *received = NULL;
    int result, saved;

    if (source != NULL)
        memset(source, 0, sizeof(*source));
    if (selection != NULL) {
        selection->drs_index = (uint_t)-1;
        selection->drs_endpoint_id = 0;
    }
    if ((selection == NULL && fd < 0) || request == NULL ||
        (selection != NULL && (fds == NULL || count == 0 ||
        selection->drs_start >= count)) || (capacity != 0 && buffer == NULL) ||
        (flags & ~(DOOR_RECEIVE_NONBLOCK | DOOR_RECEIVE_CLAIM_RIGHTS)) != 0 ||
        ((flags & DOOR_RECEIVE_CLAIM_RIGHTS) != 0 && !with_descriptors) ||
        (map_count != NULL && (trailer == NULL || !with_descriptors ||
        (map_capacity != 0 && maps == NULL))) ||
        (with_descriptors && (desc_count == NULL ||
        (desc_capacity != 0 && descriptors == NULL)))) {
        errno = EINVAL;
        return (-1);
    }

    memset(request, 0, sizeof(*request));
    request->dr_reply_fd = -1;
    if (desc_count != NULL)
        *desc_count = 0;

    if (map_capacity > DOOR_RECEIVE_MAX_DESC || desc_capacity > DOOR_RECEIVE_MAX_DESC ||
        (selection != NULL && count > DOOR_RECEIVE_SET_MAX)) {
        errno = E2BIG;
        return (-1);
    }

    if (desc_capacity != 0) {
        received = calloc(desc_capacity, sizeof(*received));
        if (received == NULL)
            return (-1);
    }

    memset(&records, 0, sizeof(records));
    arg->direc_version = DOOR_ABI_VERSION;
    arg->direc_flags = flags | (trailer != NULL ? DOOR_RECEIVE_WITH_TRAILER : 0) |
        (map_count != NULL ? DOOR_RECEIVE_MAP_OOL : 0);
    mapctl->droc_ptr = (uintptr_t)maps;
    mapctl->droc_capacity = map_capacity;
    arg->direc_ptr = (uintptr_t)buffer;
    arg->direc_capacity = capacity;
    recordp->dird_desc_ptr = (uintptr_t)received;
    recordp->dird_capacity = desc_capacity;
    if (source != NULL) {
        result = (int)__door_syscall(DOOR_SC_RECEIVE_SET_WAIT, fd,
            (long)(uintptr_t)&records.persistent, 0, 0, 0);
    } else if (selection != NULL) {
        setp->dirs_fds = (uintptr_t)fds;
        setp->dirs_count = count;
        setp->dirs_start = selection->drs_start;
        result = (int)__door_syscall(DOOR_SC_RECEIVE_SET,
            (long)(uintptr_t)setp, 0, 0, 0, 0);
    } else
        result = (int)__door_syscall(with_descriptors ? DOOR_SC_RECEIVE_DESC :
            DOOR_SC_RECEIVE, fd, (long)(uintptr_t)recordp, 0, 0, 0);
    saved = errno;
    if (source != NULL && (result != -1 || saved == EMSGSIZE ||
        saved == EBADF || saved == EPERM)) {
        source->drss_cookie = records.persistent.dirswo_receive.dirswt_receive.dirsw_cookie;
        source->drss_endpoint_id = records.persistent.dirswo_receive.dirswt_receive.dirsw_endpoint;
    }
    if (selection != NULL && (result != -1 || saved == EMSGSIZE)) {
        selection->drs_index = setp->dirs_index;
        selection->drs_endpoint_id = setp->dirs_endpoint;
        if (result != -1)
            selection->drs_start = (setp->dirs_index + 1) % count;
    }
    if (result == -1) {
        if (saved == EMSGSIZE) {
            if (map_count != NULL)
                *map_count = mapctl->droc_count;
            request->dr_size = (size_t)arg->direc_size;
            if (desc_count != NULL)
                *desc_count = recordp->dird_count;
        }
        free(received);
        errno = saved;
        return (-1);
    }

    if (map_count != NULL)
        *map_count = mapctl->droc_count;
    if (trailer != NULL)
        *trailer = *wire_trailer;
    request->dr_id = arg->direc_id;
    request->dr_size = (size_t)arg->direc_size;
    request->dr_reply_fd = (arg->direc_flags & DOOR_RECEIVE_NO_REPLY) != 0 ? -1 : result;
    request->dr_jid = arg->direc_cred.dc_jid;
    request->dr_cred.dc_euid = arg->direc_cred.dc_euid;
    request->dr_cred.dc_egid = arg->direc_cred.dc_egid;
    request->dr_cred.dc_ruid = arg->direc_cred.dc_ruid;
    request->dr_cred.dc_rgid = arg->direc_cred.dc_rgid;
    request->dr_cred.dc_pid = arg->direc_cred.dc_pid;
    for (uint_t i = 0; i < recordp->dird_count; i++) {
        memset(&descriptors[i], 0, sizeof(descriptors[i]));
        descriptors[i].d_attributes = DOOR_DESCRIPTOR;
        descriptors[i].d_descriptor = received[i].dd_fd;
    }
    if (desc_count != NULL)
        *desc_count = recordp->dird_count;
    free(received);
    return (0);
}

int
door_receive(int fd, void *buffer, size_t capacity, door_received_t *request,
    uint_t flags)
{
    return (door_receive_impl(fd, buffer, capacity, request,
        NULL, 0, NULL, flags, 0, NULL, 0, NULL, NULL, NULL, NULL, 0, NULL));
}

int
door_receive_desc(int fd, void *buffer, size_t capacity, door_received_t *request,
    door_desc_t *descriptors, uint_t desc_capacity, uint_t *desc_count, uint_t flags)
{
    return (door_receive_impl(fd, buffer, capacity, request,
        descriptors, desc_capacity, desc_count, flags, 1, NULL, 0, NULL, NULL, NULL, NULL, 0, NULL));
}

int
door_receive_set(const int *fds, uint_t count, void *buffer, size_t capacity,
    door_received_t *request, door_receive_selection_t *selection, uint_t flags)
{
    if (selection == NULL) {
        errno = EINVAL;
        return (-1);
    }
    return (door_receive_impl(-1, buffer, capacity, request, NULL, 0, NULL,
        flags, 0, fds, count, selection, NULL, NULL, NULL, 0, NULL));
}

int
door_receive_set_desc(const int *fds, uint_t count, void *buffer, size_t capacity,
    door_received_t *request, door_desc_t *descriptors, uint_t desc_capacity,
    uint_t *desc_count, door_receive_selection_t *selection, uint_t flags)
{
    if (selection == NULL) {
        errno = EINVAL;
        return (-1);
    }
    return (door_receive_impl(-1, buffer, capacity, request, descriptors,
        desc_capacity, desc_count, flags, 1, fds, count, selection, NULL, NULL, NULL, 0, NULL));
}

int
door_receive_set_create(uint_t flags)
{
    if (flags != 0) { errno = EINVAL; return (-1); }
    return ((int)__door_syscall(DOOR_SC_RECEIVE_SET_CREATE, flags, 0, 0, 0, 0));
}

static int
door_receive_set_ctl_impl(int fd, uint_t op, int endpoint, uint64_t cookie,
    door_receive_set_info_t *info)
{
    struct door_ioc_receive_set_ctl arg;
    int result;
    if (fd < 0 || (op == DOOR_RECEIVE_SET_ADD && endpoint < 0) ||
        ((op == DOOR_RECEIVE_SET_ADD || op == DOOR_RECEIVE_SET_REMOVE) && cookie == 0)) {
        errno = EINVAL; return (-1);
    }
    memset(&arg, 0, sizeof(arg));
    arg.dirsc_version = DOOR_ABI_VERSION; arg.dirsc_op = op;
    arg.dirsc_endpoint = endpoint; arg.dirsc_cookie = cookie;
    result = (int)__door_syscall(DOOR_SC_RECEIVE_SET_CTL, fd,
        (long)(uintptr_t)&arg, 0, 0, 0);
    if (result == 0 && info != NULL)
        *info = (door_receive_set_info_t){ .drsi_generation = arg.dirsc_generation,
            .drsi_count = arg.dirsc_count, .drsi_state = arg.dirsc_flags };
    return (result);
}

int
door_receive_set_add(int fd, int endpoint, uint64_t cookie)
{
    return (door_receive_set_ctl_impl(fd, DOOR_RECEIVE_SET_ADD, endpoint, cookie, NULL));
}

int
door_receive_set_remove(int fd, uint64_t cookie)
{
    return (door_receive_set_ctl_impl(fd, DOOR_RECEIVE_SET_REMOVE, -1, cookie, NULL));
}

int
door_receive_set_revoke(int fd)
{
    return (door_receive_set_ctl_impl(fd, DOOR_RECEIVE_SET_REVOKE, -1, 0, NULL));
}

int
door_receive_set_info(int fd, door_receive_set_info_t *info)
{
    if (info == NULL) { errno = EINVAL; return (-1); }
    return (door_receive_set_ctl_impl(fd, DOOR_RECEIVE_SET_QUERY, -1, 0, info));
}

int
door_receive_set_wait(int fd, void *buffer, size_t capacity, door_received_t *request,
    door_receive_set_source_t *source, uint_t flags)
{
    if (source == NULL) { errno = EINVAL; return (-1); }
    return (door_receive_impl(fd, buffer, capacity, request, NULL, 0, NULL,
        flags, 0, NULL, 0, NULL, source, NULL, NULL, 0, NULL));
}

int
door_receive_set_wait_desc(int fd, void *buffer, size_t capacity, door_received_t *request,
    door_desc_t *descriptors, uint_t desc_capacity, uint_t *desc_count,
    door_receive_set_source_t *source, uint_t flags)
{
    if (source == NULL) { errno = EINVAL; return (-1); }
    return (door_receive_impl(fd, buffer, capacity, request, descriptors,
        desc_capacity, desc_count, flags, 1, NULL, 0, NULL, source, NULL, NULL, 0, NULL));
}

int
door_receive_desc_trailer(int fd, void *buffer, size_t capacity,
    door_received_t *request, door_desc_t *descriptors, uint_t desc_capacity,
    uint_t *desc_count, door_receive_trailer_t *trailer, uint_t flags)
{
    if (trailer == NULL) { errno = EINVAL; return (-1); }
    return (door_receive_impl(fd, buffer, capacity, request, descriptors,
        desc_capacity, desc_count, flags, 1, NULL, 0, NULL, NULL, trailer, NULL, 0, NULL));
}

int
door_receive_set_desc_trailer(const int *fds, uint_t count, void *buffer,
    size_t capacity, door_received_t *request, door_desc_t *descriptors,
    uint_t desc_capacity, uint_t *desc_count, door_receive_selection_t *selection,
    door_receive_trailer_t *trailer, uint_t flags)
{
    if (selection == NULL || trailer == NULL) { errno = EINVAL; return (-1); }
    return (door_receive_impl(-1, buffer, capacity, request, descriptors,
        desc_capacity, desc_count, flags, 1, fds, count, selection, NULL, trailer, NULL, 0, NULL));
}

int
door_receive_set_wait_desc_trailer(int fd, void *buffer, size_t capacity,
    door_received_t *request, door_desc_t *descriptors, uint_t desc_capacity,
    uint_t *desc_count, door_receive_set_source_t *source,
    door_receive_trailer_t *trailer, uint_t flags)
{
    if (source == NULL || trailer == NULL) { errno = EINVAL; return (-1); }
    return (door_receive_impl(fd, buffer, capacity, request, descriptors,
        desc_capacity, desc_count, flags, 1, NULL, 0, NULL, source, trailer, NULL, 0, NULL));
}

door_server_func_t *
door_server_create(door_server_func_t *new_func)
{
    door_server_func_t *old_func;

    pthread_mutex_lock(&__door_lock);
    old_func = __door_server_factory;
    __door_server_factory = new_func;
    pthread_mutex_unlock(&__door_lock);
    return (old_func);
}


int
__door_xcreate_launch(struct door_entry *entry, bool depletion, int *errorp)
{
    struct door_server_context *context;
    door_info_t info;
    int rc, worker_fd, error;

    if (errorp != NULL)
        *errorp = 0;

    worker_fd = dup(entry->de_fd);
    if (worker_fd == -1) {
        if (errorp != NULL)
            *errorp = errno;

        return (-1);
    }

    context = calloc(1, sizeof(*context));
    if (context == NULL) {
        error = errno;
        (void)close(worker_fd);
        if (errorp != NULL)
            *errorp = error;

        errno = error;
        return (-1);
    }

    context->dsc_entry = entry;
    context->dsc_worker_fd = worker_fd;
    context->dsc_xcreate = true;

    memset(&info, 0, sizeof(info));
    info.di_target = getpid();
    info.di_proc = (door_ptr_t)(uintptr_t)entry->de_proc;
    info.di_data = (door_ptr_t)(uintptr_t)entry->de_cookie;
    info.di_attributes = entry->de_attributes | DOOR_LOCAL;
    if (depletion)
        info.di_attributes |= DOOR_DEPLETION_CB;

    pthread_mutex_lock(&entry->de_pool_lock);
    if (entry->de_pool_stopping) {
        pthread_mutex_unlock(&entry->de_pool_lock);
        free(context);
        (void)close(worker_fd);
        if (errorp != NULL)
            *errorp = EBADF;

        errno = EBADF;
        return (-1);
    }

    entry->de_workers_starting++;
    pthread_mutex_unlock(&entry->de_pool_lock);

    errno = 0;
    rc = entry->de_xcreate_server(&info, __door_server_main, context,
        entry->de_setup_cookie);
    if (rc == 1)
        return (1);

    error = depletion ?
        (rc == 0 ? 0 : (errno != 0 ? errno : EPIPE)) :
        (rc == 0 ? EINVAL : EPIPE);
    pthread_mutex_lock(&entry->de_pool_lock);
    if (entry->de_workers_starting != 0)
        entry->de_workers_starting--;

    if (!depletion && entry->de_start_error == 0)
        entry->de_start_error = error;

    if (depletion) {
        entry->de_depletion_in_progress = false;
        entry->de_depletion_armed = false;
    }

    pthread_cond_broadcast(&entry->de_pool_cv);
    pthread_mutex_unlock(&entry->de_pool_lock);
    free(context);
    (void)close(worker_fd);

    if (errorp != NULL)
        *errorp = error;

    if (error != 0)
        errno = error;

    return (rc == 0 ? 0 : -1);
}

int
door_xcreate(door_server_procedure_t *proc, void *cookie, uint_t attributes,
    door_xcreate_server_func_t *server_create,
    door_xcreate_thrsetup_func_t *thread_setup, void *setup_cookie,
    int nthreads)
{
    struct door_entry *entry;
    unsigned int launched;
    int fd, error, i, rc;

    if (proc == NULL || server_create == NULL || nthreads < 1 ||
        (attributes & ~DOOR_CREATE_MASK) != 0 ||
        (attributes & DOOR_PRIVCREATE) != 0) {
        errno = EINVAL;
        return (-1);
    }

    attributes |= DOOR_PRIVATE;
    fd = __door_create_common(proc, cookie, attributes,
        DOOR_CREATE_F_XCREATE, &entry);
    if (fd == -1)
        return (-1);

    entry->de_xcreate_server = server_create;
    entry->de_thrsetup = thread_setup;
    entry->de_setup_cookie = setup_cookie;
    entry->de_initial_threads = nthreads;
    entry->de_attributes |= DOOR_PRIVATE | DOOR_PRIVCREATE;

    error = 0;
    launched = 0;
    for (i = 0; i < nthreads; i++) {
        rc = __door_xcreate_launch(entry, false, &error);
        if (rc == 1) {
            launched++;
            continue;
        }

        if (error == 0)
            error = rc == 0 ? EINVAL : EPIPE;

        break;
    }

    pthread_mutex_lock(&entry->de_pool_lock);
    while (error == 0 && entry->de_start_error == 0 &&
        entry->de_workers_ready < (unsigned int)nthreads)
        pthread_cond_wait(&entry->de_pool_cv, &entry->de_pool_lock);

    if (error == 0)
        error = entry->de_start_error;

    pthread_mutex_unlock(&entry->de_pool_lock);

    if (error == 0)
        return (fd);

    (void)door_revoke(fd);
    pthread_mutex_lock(&entry->de_pool_lock);
    while (entry->de_workers_exited < launched)
        pthread_cond_wait(&entry->de_pool_cv, &entry->de_pool_lock);

    pthread_mutex_unlock(&entry->de_pool_lock);
    (void)close(fd);
    errno = error;
    return (-1);
}

int
door_send_once_create(int fd, uint_t flags)
{
    struct door_ioc_send_once_create arg = { .disoc_version = DOOR_ABI_VERSION,
        .disoc_flags = flags };
    if (fd < 0 || (flags & ~DOOR_SEND_ONCE_NO_PASS) != 0) {
        errno = EINVAL; return (-1);
    }
    return ((int)__door_syscall(DOOR_SC_SEND_ONCE_CREATE, fd, (long)(uintptr_t)&arg, 0, 0, 0));
}

int
door_send_once_info(int fd, door_send_once_info_t *info)
{
    struct door_ioc_send_once_info arg = { .disoi_version = DOOR_ABI_VERSION };
    if (fd < 0 || info == NULL) { errno = EINVAL; return (-1); }
    if (__door_syscall(DOOR_SC_SEND_ONCE_INFO, fd, (long)(uintptr_t)&arg, 0, 0, 0) == -1)
        return (-1);
    *info = (door_send_once_info_t){ .dsoi_endpoint_id = arg.disoi_endpoint,
        .dsoi_state = arg.disoi_state };
    return (0);
}

int
door_send_once_send_desc(int fd, const void *data, size_t size,
    const door_desc_t *descriptors, uint_t count)
{
    struct door_ioc_send_once_send arg;
    struct door_kdesc *native;
    uint32_t native_count;
    int result, saved;
    if (fd < 0 || (size != 0 && data == NULL)) { errno = EINVAL; return (-1); }
    if (size > DOOR_FORWARD_DATA_MAX) { errno = EMSGSIZE; return (-1); }
    if (count > DOOR_RECEIVE_MAX_DESC) { errno = E2BIG; return (-1); }
    if (__door_desc_export(descriptors, count, &native, &native_count) == -1)
        return (-1);
    memset(&arg, 0, sizeof(arg));
    arg.disos_version = DOOR_ABI_VERSION;
    arg.disos_data_ptr = (uintptr_t)data;
    arg.disos_data_size = size;
    arg.disos_desc_ptr = (uintptr_t)native;
    arg.disos_desc_count = native_count;
    result = (int)__door_syscall(DOOR_SC_SEND_ONCE_SEND, fd, (long)(uintptr_t)&arg, 0, 0, 0);
    saved = errno;
    free(native);
    errno = saved;
    return (result);
}

int
door_send_once_send(int fd, const void *data, size_t size)
{
    return (door_send_once_send_desc(fd, data, size, NULL, 0));
}

int
door_cap_array_create(const door_cap_array_entry_t *entries, uint_t count)
{
    struct door_ioc_cap_array arg = {.dica_version = DOOR_ABI_VERSION,
        .dica_operation = DOOR_CAP_ARRAY_CREATE,
        .dica_entries = count != 0 ? (uintptr_t)entries : 0, .dica_count = count};

    if ((count != 0 && entries == NULL) || (count == 0 && entries != NULL)) {
        errno = EINVAL;
        return (-1);
    }
    return ((int)__door_syscall(DOOR_SC_CAP_ARRAY, -1,
        (long)(uintptr_t)&arg, 0, 0, 0));
}

int
door_send_once_send_cap_array(int fd, const void *data, size_t size,
    const door_cap_array_entry_t *entries, uint_t count)
{
    struct door_ioc_cap_array_send arg = {.dicas_version = DOOR_ABI_VERSION,
        .dicas_data = (uintptr_t)data, .dicas_size = size,
        .dicas_entries = (uintptr_t)entries, .dicas_count = count};

    if (fd < 0 || (size != 0 && data == NULL) || (count == 0) != (entries == NULL)) {
        errno = EINVAL;
        return (-1);
    }
    return ((int)__door_syscall(DOOR_SC_SEND_ONCE_CAP_ARRAY, fd,
        (long)(uintptr_t)&arg, 0, 0, 0));
}

int
door_cap_array_count(int fd, uint_t *count)
{
    struct door_ioc_cap_array arg = {.dica_version = DOOR_ABI_VERSION,
        .dica_operation = DOOR_CAP_ARRAY_INFO};

    if (fd < 0 || count == NULL) { errno = EINVAL; return (-1); }
    if (__door_syscall(DOOR_SC_CAP_ARRAY, fd,
        (long)(uintptr_t)&arg, 0, 0, 0) == -1)
        return (-1);
    *count = arg.dica_count;
    return (0);
}

int
door_cap_array_unpack(int fd, door_cap_array_entry_t *entries, uint_t capacity,
    uint_t *count)
{
    struct door_ioc_cap_array arg = {.dica_version = DOOR_ABI_VERSION,
        .dica_operation = DOOR_CAP_ARRAY_UNPACK,
        .dica_entries = (uintptr_t)entries, .dica_capacity = capacity};
    int result, error;

    if (fd < 0 || count == NULL || (capacity == 0) != (entries == NULL) ||
        (uintptr_t)entries > UINTPTR_MAX - (uint64_t)capacity * sizeof(*entries) ||
        (capacity != 0 && (uintptr_t)count < (uintptr_t)entries +
        (uint64_t)capacity * sizeof(*entries) && (uintptr_t)entries <
        (uintptr_t)count + sizeof(*count))) {
        errno = EINVAL;
        return (-1);
    }
    result = (int)__door_syscall(DOOR_SC_CAP_ARRAY, fd,
        (long)(uintptr_t)&arg, 0, 0, 0);
    error = errno;
    if (result == 0 || error == EMSGSIZE)
        *count = arg.dica_count;
    errno = error;
    return (result);
}

int
door_send_possible_watch(int fd, uint_t kind)
{
    struct door_ioc_send_possible arg;

    if (fd < 0 || kind > DOOR_SEND_POSSIBLE_COMPLETION) {
        errno = EINVAL;
        return (-1);
    }
    memset(&arg, 0, sizeof(arg));
    arg.disp_version = DOOR_ABI_VERSION;
    arg.disp_flags = DOOR_SEND_POSSIBLE_CREATE;
    arg.disp_kind = kind;
    return ((int)__door_syscall(DOOR_SC_SEND_POSSIBLE, fd,
        (long)(uintptr_t)&arg, 0, 0, 0));
}

int
door_send_possible_status(int fd, door_send_possible_status_t *status)
{
    struct door_ioc_send_possible arg;

    if (fd < 0 || status == NULL) { errno = EINVAL; return (-1); }
    memset(&arg, 0, sizeof(arg));
    arg.disp_version = DOOR_ABI_VERSION;
    if (__door_syscall(DOOR_SC_SEND_POSSIBLE, fd,
        (long)(uintptr_t)&arg, 0, 0, 0) == -1)
        return (-1);
    *status = (door_send_possible_status_t){.dsps_kind = arg.disp_kind,
        .dsps_state = arg.disp_state, .dsps_error = arg.disp_error,
        .dsps_endpoint = arg.disp_endpoint};
    return (0);
}

int
door_send_once_watch(int fd)
{
    struct door_ioc_send_once_watch arg;

    if (fd < 0) { errno = EINVAL; return (-1); }
    memset(&arg, 0, sizeof(arg));
    arg.disow_version = DOOR_ABI_VERSION;
    arg.disow_flags = DOOR_SEND_ONCE_WATCH_CREATE;
    return ((int)__door_syscall(DOOR_SC_SEND_ONCE_WATCH, fd,
        (long)(uintptr_t)&arg, 0, 0, 0));
}

int
door_send_once_watch_status(int fd, door_send_once_watch_status_t *status)
{
    struct door_ioc_send_once_watch arg;

    if (fd < 0 || status == NULL) { errno = EINVAL; return (-1); }
    memset(&arg, 0, sizeof(arg));
    arg.disow_version = DOOR_ABI_VERSION;
    if (__door_syscall(DOOR_SC_SEND_ONCE_WATCH, fd,
        (long)(uintptr_t)&arg, 0, 0, 0) == -1)
        return (-1);
    *status = (door_send_once_watch_status_t){.dsow_state = arg.disow_state,
        .dsow_error = arg.disow_error, .dsow_endpoint = arg.disow_endpoint};
    return (0);
}

int
door_send_once_send_ool_consume(int fd, const void *data, size_t size,
    void *source, size_t source_size, const door_desc_t *descriptors, uint_t count)
{
    struct door_ioc_send_once_ool arg;
    struct door_kdesc *native;
    uint32_t native_count;
    int result, saved;
    if (fd < 0 || (size != 0 && data == NULL) ||
        (source_size != 0 && source == NULL) ||
        (uintptr_t)source > UINTPTR_MAX - source_size) {
        errno = EINVAL; return (-1);
    }
    if (size > DOOR_FORWARD_DATA_MAX || source_size > DOOR_OOL_MAX_SIZE) {
        errno = EMSGSIZE; return (-1);
    }
    if (count >= DOOR_RECEIVE_MAX_DESC) { errno = E2BIG; return (-1); }
    if (__door_desc_export(descriptors, count, &native, &native_count) == -1)
        return (-1);
    memset(&arg, 0, sizeof(arg));
    arg.disoo_message.disos_version = DOOR_ABI_VERSION;
    arg.disoo_message.disos_data_ptr = (uintptr_t)data;
    arg.disoo_message.disos_data_size = size;
    arg.disoo_message.disos_desc_ptr = (uintptr_t)native;
    arg.disoo_message.disos_desc_count = native_count;
    arg.disoo_source = (uintptr_t)source;
    arg.disoo_size = source_size;
    result = (int)__door_syscall(DOOR_SC_SEND_ONCE_OOL_CONSUME, fd,
        (long)(uintptr_t)&arg, 0, 0, 0);
    saved = errno;
    free(native);
    errno = saved;
    return (result);
}

int
door_receive_desc_ool(int fd, void *buffer, size_t capacity,
    door_received_t *request, door_desc_t *descriptors, uint_t desc_capacity,
    uint_t *desc_count, door_receive_ool_t *maps, uint_t map_capacity,
    uint_t *map_count, door_receive_trailer_t *trailer, uint_t flags)
{
    if (trailer == NULL || map_count == NULL) { errno = EINVAL; return (-1); }
    return (door_receive_impl(fd, buffer, capacity, request, descriptors,
        desc_capacity, desc_count, flags, 1, NULL, 0, NULL, NULL, trailer,
        maps, map_capacity, map_count));
}

int
door_receive_set_desc_ool(const int *fds, uint_t count, void *buffer,
    size_t capacity, door_received_t *request, door_desc_t *descriptors,
    uint_t desc_capacity, uint_t *desc_count, door_receive_selection_t *selection,
    door_receive_ool_t *maps, uint_t map_capacity, uint_t *map_count,
    door_receive_trailer_t *trailer, uint_t flags)
{
    if (selection == NULL || trailer == NULL || map_count == NULL) { errno = EINVAL; return (-1); }
    return (door_receive_impl(-1, buffer, capacity, request, descriptors,
        desc_capacity, desc_count, flags, 1, fds, count, selection, NULL, trailer,
        maps, map_capacity, map_count));
}

int
door_receive_set_wait_desc_ool(int fd, void *buffer, size_t capacity,
    door_received_t *request, door_desc_t *descriptors, uint_t desc_capacity,
    uint_t *desc_count, door_receive_set_source_t *source, door_receive_ool_t *maps,
    uint_t map_capacity, uint_t *map_count, door_receive_trailer_t *trailer,
    uint_t flags)
{
    if (source == NULL || trailer == NULL || map_count == NULL) { errno = EINVAL; return (-1); }
    return (door_receive_impl(fd, buffer, capacity, request, descriptors,
        desc_capacity, desc_count, flags, 1, NULL, 0, NULL, source, trailer,
        maps, map_capacity, map_count));
}

int
door_send_once_send_ool_consumev(int fd, const void *data, size_t size,
    const door_ool_source_t *sources, uint_t source_count,
    const door_desc_t *descriptors, uint_t count)
{
    struct door_ool_range ranges[DOOR_OOL_CONSUMEV_MAX];
    struct door_ioc_send_once_oolv arg;
    struct door_kdesc *native;
    uint32_t native_count;
    int result, saved;

    if (fd < 0 || (size != 0 && data == NULL) ||
        (source_count != 0 && sources == NULL)) { errno = EINVAL; return (-1); }
    if (source_count > DOOR_OOL_CONSUMEV_MAX || count > DOOR_RECEIVE_MAX_DESC - source_count) {
        errno = E2BIG; return (-1);
    }
    if (size > DOOR_FORWARD_DATA_MAX) { errno = EMSGSIZE; return (-1); }
    for (uint_t i = 0; i < source_count; i++) {
        ranges[i].dor_address = (uintptr_t)sources[i].dos_addr;
        ranges[i].dor_size = sources[i].dos_size;
    }
    if (__door_desc_export(descriptors, count, &native, &native_count) == -1)
        return (-1);
    memset(&arg, 0, sizeof(arg));
    arg.disov_message.disos_version = DOOR_ABI_VERSION;
    arg.disov_message.disos_data_ptr = (uintptr_t)data;
    arg.disov_message.disos_data_size = size;
    arg.disov_message.disos_desc_ptr = (uintptr_t)native;
    arg.disov_message.disos_desc_count = native_count;
    arg.disov_ranges = (uintptr_t)ranges;
    arg.disov_count = source_count;
    result = (int)__door_syscall(DOOR_SC_SEND_ONCE_OOL_CONSUMEV, fd,
        (long)(uintptr_t)&arg, 0, 0, 0);
    saved = errno;
    free(native);
    errno = saved;
    return (result);
}
