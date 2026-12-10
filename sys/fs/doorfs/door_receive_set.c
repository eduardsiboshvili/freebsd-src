/*-
 * Copyright (c) 2026 Eduard Siboshvili
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include "opt_doorfs.h"

#include <sys/param.h>
#include <machine/atomic.h>
#include <sys/systm.h>
#include <sys/capsicum.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/fcntl.h>
#include <sys/poll.h>
#include <sys/stat.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/rwlock.h>
#include <vm/vm.h>
#include <vm/vm_page.h>
#include <vm/pmap.h>
#include <sys/user.h>
#include <sys/door_impl.h>

struct door_receive_set_member {
    struct file *file;
    struct door *door;
    uint64_t epoch;
};
struct door_pset;
struct door_receive_set_waiter {
    struct door_pset *set;
    struct cv cv;
    bool notified;
    struct door_receive_set_member *members;
    uint32_t count;
    LIST_ENTRY(door_receive_set_waiter) link;
};
static struct mtx door_receive_set_lock;
static LIST_HEAD(, door_receive_set_waiter) door_receive_set_waiters;
static volatile u_int door_receive_set_waiter_count;

struct door_pset_member {
    struct door *door;
    uint64_t epoch, cookie;
    bool ready, busy;
};
struct door_pset {
    u_int refs;
    struct proc *owner; /* cleared by owner exit before struct proc reuse */
    bool dead;
    uint32_t count, cursor;
    uint64_t generation;
    struct selinfo sel;
    struct knlist knlist;
    struct door_pset_member members[DOOR_RECEIVE_SET_MAX];
    LIST_ENTRY(door_pset) link;
};
static LIST_HEAD(, door_pset) door_psets;
static volatile u_int door_pset_count;
static void door_pset_notify_locked(struct door_pset *);
static const struct fileops door_pset_fileops;

void
door_receive_set_init(void)
{
    mtx_init(&door_receive_set_lock, "door receive set", NULL, MTX_DEF);
    LIST_INIT(&door_receive_set_waiters);
    LIST_INIT(&door_psets);
    atomic_store_rel_int(&door_pset_count, 0);
    atomic_store_rel_int(&door_receive_set_waiter_count, 0);
}

void
door_receive_set_fini(void)
{
    KASSERT(LIST_EMPTY(&door_receive_set_waiters), ("destroying active receive sets"));
    KASSERT(LIST_EMPTY(&door_psets), ("destroying live receive sets"));
    mtx_destroy(&door_receive_set_lock);
}

/* Endpoint lock -> waiter-list lock. Scanners never hold the waiter-list
 * lock while acquiring endpoint locks, allocating or copying user memory. */
void
door_receive_set_notify_locked(struct door *door)
{
    struct door_receive_set_waiter *waiter;
    struct door_pset *set;
    mtx_assert(&door->d_lock, MA_OWNED);
    if (atomic_load_acq_int(&door_receive_set_waiter_count) == 0 &&
        atomic_load_acq_int(&door_pset_count) == 0)
        return;
    mtx_lock(&door_receive_set_lock);
    LIST_FOREACH(waiter, &door_receive_set_waiters, link) {
        if (waiter->set != NULL)
            continue;
        for (uint32_t i = 0; i < waiter->count; i++) {
            if (waiter->members[i].door != door)
                continue;
            waiter->notified = true;
            cv_signal(&waiter->cv);
            break;
        }
    }
    LIST_FOREACH(set, &door_psets, link) {
        bool changed = false;
        if (set->dead)
            continue;
        for (uint32_t i = 0; i < DOOR_RECEIVE_SET_MAX; i++) {
            struct door_pset_member *m = &set->members[i];
            if (m->door != door)
                continue;
            m->ready = door->d_revoked || door->d_orphaning ||
                door->d_receive_epoch != m->epoch ||
                (!door->d_receive_busy && !TAILQ_EMPTY(&door->d_pending) &&
                atomic_load_acq_int(&TAILQ_FIRST(&door->d_pending)->dc_request_ready) != 0);
            changed = true;
        }
        if (changed)
            door_pset_notify_locked(set);
    }
    mtx_unlock(&door_receive_set_lock);
}

int
door_receive_set_request(struct thread *td, struct door_ioc_receive_set *arg,
    void *user_arg, int *result)
{
    static const cap_rights_t rights = CAP_RIGHTS_INITIALIZER(CAP_DOOR_SERVICE);
    struct door_receive_set_member *members;
    struct door_receive_set_waiter waiter;
    struct door_ioc_receive *receive = &arg->dirs_receive.dird_receive;
    int32_t fds[DOOR_RECEIVE_SET_MAX];
    uint32_t captured, index;
    bool nonblock;
    int error;

    if (receive->direc_version != DOOR_ABI_VERSION ||
        (receive->direc_flags & ~(DOOR_RECEIVE_NONBLOCK | DOOR_RECEIVE_WITH_TRAILER | DOOR_RECEIVE_MAP_OOL | DOOR_RECEIVE_CLAIM_RIGHTS)) != 0 ||
        receive->direc_reserved != 0 || arg->dirs_reserved != 0 ||
        arg->dirs_index != 0 || arg->dirs_endpoint != 0 ||
        arg->dirs_count == 0 || arg->dirs_start >= arg->dirs_count || arg->dirs_fds == 0)
        return (EINVAL);
    if (arg->dirs_count > DOOR_RECEIVE_SET_MAX)
        return (E2BIG);
    if (arg->dirs_receive.dird_capacity > DOOR_MAX_DESC)
        return (E2BIG);
    if (arg->dirs_receive.dird_capacity != 0 && arg->dirs_receive.dird_desc_ptr == 0)
        return (EINVAL);
    error = copyin((void *)(uintptr_t)arg->dirs_fds, fds, arg->dirs_count * sizeof(*fds));
    if (error != 0)
        return (error);
    members = mallocarray(arg->dirs_count, sizeof(*members), M_DOORFS, M_WAITOK | M_ZERO);
    captured = 0;
    for (uint32_t i = 0; i < arg->dirs_count; i++) {
        error = door_file_get_ref(td, fds[i], &rights, &members[i].file, &members[i].door);
        if (error != 0)
            goto drop_members;
        captured++;
        for (uint32_t j = 0; j < i; j++) {
            if (members[j].door == members[i].door) {
                error = EINVAL;
                goto drop_members;
            }
        }
        error = door_owner_lock(members[i].door, td->td_proc);
        if (error != 0)
            goto drop_members;
        members[i].epoch = members[i].door->d_receive_epoch;
        if (!members[i].door->d_receive_manual)
            error = EOPNOTSUPP;
        mtx_unlock(&members[i].door->d_lock);
        if (error != 0)
            goto drop_members;
    }
    nonblock = (receive->direc_flags & DOOR_RECEIVE_NONBLOCK) != 0;
    receive->direc_flags |= DOOR_RECEIVE_NONBLOCK;
    bzero(&waiter, sizeof(waiter));
    cv_init(&waiter.cv, "door receive set");
    waiter.members = members;
    waiter.count = arg->dirs_count;
    mtx_lock(&door_receive_set_lock);
    LIST_INSERT_HEAD(&door_receive_set_waiters, &waiter, link);
    atomic_store_rel_int(&door_receive_set_waiter_count, door_receive_set_waiter_count + 1);
    mtx_unlock(&door_receive_set_lock);
    for (;;) {
        mtx_lock(&door_receive_set_lock);
        waiter.notified = false;
        mtx_unlock(&door_receive_set_lock);
        for (uint32_t offset = 0; offset < arg->dirs_count; offset++) {
            index = (arg->dirs_start + offset) % arg->dirs_count;
            arg->dirs_index = index;
            arg->dirs_endpoint = members[index].door->d_uniquifier;
            error = door_receive_request_full(members[index].door, td, receive,
                user_arg, result, &arg->dirs_receive,
                (receive->direc_flags & DOOR_RECEIVE_MAP_OOL) != 0 ?
                sizeof(struct door_ioc_receive_set_ool) :
                (receive->direc_flags & DOOR_RECEIVE_WITH_TRAILER) != 0 ?
                sizeof(struct door_ioc_receive_set_trailer) : sizeof(*arg), members[index].epoch);
            if (error != EAGAIN)
                goto unregister;
        }
        if (nonblock) {
            error = EAGAIN;
            break;
        }
        mtx_lock(&door_receive_set_lock);
        /* A matching notification between scan and sleep is sticky. There
         * is no wrapping sequence number and no lost-wakeup window. */
        error = waiter.notified ? 0 : cv_wait_sig(&waiter.cv, &door_receive_set_lock);
        mtx_unlock(&door_receive_set_lock);
        if (error != 0)
            break;
    }
unregister:
    mtx_lock(&door_receive_set_lock);
    LIST_REMOVE(&waiter, link);
    atomic_store_rel_int(&door_receive_set_waiter_count, door_receive_set_waiter_count - 1);
    mtx_unlock(&door_receive_set_lock);
    cv_destroy(&waiter.cv);
drop_members:
    /* Unregister before releasing the final endpoint pin: module teardown
     * is blocked by those live endpoint objects while waiter state is used. */
    while (captured != 0)
        fdrop(members[--captured].file, td);
    free(members, M_DOORFS);
    return (error);
}

bool
door_receive_set_busy(void)
{
    return (atomic_load_acq_int(&door_pset_count) != 0);
}

/* Cache predicates only under the endpoint lock -> set lock order. Poll and
 * knote callbacks never acquire an endpoint lock under the set lock. */
static bool
door_pset_ready_locked(struct door_pset *set)
{
    mtx_assert(&door_receive_set_lock, MA_OWNED);
    if (set->dead)
        return (true);
    for (uint32_t i = 0; i < DOOR_RECEIVE_SET_MAX; i++)
        if (set->members[i].door != NULL && set->members[i].ready &&
            !set->members[i].busy)
            return (true);
    return (false);
}

static void
door_pset_notify_locked(struct door_pset *set)
{
    struct door_receive_set_waiter *w;
    mtx_assert(&door_receive_set_lock, MA_OWNED);
    LIST_FOREACH(w, &door_receive_set_waiters, link) {
        if (w->set == set) {
            w->notified = true;
            cv_signal(&w->cv);
        }
    }
    selwakeup(&set->sel);
    KNOTE_LOCKED(&set->knlist, 0);
}

void
door_receive_sets_owner_exit(struct proc *owner)
{
    struct door_pset *set;
    if (atomic_load_acq_int(&door_pset_count) == 0)
        return;
    mtx_lock(&door_receive_set_lock);
    LIST_FOREACH(set, &door_psets, link) {
        if (set->owner != owner)
            continue;
        set->dead = true;
        set->owner = NULL;
        door_pset_notify_locked(set);
    }
    mtx_unlock(&door_receive_set_lock);
}

static void
door_pset_drop(struct door_pset *set)
{
    if (!refcount_release(&set->refs))
        return;
    mtx_lock(&door_receive_set_lock);
    LIST_REMOVE(set, link);
    mtx_unlock(&door_receive_set_lock);
    for (uint32_t i = 0; i < DOOR_RECEIVE_SET_MAX; i++)
        if (set->members[i].door != NULL)
            door_drop(set->members[i].door);
    knlist_destroy(&set->knlist);
    seldrain(&set->sel);
    free(set, M_DOORFS);
    mtx_lock(&door_receive_set_lock);
    atomic_store_rel_int(&door_pset_count, door_pset_count - 1);
    mtx_unlock(&door_receive_set_lock);
}

static int
door_pset_close(struct file *fp, struct thread *td __unused)
{
    struct door_pset *set = fp->f_data;
    mtx_lock(&door_receive_set_lock);
    set->dead = true;
    set->owner = NULL;
    door_pset_notify_locked(set);
    mtx_unlock(&door_receive_set_lock);
    fp->f_data = NULL;
    door_pset_drop(set);
    return (0);
}

static int
door_pset_fork(struct filedesc *fdp __unused, struct file *source,
    struct file **result, struct proc *child __unused, struct thread *td __unused)
{
    if (source == NULL)
        return (0);
    if (!fhold(source))
        return (EBADF);
    *result = source;
    return (0);
}

static void
door_pset_detach(struct knote *kn)
{
    struct door_pset *set = kn->kn_hook;
    knlist_remove(&set->knlist, kn, 0);
    door_pset_drop(set);
}

static int
door_pset_event(struct knote *kn, long hint __unused)
{
    struct door_pset *set = kn->kn_hook;
    kn->kn_data = set->count;
    if (set->dead)
        kn->kn_flags |= EV_EOF;
    return (door_pset_ready_locked(set));
}

static struct filterops door_pset_filter = {
    .f_isfd = 1, .f_detach = door_pset_detach, .f_event = door_pset_event,
};

static int
door_pset_kqfilter(struct file *fp, struct knote *kn)
{
    struct door_pset *set = fp->f_data;
    int error = 0;
    if (kn->kn_filter != EVFILT_READ)
        return (EINVAL);
    mtx_lock(&door_receive_set_lock);
    if (set->owner != curthread->td_proc)
        error = EPERM;
    else {
        refcount_acquire(&set->refs);
        kn->kn_hook = set;
        kn->kn_fop = &door_pset_filter;
        knlist_add(&set->knlist, kn, 1);
    }
    mtx_unlock(&door_receive_set_lock);
    return (error);
}

static int
door_pset_poll(struct file *fp, int events, struct ucred *cred __unused,
    struct thread *td)
{
    struct door_pset *set = fp->f_data;
    int ready = 0;
    mtx_lock(&door_receive_set_lock);
    if (set->dead)
        ready = (events & (POLLIN | POLLRDNORM)) | POLLHUP;
    else if (set->owner != td->td_proc)
        ready = POLLERR;
    else if (door_pset_ready_locked(set))
        ready = events & (POLLIN | POLLRDNORM);
    else
        selrecord(td, &set->sel);
    mtx_unlock(&door_receive_set_lock);
    return (ready);
}

static int
door_pset_stat(struct file *fp, struct stat *sb, struct ucred *cred __unused)
{
    bzero(sb, sizeof(*sb));
    sb->st_mode = S_IFCHR | 0600;
    sb->st_uid = fp->f_cred->cr_uid;
    sb->st_gid = fp->f_cred->cr_gid;
    return (0);
}

static int
door_pset_kinfo(struct file *fp __unused, struct kinfo_file *kif,
    struct filedesc *fdp __unused)
{
    kif->kf_type = KF_TYPE_DOOR;
    strlcpy(kif->kf_path, "door-receive-set:[persistent]", sizeof(kif->kf_path));
    return (0);
}

static const struct fileops door_pset_fileops = {
    .fo_read = invfo_rdwr, .fo_write = invfo_rdwr, .fo_truncate = invfo_truncate,
    .fo_ioctl = invfo_ioctl, .fo_poll = door_pset_poll, .fo_kqfilter = door_pset_kqfilter,
    .fo_stat = door_pset_stat, .fo_close = door_pset_close,
    .fo_chmod = invfo_chmod, .fo_chown = invfo_chown, .fo_sendfile = invfo_sendfile,
    .fo_fill_kinfo = door_pset_kinfo, .fo_fork = door_pset_fork, .fo_flags = DFLAG_FORK,
};

int
door_receive_set_create_fd(struct thread *td, int *result)
{
    struct file *fp;
    struct door_pset *set;
    struct proc *owner = td->td_proc;
    int error, fd;
    error = falloc_noinstall(td, &fp);
    if (error != 0)
        return (error);
    set = malloc(sizeof(*set), M_DOORFS, M_WAITOK | M_ZERO);
    refcount_init(&set->refs, 1);
    set->owner = td->td_proc;
    set->generation = 1;
    knlist_init_mtx(&set->knlist, &door_receive_set_lock);
    /* Same publication interlock as endpoint creation: exit sets P2_WEXIT
     * before scanning owner objects. Never publish after that final scan. */
    PROC_LOCK(owner);
    if ((owner->p_flag2 & P2_WEXIT) != 0) {
        PROC_UNLOCK(owner);
        knlist_destroy(&set->knlist);
        free(set, M_DOORFS);
        fdrop(fp, td); /* still the unpublished badfileops file */
        return (ESRCH);
    }
    mtx_lock(&door_receive_set_lock);
    LIST_INSERT_HEAD(&door_psets, set, link);
    atomic_store_rel_int(&door_pset_count, door_pset_count + 1);
    mtx_unlock(&door_receive_set_lock);
    PROC_UNLOCK(owner);
    finit(fp, FREAD | FWRITE, DTYPE_DOOR, set, &door_pset_fileops);
    error = finstall(td, fp, &fd, O_CLOEXEC, NULL);
    fdrop(fp, td);
    if (error == 0)
        *result = fd;
    return (error);
}

static int
door_pset_get(struct thread *td, int fd, const cap_rights_t *rights,
    struct file **fp, struct door_pset **set)
{
    int error = fget(td, fd, rights, fp);
    if (error != 0)
        return (error);
    if ((*fp)->f_ops != &door_pset_fileops) {
        fdrop(*fp, td);
        return (EINVAL);
    }
    *set = (*fp)->f_data;
    return (0);
}

int
door_receive_set_ctl_fd(struct thread *td, int fd, struct door_ioc_receive_set_ctl *arg)
{
    static const cap_rights_t admin = CAP_RIGHTS_INITIALIZER(CAP_DOOR_ADMIN);
    static const cap_rights_t service = CAP_RIGHTS_INITIALIZER(CAP_DOOR_SERVICE);
    static const cap_rights_t info = CAP_RIGHTS_INITIALIZER(CAP_DOOR_INFO);
    struct file *fp, *endpoint = NULL;
    struct door_pset *set;
    struct door *door = NULL, *drop = NULL;
    uint64_t epoch = 0;
    uint32_t slot = DOOR_RECEIVE_SET_MAX;
    int error;
    if (arg->dirsc_version != DOOR_ABI_VERSION || arg->dirsc_flags != 0 ||
        arg->dirsc_generation != 0 || arg->dirsc_count != 0 || arg->dirsc_reserved != 0 ||
        arg->dirsc_op < DOOR_RECEIVE_SET_ADD || arg->dirsc_op > DOOR_RECEIVE_SET_QUERY ||
        ((arg->dirsc_op == DOOR_RECEIVE_SET_ADD || arg->dirsc_op == DOOR_RECEIVE_SET_REMOVE) ?
        arg->dirsc_cookie == 0 : arg->dirsc_cookie != 0) ||
        (arg->dirsc_op != DOOR_RECEIVE_SET_ADD && arg->dirsc_endpoint != -1))
        return (EINVAL);
    error = door_pset_get(td, fd, arg->dirsc_op == DOOR_RECEIVE_SET_QUERY ? &info : &admin,
        &fp, &set);
    if (error != 0)
        return (error);
    if (arg->dirsc_op == DOOR_RECEIVE_SET_ADD) {
        error = door_file_get_ref(td, arg->dirsc_endpoint, &service, &endpoint, &door);
        if (error != 0)
            goto out;
        error = door_owner_lock(door, td->td_proc);
        if (error != 0)
            goto out;
        if (!door->d_receive_manual) {
            mtx_unlock(&door->d_lock);
            error = EOPNOTSUPP;
            goto out;
        }
        epoch = door->d_receive_epoch;
        door_hold(door);
        /* Endpoint remains locked through membership publication. */
    }
    mtx_lock(&door_receive_set_lock);
    if (set->owner != td->td_proc)
        error = EPERM;
    else if (arg->dirsc_op == DOOR_RECEIVE_SET_QUERY) {
        arg->dirsc_flags = set->dead ? DOOR_RECEIVE_SET_DEAD : 0;
        arg->dirsc_generation = set->generation;
        arg->dirsc_count = set->count;
    } else if (set->dead)
        error = EBADF;
    else if (arg->dirsc_op == DOOR_RECEIVE_SET_ADD) {
        for (uint32_t i = 0; i < DOOR_RECEIVE_SET_MAX; i++) {
            if (set->members[i].door == NULL) { if (slot == DOOR_RECEIVE_SET_MAX) slot = i; }
            else if (set->members[i].door == door || set->members[i].cookie == arg->dirsc_cookie)
                error = EEXIST;
        }
        if (error == 0 && slot == DOOR_RECEIVE_SET_MAX)
            error = ENOSPC;
        if (error == 0 && set->generation == UINT64_MAX)
            error = EOVERFLOW;
        if (error == 0) {
            struct door_pset_member *m = &set->members[slot];
            m->door = door; m->epoch = epoch; m->cookie = arg->dirsc_cookie;
            m->ready = !door->d_receive_busy && !TAILQ_EMPTY(&door->d_pending) &&
                atomic_load_acq_int(&TAILQ_FIRST(&door->d_pending)->dc_request_ready) != 0;
            set->count++; set->generation++;
            door_pset_notify_locked(set);
        }
    } else if (arg->dirsc_op == DOOR_RECEIVE_SET_REMOVE) {
        for (uint32_t i = 0; i < DOOR_RECEIVE_SET_MAX; i++)
            if (set->members[i].door != NULL && set->members[i].cookie == arg->dirsc_cookie)
                slot = i;
        if (slot == DOOR_RECEIVE_SET_MAX)
            error = ENOENT;
        else if (set->members[slot].busy)
            error = EBUSY;
        else if (set->generation == UINT64_MAX)
            error = EOVERFLOW;
        else {
            drop = set->members[slot].door;
            bzero(&set->members[slot], sizeof(set->members[slot]));
            set->count--; set->generation++;
            door_pset_notify_locked(set);
        }
    } else { /* REVOKE: successful return is after all receive reservations. */
        for (uint32_t i = 0; i < DOOR_RECEIVE_SET_MAX; i++)
            if (set->members[i].busy)
                error = EBUSY;
        if (error == 0) {
            set->dead = true;
            if (set->generation != UINT64_MAX) set->generation++;
            door_pset_notify_locked(set);
        }
    }
    mtx_unlock(&door_receive_set_lock);
    if (door != NULL) {
        mtx_unlock(&door->d_lock);
        if (error != 0)
            door_drop(door);
    }
    if (drop != NULL)
        door_drop(drop);
out:
    if (endpoint != NULL) fdrop(endpoint, td);
    fdrop(fp, td);
    return (error);
}

int
door_receive_set_wait_fd(struct thread *td, int fd,
    struct door_ioc_receive_set_wait *arg, void *user_arg, int *result)
{
    static const cap_rights_t rights = CAP_RIGHTS_INITIALIZER(CAP_DOOR_SERVICE);
    struct door_ioc_receive *receive = &arg->dirsw_receive.dird_receive;
    struct door_receive_set_waiter waiter;
    struct door_pset *set;
    struct file *fp;
    int error;
    uint32_t start;
    bool nonblock;
    if (receive->direc_version != DOOR_ABI_VERSION ||
        (receive->direc_flags & ~(DOOR_RECEIVE_NONBLOCK | DOOR_RECEIVE_WITH_TRAILER | DOOR_RECEIVE_MAP_OOL | DOOR_RECEIVE_CLAIM_RIGHTS)) != 0 || receive->direc_reserved != 0 ||
        arg->dirsw_cookie != 0 || arg->dirsw_endpoint != 0)
        return (EINVAL);
    if (arg->dirsw_receive.dird_capacity > DOOR_MAX_DESC)
        return (E2BIG);
    if (arg->dirsw_receive.dird_capacity != 0 && arg->dirsw_receive.dird_desc_ptr == 0)
        return (EINVAL);
    error = door_pset_get(td, fd, &rights, &fp, &set);
    if (error != 0)
        return (error);
    nonblock = (receive->direc_flags & DOOR_RECEIVE_NONBLOCK) != 0;
    receive->direc_flags |= DOOR_RECEIVE_NONBLOCK;
    bzero(&waiter, sizeof(waiter));
    cv_init(&waiter.cv, "door persistent receive");
    waiter.set = set;
    mtx_lock(&door_receive_set_lock);
    LIST_INSERT_HEAD(&door_receive_set_waiters, &waiter, link);
    atomic_store_rel_int(&door_receive_set_waiter_count, door_receive_set_waiter_count + 1);
    for (;;) {
        waiter.notified = false;
        if (set->owner != td->td_proc || set->dead) {
            error = set->dead ? EBADF : EPERM;
            break;
        }
        start = set->cursor;
        for (uint32_t offset = 0; offset < DOOR_RECEIVE_SET_MAX; offset++) {
            uint32_t slot = (start + offset) % DOOR_RECEIVE_SET_MAX;
            struct door_pset_member *m = &set->members[slot];
            struct door *door;
            uint64_t epoch;
            if (m->door == NULL || m->busy)
                continue;
            door = m->door; epoch = m->epoch;
            m->busy = true;
            arg->dirsw_cookie = m->cookie;
            arg->dirsw_endpoint = door->d_uniquifier;
            mtx_unlock(&door_receive_set_lock);
            error = door_receive_request_full(door, td, receive, user_arg, result,
                &arg->dirsw_receive,
                (receive->direc_flags & DOOR_RECEIVE_MAP_OOL) != 0 ?
                sizeof(struct door_ioc_receive_set_wait_ool) :
                (receive->direc_flags & DOOR_RECEIVE_WITH_TRAILER) != 0 ?
                sizeof(struct door_ioc_receive_set_wait_trailer) : sizeof(*arg), epoch);
            /* Invalid members remain visible until explicit remove; report a
             * stable cookie even when shared RECEIVE rejected before copyout. */
            if (error == EBADF || error == EPERM) {
                int copied = copyout(arg, user_arg,
                    (receive->direc_flags & DOOR_RECEIVE_MAP_OOL) != 0 ?
                    sizeof(struct door_ioc_receive_set_wait_ool) :
                    (receive->direc_flags & DOOR_RECEIVE_WITH_TRAILER) != 0 ?
                    sizeof(struct door_ioc_receive_set_wait_trailer) : sizeof(*arg));
                if (copied != 0) error = copied;
            }
            mtx_lock(&door->d_lock);
            /* Last service close removes the owner-list anchor before revoke.
             * Shared RECEIVE can therefore report owner EPERM for a dead
             * member. Preserve EPERM for live ownership/epoch changes only. */
            if (error == EPERM && (door->d_orphaning || door->d_revoked))
                error = EBADF;
            mtx_lock(&door_receive_set_lock);
            m->ready = door->d_revoked || door->d_orphaning ||
                door->d_receive_epoch != m->epoch ||
                (!door->d_receive_busy && !TAILQ_EMPTY(&door->d_pending) &&
                atomic_load_acq_int(&TAILQ_FIRST(&door->d_pending)->dc_request_ready) != 0);
            m->busy = false;
            mtx_unlock(&door->d_lock);
            if (error == 0) set->cursor = (slot + 1) % DOOR_RECEIVE_SET_MAX;
            if (error != EAGAIN || m->ready)
                door_pset_notify_locked(set);
            if (error != EAGAIN)
                goto done;
            if (set->dead || set->owner != td->td_proc) {
                error = set->dead ? EBADF : EPERM;
                goto done;
            }
        }
        if (nonblock) { error = EAGAIN; break; }
        error = waiter.notified ? 0 : cv_wait_sig(&waiter.cv, &door_receive_set_lock);
        if (error != 0)
            break;
    }
done:
    LIST_REMOVE(&waiter, link);
    atomic_store_rel_int(&door_receive_set_waiter_count, door_receive_set_waiter_count - 1);
    mtx_unlock(&door_receive_set_lock);
    cv_destroy(&waiter.cv);
    fdrop(fp, td);
    return (error);
}
