/*-
 * Copyright (c) 2026 Eduard Siboshvili
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/capsicum.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/fcntl.h>
#include <sys/malloc.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/stdint.h>
#include <sys/ucred.h>
#include <sys/event.h>
#include <sys/proc.h>
#include <sys/poll.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <machine/atomic.h>

#include <sys/door_impl.h>

static fo_rdwr_t door_file_read;
static fo_kqfilter_t door_file_kqfilter;
static fo_poll_t door_file_poll;
static fo_stat_t door_file_stat;
static fo_close_t door_file_close;
static fo_fill_kinfo_t door_file_fill_kinfo;

static fo_fork_t door_client_nopass_fork;
static fo_close_t door_client_file_close;
static fo_fill_kinfo_t door_client_file_fill_kinfo;

static const struct fileops door_fileops = {
    .fo_read = door_file_read,
    .fo_write = invfo_rdwr,
    .fo_truncate = invfo_truncate,
    .fo_ioctl = invfo_ioctl,
    .fo_poll = door_file_poll,
    .fo_kqfilter = door_file_kqfilter,
    .fo_stat = door_file_stat,
    .fo_close = door_file_close,
    .fo_chmod = invfo_chmod,
    .fo_chown = invfo_chown,
    .fo_sendfile = invfo_sendfile,
    .fo_fill_kinfo = door_file_fill_kinfo,
    .fo_flags = DFLAG_PASSABLE,
};
static const struct fileops door_client_fileops = {
    .fo_read = door_file_read,
    .fo_write = invfo_rdwr,
    .fo_truncate = invfo_truncate,
    .fo_ioctl = invfo_ioctl,
    .fo_poll = door_file_poll,
    .fo_kqfilter = door_file_kqfilter,
    .fo_stat = door_file_stat,
    .fo_close = door_client_file_close,
    .fo_chmod = invfo_chmod,
    .fo_chown = invfo_chown,
    .fo_sendfile = invfo_sendfile,
    .fo_fill_kinfo = door_client_file_fill_kinfo,
    .fo_flags = DFLAG_PASSABLE,
};

/* Identical operations; delegation is denied by descriptor-transfer paths. */
static const struct fileops door_client_nopass_fileops = {
    .fo_read = door_file_read,
    .fo_write = invfo_rdwr,
    .fo_truncate = invfo_truncate,
    .fo_ioctl = invfo_ioctl,
    .fo_poll = door_file_poll,
    .fo_kqfilter = door_file_kqfilter,
    .fo_stat = door_file_stat,
    .fo_close = door_client_file_close,
    .fo_chmod = invfo_chmod,
    .fo_chown = invfo_chown,
    .fo_sendfile = invfo_sendfile,
    .fo_fill_kinfo = door_client_file_fill_kinfo,
    .fo_fork = door_client_nopass_fork,
    .fo_flags = DFLAG_FORK,
};

/*
 * fdcopy() uses PASSABLE as its default inheritance rule too. Keep fork
 * inheritance without enabling SCM_RIGHTS/Doors transfer: share the same file,
 * with one reference per inherited descriptor. The DFLAG_FORK second pass
 * needs no fixups because neither the object nor its operations are cloned.
 */
static int
door_client_nopass_fork(struct filedesc *fdp __unused, struct file *source,
    struct file **result, struct proc *child __unused,
    struct thread *td __unused)
{

	if (source == NULL)
		return (0); /* fdcopy second pass */
	if (!fhold(source))
		return (EBADF);
	*result = source;
	return (0);
}

static int
door_file_read(struct file *fp, struct uio *uio,
    struct ucred *cred __unused, int flags __unused, struct thread *td)
{
	return (door_completion_read(fp->f_data, uio, td));
}

static void
door_completion_detach(struct knote *kn)
{
	struct door *door;

	door = kn->kn_hook;
	knlist_remove(&door->d_completion_knlist, kn, 0);
	door_drop(door);
}

static int
door_completion_ready(struct knote *kn, long hint __unused)
{
	struct door *door;

	door = kn->kn_hook;
	mtx_assert(&door->d_lock, MA_OWNED);
	kn->kn_data = door->d_pending_count;
	if (door->d_revoked) {
		kn->kn_flags |= EV_EOF;
		return (1);
	}

	return (door->d_pending_count != 0 &&
	    (!door->d_receive_manual || (!door->d_receive_busy &&
	    atomic_load_acq_int(&TAILQ_FIRST(&door->d_pending)->dc_request_ready) != 0)));
}

static struct filterops door_completion_filter = {
	.f_isfd = 1,
	.f_detach = door_completion_detach,
	.f_event = door_completion_ready,
};

static int
door_file_kqfilter(struct file *fp, struct knote *kn)
{
	struct door *door;
	int error;

	if (kn->kn_filter != EVFILT_READ)
		return (EINVAL);

	door = fp->f_data;
	error = door_owner_lock(door, curthread->td_proc);
	if (error != 0)
		return (error);
	if (!door->d_completion_manual && !door->d_receive_manual) {
		mtx_unlock(&door->d_lock);
		return (EINVAL);
	}

	door_hold(door);
	kn->kn_hook = door;
	kn->kn_fop = &door_completion_filter;
	knlist_add(&door->d_completion_knlist, kn, 1);
	mtx_unlock(&door->d_lock);
	return (0);
}

static int
door_file_poll(struct file *fp, int events, struct ucred *cred, struct thread *td)
{
	struct door *door = fp->f_data;
	int error, ready;

	if (!door->d_receive_manual)
		return (invfo_poll(fp, events, cred, td));
	error = door_owner_lock(door, td->td_proc);
	if (error != 0)
		return (error == EBADF ? POLLHUP : POLLERR);
	ready = 0;
	if (!door->d_receive_busy && door->d_pending_count != 0 &&
	    atomic_load_acq_int(&TAILQ_FIRST(&door->d_pending)->dc_request_ready) != 0)
		ready = events & (POLLIN | POLLRDNORM);
	if (ready == 0)
		selrecord(td, &door->d_receive_sel);
	mtx_unlock(&door->d_lock);
	return (ready);
}

bool
door_file_is_door(const struct file *fp)
{
	return (fp->f_type == DTYPE_DOOR &&
	    (fp->f_ops == &door_fileops || fp->f_ops == &door_client_fileops ||
	    fp->f_ops == &door_client_nopass_fileops));
}

bool
door_file_is_live(const struct file *fp)
{
	struct door *door;
	bool live;

	if (!door_file_is_door(fp) || fp->f_data == NULL)
		return (false);
	door = fp->f_data;
	mtx_lock(&door->d_lock);
	live = !door->d_revoked && !door->d_orphaning;
	mtx_unlock(&door->d_lock);
	return (live);
}

static int
door_file_stat(
    struct file *fp, struct stat *sb, struct ucred *active_cred __unused)
{
	if (fp->f_data == NULL)
		return (ENXIO);

	bzero(sb, sizeof(*sb));
	sb->st_mode = S_IFREG | 0600;
	sb->st_nlink = 1;
	sb->st_blksize = PAGE_SIZE;
	return (0);
}

static int
door_file_close(struct file *fp, struct thread *td __unused)
{
	struct door *door;

	door = fp->f_data;
    if (door != NULL && door->d_completion_manual) {
        mtx_lock(&door->d_lock);
        door_gc_changed();
        if (door->d_gc_completion_file == fp)
            door->d_gc_completion_file = NULL;
        mtx_unlock(&door->d_lock);
    }
	fp->f_data = NULL;

	if (door != NULL) {
		/*
		 * The file reference still protects door while the helper possibly
		 * removes the owner-list reference.
		 */
		door_last_file_closed(door);
		door_drop(door); /* file reference */
	}

	return (0);
}

static int
door_file_fill_kinfo(
    struct file *fp, struct kinfo_file *kif, struct filedesc *fdp __unused)
{
	struct door *door;
	uint64_t cookie;

	kif->kf_type = KF_TYPE_DOOR;
	door = fp->f_data;

	if (door == NULL) {
		strlcpy(kif->kf_path, "door:[closed]", sizeof(kif->kf_path));
		return (0);
	}

	/* The live struct file reference protects f_data. */
	cookie = door->d_cookie;
	snprintf(kif->kf_path, sizeof(kif->kf_path),
	    "door:[id=%#jx cookie=%#jx]", (uintmax_t)door->d_uniquifier,
	    (uintmax_t)cookie);
	return (0);
}
static int
door_client_file_close(struct file *fp, struct thread *td __unused)
{
	struct door *door;

	door = fp->f_data;
	fp->f_data = NULL;
	if (door != NULL) {
		door_client_closed(door);
		door_drop(door);
	}
	return (0);
}

static int
door_client_file_fill_kinfo(
    struct file *fp, struct kinfo_file *kif, struct filedesc *fdp __unused)
{
	struct door *door;

	kif->kf_type = KF_TYPE_DOOR;
	door = fp->f_data;
	if (door == NULL) {
		strlcpy(
		    kif->kf_path, "door-client:[closed]", sizeof(kif->kf_path));
		return (0);
	}

	snprintf(kif->kf_path, sizeof(kif->kf_path), "door-client:[id=%#jx]",
	    (uintmax_t)door->d_uniquifier);
	return (0);
}

int
door_client_file_install_policy(struct thread *td, struct door *door,
    bool passable, int *fdp)
{
	struct file *fp;
	int error, fd;

	/* Reserve the file/descriptor before committing a logical client.
	 * An unsuccessful installation must not create a false zero epoch. */
	error = falloc(td, &fp, &fd, 0);
	if (error != 0)
		return (error);
	error = door_client_open(door);
	if (error != 0) {
		fdclose(td, fp, fd);
		fdrop(fp, td);
		return (error);
	}

	door_hold(door);
	finit(fp, FREAD | FWRITE, DTYPE_DOOR, door,
	    passable ? &door_client_fileops : &door_client_nopass_fileops);
	fdrop(fp, td);
	*fdp = fd;
	return (0);
}

int
door_client_file_install(struct thread *td, struct door *door, int *fdp)
{

	return (door_client_file_install_policy(td, door, true, fdp));
}

/*
 * Replace an open(2) result with a native Door client file.
 *
 * The source file must be held by the caller.  The new file owns one Door
 * reference and one logical client-open reference, exactly like a capability
 * returned by door_named_connect().
 */
int
door_file_clone(struct file *source, struct file *destination, int flags,
    struct ucred *cred)
{
	struct door *door;
	int error;

	if (source == NULL || destination == NULL ||
	    !door_file_is_door(source) || source->f_data == NULL)
		return (EINVAL);

	door = source->f_data;
	error = door_check_jail(door, cred);
	if (error != 0)
		return (error);
	error = door_client_open(door);
	if (error != 0)
		return (error);

	door_hold(door);
	/* A pathname clone must not restore delegation denied by its source. */
	finit(destination, flags, DTYPE_DOOR, door,
	    (source->f_ops->fo_flags & DFLAG_PASSABLE) != 0 ?
	    &door_client_fileops : &door_client_nopass_fileops);
	return (0);
}

int
door_file_install(struct thread *td, struct door *door, int *fdp)
{
	struct file *fp;
	int error, fd;

	error = falloc(td, &fp, &fd, door->d_receive_manual ? O_CLOEXEC : 0);

	if (error != 0)
		return (error);

	door_hold(door);

	finit(fp, FREAD | FWRITE, DTYPE_DOOR, door, &door_fileops);
	door_file_installed(door);
    if (door->d_completion_manual) {
        mtx_lock(&door->d_lock);
        door_gc_changed();
        if (door->d_gc_completion_file != NULL)
            door->d_gc_completion_opaque = true;
        else if (!door->d_gc_completion_opaque)
            door->d_gc_completion_file = fp;
        mtx_unlock(&door->d_lock);
    }
	fdrop(fp, td);
	*fdp = fd;
	return (0);
}

int
door_file_get(struct thread *td, int fd, struct door **doorp)
{
	static const cap_rights_t rights =
	    CAP_RIGHTS_INITIALIZER(CAP_DOOR_ADMIN);
	struct file *fp;
	struct door *door;
	int error;

	error = fget(td, fd, &rights, &fp);

	if (error != 0)
		return (error);

	if (fp->f_type != DTYPE_DOOR || fp->f_ops != &door_fileops ||
	    fp->f_data == NULL) {
		fdrop(fp, td);
		return (EINVAL);
	}

	door = fp->f_data;
	door_hold(door);
	fdrop(fp, td);
	*doorp = door;
	return (0);
}

/*
 * Return a Door protected by the held file reference in *fpp.  This helper
 * performs only descriptor/fileops validation; syscall semantics belong to
 * door_syscall.c.
 */
int
door_file_get_ref(
    struct thread *td, int fd, const cap_rights_t *rights, struct file **fpp,
    struct door **doorp)
{
	struct file *fp;
	int error;

	error = fget(td, fd, rights, &fp);
	if (error != 0)
		return (error);
	if ((fp->f_flag & (FREAD | FWRITE)) == 0)
		error = EBADF;
	else if (!door_file_is_door(fp))
		error = ENOTTY;
	else if (fp->f_data == NULL)
		error = ENXIO;
	else {
		*fpp = fp;
		*doorp = fp->f_data;
		return (0);
	}
	fdrop(fp, td);
	return (error);
}

/* A one-shot receive authority: WAITING -> READY on owner exit, then claim.
 * Its file reference pins the queue; an inactive token is only an observer. */
static void
door_receive_backup_emit_locked(struct door_receive_backup *backup)
{
    selwakeup(&backup->sel);
    KNOTE_LOCKED(&backup->knlist, 0);
}

/* Owner-exit publishes state under the list lock, but emits events afterward. */
void
door_receive_backup_notify_locked(struct door *door)
{
    mtx_assert(&door->d_lock, MA_OWNED);
    if (door->d_receive_backup != NULL)
        door_receive_backup_emit_locked(door->d_receive_backup);
}

void
door_receive_backup_invalidate_locked(struct door *door, uint32_t state)
{
    struct door_receive_backup *backup = door->d_receive_backup;
    mtx_assert(&door->d_lock, MA_OWNED);
    if (backup == NULL)
        return;
    backup->state = state;
    door_backup_queue_source_locked(door, false);
    door->d_receive_backup = NULL;
    if (backup->counted) {
        KASSERT(door->d_file_count != 0, ("backup file count underflow"));
        door->d_file_count--;
        backup->counted = false;
    }
    door_receive_backup_emit_locked(backup);
}

bool
door_receive_backup_owner_exit_locked(struct door *door)
{
    struct door_receive_backup *backup = door->d_receive_backup;
    mtx_assert(&door->d_lock, MA_OWNED);
    if (backup == NULL || !backup->armed || door->d_revoked ||
        (backup->callback ? (door->d_receive_manual || door->d_completion_manual ||
        !door_shm_transfer_idle_locked(door)) :
        !door->d_receive_manual) || backup->state != DOOR_RECEIVE_BACKUP_WAITING)
        return (false);
    if (backup->epoch != door->d_receive_epoch || door->d_receive_epoch == UINT64_MAX)
        return (false);
    if (backup->callback)
        door_shm_receive_handoff_locked(door);
    door->d_receive_epoch++;
    door->d_owner_pid = -1;
    backup->epoch = door->d_receive_epoch;
    backup->state = DOOR_RECEIVE_BACKUP_READY;
    if (backup->callback) {
        /* Queued requests survive; assigned requests belong to dying threads.
         * Abandoned live offers must never unpause this ownerless queue. */
        door->d_callback_offer = NULL;
        door->d_callback_paused = true;
        door->d_callback_needs_attach = true;
        door->d_callback_configured = false;
            door->d_callback_pool_target = 0;
        door->d_cookie = 0;
    }
    door_backup_queue_source_locked(door, true);
    return (true);
}

static void
door_receive_backup_drop(struct door_receive_backup *backup)
{
    if (!refcount_release(&backup->refs))
        return;
    seldrain(&backup->sel);
    knlist_destroy(&backup->knlist);
    filecaps_free(&backup->caps);
    door_drop(backup->door);
    free(backup, M_DOORFS);
}

static int
door_receive_backup_close(struct file *fp, struct thread *td __unused)
{
    struct door_receive_backup *backup = fp->f_data;
    struct door *door = backup->door;
    bool revoke, counted;
    fp->f_data = NULL;
    mtx_lock(&door->d_lock);
    door_gc_changed();
    backup->file = NULL;
    revoke = door->d_receive_backup == backup &&
        backup->state == DOOR_RECEIVE_BACKUP_READY;
    if (door->d_receive_backup == backup)
        door->d_receive_backup = NULL;
    if (revoke)
        door->d_orphaning = true;
    counted = backup->counted;
    backup->counted = false;
    backup->state = DOOR_RECEIVE_BACKUP_DEAD;
    door_receive_backup_emit_locked(backup);
    mtx_unlock(&door->d_lock);
    if (revoke)
        (void)door_revoke(door);
    if (counted)
        door_last_file_closed(door);
    door_receive_backup_drop(backup);
    return (0);
}

static void
door_receive_backup_detach(struct knote *kn)
{
    struct door_receive_backup *backup = kn->kn_hook;
    knlist_remove(&backup->knlist, kn, 0);
    door_receive_backup_drop(backup);
}

static int
door_receive_backup_ready(struct knote *kn, long hint __unused)
{
    struct door_receive_backup *backup = kn->kn_hook;
    mtx_assert(&backup->door->d_lock, MA_OWNED);
    bool ready = backup->armed && backup->state != DOOR_RECEIVE_BACKUP_WAITING;
    kn->kn_data = ready ? backup->state : 0;
    if (ready && backup->state != DOOR_RECEIVE_BACKUP_READY)
        kn->kn_flags |= EV_EOF;
    return (ready);
}

static struct filterops door_receive_backup_filter = {
    .f_isfd = 1, .f_detach = door_receive_backup_detach,
    .f_event = door_receive_backup_ready,
};

static int
door_receive_backup_kqfilter(struct file *fp, struct knote *kn)
{
    struct door_receive_backup *backup = fp->f_data;
    if (kn->kn_filter != EVFILT_READ)
        return (EINVAL);
    refcount_acquire(&backup->refs);
    mtx_lock(&backup->door->d_lock);
    kn->kn_hook = backup;
    kn->kn_fop = &door_receive_backup_filter;
    knlist_add(&backup->knlist, kn, 1);
    mtx_unlock(&backup->door->d_lock);
    return (0);
}

static int
door_receive_backup_poll(struct file *fp, int events,
    struct ucred *cred __unused, struct thread *td)
{
    struct door_receive_backup *backup = fp->f_data;
    int ready = 0;
    mtx_lock(&backup->door->d_lock);
    if (backup->armed && backup->state != DOOR_RECEIVE_BACKUP_WAITING) {
        ready = events & (POLLIN | POLLRDNORM);
        if (backup->state != DOOR_RECEIVE_BACKUP_READY)
            ready |= POLLHUP;
    } else
        selrecord(td, &backup->sel);
    mtx_unlock(&backup->door->d_lock);
    return (ready);
}

static int
door_receive_backup_stat(struct file *fp, struct stat *sb, struct ucred *cred __unused)
{
    bzero(sb, sizeof(*sb));
    sb->st_mode = S_IFCHR | 0600;
    sb->st_uid = fp->f_cred->cr_uid;
    sb->st_gid = fp->f_cred->cr_gid;
    return (0);
}

static int
door_receive_backup_kinfo(struct file *fp __unused, struct kinfo_file *kif,
    struct filedesc *fdp __unused)
{
    kif->kf_type = KF_TYPE_DOOR;
    strlcpy(kif->kf_path, "door-receive:[backup]", sizeof(kif->kf_path));
    return (0);
}

static const struct fileops door_receive_backup_fileops = {
    .fo_read = invfo_rdwr, .fo_write = invfo_rdwr, .fo_truncate = invfo_truncate,
    .fo_ioctl = invfo_ioctl, .fo_poll = door_receive_backup_poll,
    .fo_kqfilter = door_receive_backup_kqfilter, .fo_stat = door_receive_backup_stat,
    .fo_close = door_receive_backup_close, .fo_chmod = invfo_chmod,
    .fo_chown = invfo_chown, .fo_sendfile = invfo_sendfile,
    .fo_fill_kinfo = door_receive_backup_kinfo, .fo_flags = DFLAG_PASSABLE,
};

bool
door_receive_backup_is_file(const struct file *fp)
{
    return (fp != NULL && fp->f_ops == &door_receive_backup_fileops);
}

static int
door_backup_create_fd(struct thread *td, int source_fd, int *result, bool callback,
    struct file **pin)
{
    static const cap_rights_t rights =
        CAP_RIGHTS_INITIALIZER(CAP_DOOR_ADMIN | CAP_DOOR_SERVICE);
    struct file *source, *fp;
    struct filecaps caps;
    struct door *door;
    struct door_receive_backup *backup;
    uint64_t epoch;
    int error, fd;

    filecaps_init(&caps);
    error = fget_cap(td, source_fd, &rights, NULL, &source, &caps);
    if (error != 0) {
        filecaps_free(&caps);
        return (error);
    }
    if (!door_file_is_door(source) || source->f_data == NULL) {
        error = EINVAL;
        goto out;
    }
    if ((source->f_ops->fo_flags & DFLAG_PASSABLE) == 0) {
        error = EOPNOTSUPP;
        goto out;
    }
    door = source->f_data;
    error = door_owner_lock(door, td->td_proc);
    if (error != 0)
        goto out;
    epoch = door->d_receive_epoch;
    if (callback ? (door->d_receive_manual || door->d_completion_manual) : !door->d_receive_manual)
        error = EOPNOTSUPP;
    else if (door->d_receive_backup != NULL ||
        (callback ? !door_shm_transfer_idle_locked(door) : door->d_shm_region_count != 0) ||
        (callback && (door->d_callback_offer != NULL || door->d_callback_needs_attach)))
        error = EBUSY;
    else if (epoch > UINT64_MAX - 2)
        error = EOVERFLOW;
    mtx_unlock(&door->d_lock);
    if (error != 0)
        goto out;
    backup = malloc(sizeof(*backup), M_DOORFS, M_WAITOK | M_ZERO);
    backup->door = door;
    backup->callback = callback;
    backup->epoch = epoch;
    refcount_init(&backup->refs, 1);
    filecaps_move(&caps, &backup->caps);
    knlist_init_mtx(&backup->knlist, &door->d_lock);
    error = falloc_noinstall(td, &fp);
    if (error != 0) {
        knlist_destroy(&backup->knlist);
        filecaps_free(&backup->caps);
        free(backup, M_DOORFS);
        goto out;
    }
    door_hold(door);
    door_file_installed(door);
    backup->counted = true;
    backup->file = fp;
    finit(fp, FREAD | FWRITE, DTYPE_DOOR, backup, &door_receive_backup_fileops);
    error = finstall(td, fp, &fd, O_CLOEXEC, NULL);
    if (error == 0) {
        error = door_owner_lock(door, td->td_proc);
        if (error == 0) {
            if (door->d_receive_epoch != epoch)
                error = EALREADY;
            else if (door->d_receive_backup != NULL ||
        (callback ? !door_shm_transfer_idle_locked(door) : door->d_shm_region_count != 0) ||
                (callback && (door->d_callback_offer != NULL || door->d_callback_needs_attach)))
                error = EBUSY;
            else {
                backup->armed = true;
                door_gc_changed();
                door->d_receive_backup = backup;
            }
            mtx_unlock(&door->d_lock);
        }
        if (error != 0)
            fdclose(td, fp, fd);
        else
            *result = fd;
    }
    if (error == 0 && pin != NULL)
        *pin = fp; /* Transfer the constructor pin, never recapture an FD slot. */
    else
        fdrop(fp, td);
out:
    filecaps_free(&caps);
    fdrop(source, td);
    return (error);
}

int
door_receive_backup_create_fd(struct thread *td, int source_fd, int *result)
{
    return (door_backup_create_fd(td, source_fd, result, false, NULL));
}

int
door_callback_backup_create_fd(struct thread *td, int source_fd, int *result)
{
    return (door_backup_create_fd(td, source_fd, result, true, NULL));
}

int
door_backup_queue_token_create_fd(struct thread *td, int source_fd, bool callback,
    int *result, struct file **pin)
{
    return (door_backup_create_fd(td, source_fd, result, callback, pin));
}

static int
door_backup_claim_fd(struct thread *td, int token_fd, int *result, bool callback)
{
    static const cap_rights_t rights = CAP_RIGHTS_INITIALIZER(CAP_WRITE);
    struct file *token, *fp;
    struct door_receive_backup *backup;
    struct door *door;
    struct filecaps caps;
    int error, fd;

    error = fget(td, token_fd, &rights, &token);
    if (error != 0)
        return (error);
    if (token->f_ops != &door_receive_backup_fileops) {
        error = EINVAL;
        goto out;
    }
    backup = token->f_data;
    if (backup->callback != callback) {
        error = EINVAL;
        goto out;
    }
    door = backup->door;
    error = falloc_noinstall(td, &fp);
    if (error != 0)
        goto out;
    door_hold(door);
    door_file_installed(door);
    finit(fp, FREAD | FWRITE, DTYPE_DOOR, door, &door_fileops);
    filecaps_init(&caps);
    (void)filecaps_copy(&backup->caps, &caps, true);
    error = finstall(td, fp, &fd, O_CLOEXEC, &caps);
    filecaps_free(&caps);
    if (error == 0) {
        error = door_receive_backup_claim_owner(backup, td);
        if (error != 0)
            fdclose(td, fp, fd);
        else
            *result = fd;
    }
    fdrop(fp, td);
out:
    fdrop(token, td);
    return (error);
}

int
door_receive_backup_claim_fd(struct thread *td, int token_fd, int *result)
{
    return (door_backup_claim_fd(td, token_fd, result, false));
}

int
door_callback_backup_claim_fd(struct thread *td, int token_fd, int *result)
{
    return (door_backup_claim_fd(td, token_fd, result, true));
}

int
door_receive_backup_query_fd(struct thread *td, int token_fd,
    struct door_ioc_receive_backup *status)
{
    static const cap_rights_t rights = CAP_RIGHTS_INITIALIZER(CAP_FSTAT);
    struct file *token;
    struct door_receive_backup *backup;
    int error = fget(td, token_fd, &rights, &token);
    if (error != 0)
        return (error);
    if (token->f_ops != &door_receive_backup_fileops) {
        fdrop(token, td);
        return (EINVAL);
    }
    backup = token->f_data;
    mtx_lock(&backup->door->d_lock);
    error = backup->armed ? 0 : EAGAIN;
    if (error == 0) {
        status->dirb_state = backup->state;
        status->dirb_reserved = 0;
        status->dirb_epoch = backup->epoch;
    }
    mtx_unlock(&backup->door->d_lock);
    fdrop(token, td);
    return (error);
}

/* An offer delegates permission to claim one receiver generation. It is not
 * itself a service FD. Closing it neither transfers nor revokes the queue. */
struct door_receive_offer {
	struct door *door;
	struct filecaps caps;
	uint64_t epoch;
    bool callback;
	bool armed; /* d_lock; immutable after successful publication */
};

static int
door_receive_offer_close(struct file *fp, struct thread *td __unused)
{
	struct door_receive_offer *offer = fp->f_data;

	fp->f_data = NULL;
    if (offer->callback) {
        mtx_lock(&offer->door->d_lock);
        if (offer->door->d_callback_offer == offer) {
            offer->door->d_callback_offer = NULL;
            offer->door->d_callback_paused = false;
            door_callback_notify_locked(offer->door);
        }
        mtx_unlock(&offer->door->d_lock);
    }
	filecaps_free(&offer->caps);
	door_last_file_closed(offer->door);
	door_drop(offer->door);
	free(offer, M_DOORFS);
	return (0);
}

static int
door_receive_offer_stat(struct file *fp, struct stat *sb,
    struct ucred *cred __unused)
{
	bzero(sb, sizeof(*sb));
	sb->st_mode = S_IFCHR | 0600;
	sb->st_uid = fp->f_cred->cr_uid;
	sb->st_gid = fp->f_cred->cr_gid;
	return (0);
}

static int
door_receive_offer_kinfo(struct file *fp __unused, struct kinfo_file *kif,
    struct filedesc *fdp __unused)
{
	kif->kf_type = KF_TYPE_DOOR;
	strlcpy(kif->kf_path, "door-receive:[claim-offer]", sizeof(kif->kf_path));
	return (0);
}

static const struct fileops door_receive_offer_fileops = {
	.fo_read = invfo_rdwr,
	.fo_write = invfo_rdwr,
	.fo_truncate = invfo_truncate,
	.fo_ioctl = invfo_ioctl,
	.fo_poll = invfo_poll,
	.fo_kqfilter = invfo_kqfilter,
	.fo_stat = door_receive_offer_stat,
	.fo_close = door_receive_offer_close,
	.fo_chmod = invfo_chmod,
	.fo_chown = invfo_chown,
	.fo_sendfile = invfo_sendfile,
	.fo_fill_kinfo = door_receive_offer_kinfo,
	.fo_flags = DFLAG_PASSABLE,
};

int
door_receive_offer_fd(struct thread *td, int source_fd, int *result)
{
	static const cap_rights_t rights =
	    CAP_RIGHTS_INITIALIZER(CAP_DOOR_ADMIN | CAP_DOOR_SERVICE);
	struct door_receive_offer *offer;
	struct file *source, *fp;
	struct filecaps caps;
	struct door *door;
	uint64_t epoch;
	int error, fd;

	filecaps_init(&caps);
	error = fget_cap(td, source_fd, &rights, NULL, &source, &caps);
	if (error != 0) {
		filecaps_free(&caps);
		return (error);
	}
	if (!door_file_is_door(source) || source->f_data == NULL) {
		error = EINVAL;
		goto drop_source;
	}
	if ((source->f_ops->fo_flags & DFLAG_PASSABLE) == 0) {
		error = EOPNOTSUPP;
		goto drop_source;
	}
	door = source->f_data;
	error = door_owner_lock(door, td->td_proc);
	if (error != 0)
		goto drop_source;
	epoch = door->d_receive_epoch;
	if (!door->d_receive_manual)
		error = EOPNOTSUPP;
	else if (door->d_shm_region_count != 0)
		error = EBUSY;
	else if (epoch == UINT64_MAX)
		error = EOVERFLOW;
	mtx_unlock(&door->d_lock);
	if (error != 0)
		goto drop_source;

	offer = malloc(sizeof(*offer), M_DOORFS, M_WAITOK | M_ZERO);
	offer->door = door;
	offer->epoch = epoch;
	filecaps_move(&caps, &offer->caps);
	error = falloc_noinstall(td, &fp);
	if (error != 0) {
		filecaps_free(&offer->caps);
		free(offer, M_DOORFS);
		goto drop_source;
	}
	door_hold(door);
	door_file_installed(door);
	finit(fp, FWRITE, DTYPE_DOOR, offer, &door_receive_offer_fileops);
	error = finstall(td, fp, &fd, O_CLOEXEC, NULL);
	if (error == 0) {
		error = door_owner_lock(door, td->td_proc);
		if (error == 0) {
			if (door->d_receive_epoch != epoch)
				error = EALREADY;
			else
				offer->armed = true;
			mtx_unlock(&door->d_lock);
		}
		if (error != 0)
			fdclose(td, fp, fd);
		else
			*result = fd;
	}
	fdrop(fp, td);
drop_source:
	filecaps_free(&caps);
	fdrop(source, td);
	return (error);
}

int
door_callback_offer_fd(struct thread *td, int source_fd, int *result)
{
	static const cap_rights_t rights =
	    CAP_RIGHTS_INITIALIZER(CAP_DOOR_ADMIN | CAP_DOOR_SERVICE);
	struct door_receive_offer *offer;
	struct file *source, *fp;
	struct filecaps caps;
	struct door *door;
	uint64_t epoch;
	int error, fd;

	filecaps_init(&caps);
	error = fget_cap(td, source_fd, &rights, NULL, &source, &caps);
	if (error != 0) {
		filecaps_free(&caps);
		return (error);
	}
	if (!door_file_is_door(source) || source->f_data == NULL) {
		error = EINVAL;
		goto drop_source;
	}
	if ((source->f_ops->fo_flags & DFLAG_PASSABLE) == 0) {
		error = EOPNOTSUPP;
		goto drop_source;
	}
	door = source->f_data;
	error = door_owner_lock(door, td->td_proc);
	if (error != 0)
		goto drop_source;
	epoch = door->d_receive_epoch;
    if (door->d_receive_manual || door->d_completion_manual)
        error = EOPNOTSUPP;
    else if (door->d_callback_offer != NULL || door->d_callback_needs_attach)
        error = EBUSY;
	else if (!door_shm_transfer_idle_locked(door))
		error = EBUSY;
	else if (epoch == UINT64_MAX)
		error = EOVERFLOW;
	mtx_unlock(&door->d_lock);
	if (error != 0)
		goto drop_source;

	offer = malloc(sizeof(*offer), M_DOORFS, M_WAITOK | M_ZERO);
    offer->callback = true;
	offer->door = door;
	offer->epoch = epoch;
	filecaps_move(&caps, &offer->caps);
	error = falloc_noinstall(td, &fp);
	if (error != 0) {
		filecaps_free(&offer->caps);
		free(offer, M_DOORFS);
		goto drop_source;
	}
	door_hold(door);
	door_file_installed(door);
	finit(fp, FWRITE, DTYPE_DOOR, offer, &door_receive_offer_fileops);
	error = finstall(td, fp, &fd, O_CLOEXEC, NULL);
	if (error == 0) {
		error = door_owner_lock(door, td->td_proc);
		if (error == 0) {
			if (door->d_receive_epoch != epoch)
				error = EALREADY;
            else if (door->d_callback_offer != NULL || door->d_callback_needs_attach ||
                !door_shm_transfer_idle_locked(door))
                error = EBUSY;
            else {
                offer->armed = true;
                door->d_callback_offer = offer;
                door->d_callback_paused = true;
                door->d_idle_server_hint = NULL;
            }
			mtx_unlock(&door->d_lock);
		}
		if (error != 0)
			fdclose(td, fp, fd);
		else
			*result = fd;
	}
	fdrop(fp, td);
drop_source:
	filecaps_free(&caps);
	fdrop(source, td);
	return (error);
}

int
door_receive_claim_fd(struct thread *td, int offer_fd, int *result)
{
	static const cap_rights_t rights = CAP_RIGHTS_INITIALIZER(CAP_WRITE);
	struct door_receive_offer *offer;
	struct file *token, *fp;
	struct filecaps caps;
	struct door *door;
	int error, fd;

	error = fget(td, offer_fd, &rights, &token);
	if (error != 0)
		return (error);
	if (token->f_ops != &door_receive_offer_fileops) {
		error = EINVAL;
		goto drop_token;
	}
	offer = token->f_data;
    if (offer->callback) {
        error = EINVAL;
        goto drop_token;
    }
	door = offer->door;
	mtx_lock(&door->d_lock);
	error = offer->armed ? 0 : EAGAIN;
	mtx_unlock(&door->d_lock);
	if (error != 0)
		goto drop_token;

	/* Prepare the recipient FD first. Any allocation failure preserves owner
	 * and offer generation. The immutable captured policy is never consumed. */
	error = falloc_noinstall(td, &fp);
	if (error != 0)
		goto drop_token;
	door_hold(door);
	door_file_installed(door);
	finit(fp, FREAD | FWRITE, DTYPE_DOOR, door, &door_fileops);
	filecaps_init(&caps);
	(void)filecaps_copy(&offer->caps, &caps, true);
	error = finstall(td, fp, &fd, O_CLOEXEC, &caps);
	filecaps_free(&caps);
	if (error == 0) {
		error = door_receive_owner_claim(door, td, offer->epoch);
		if (error != 0)
			fdclose(td, fp, fd);
		else
			*result = fd;
	}
	fdrop(fp, td);
drop_token:
	fdrop(token, td);
	return (error);
}

int
door_callback_claim_fd(struct thread *td, int offer_fd, int *result)
{
	static const cap_rights_t rights = CAP_RIGHTS_INITIALIZER(CAP_WRITE);
	struct door_receive_offer *offer;
	struct file *token, *fp;
	struct filecaps caps;
	struct door *door;
	int error, fd;

	error = fget(td, offer_fd, &rights, &token);
	if (error != 0)
		return (error);
	if (token->f_ops != &door_receive_offer_fileops) {
		error = EINVAL;
		goto drop_token;
	}
	offer = token->f_data;
    if (!offer->callback) {
        error = EINVAL;
        goto drop_token;
    }
	door = offer->door;
	mtx_lock(&door->d_lock);
	error = offer->armed ? 0 : EAGAIN;
	mtx_unlock(&door->d_lock);
	if (error != 0)
		goto drop_token;

	/* Prepare the recipient FD first. Any allocation failure preserves owner
	 * and offer generation. The immutable captured policy is never consumed. */
	error = falloc_noinstall(td, &fp);
	if (error != 0)
		goto drop_token;
	door_hold(door);
	door_file_installed(door);
	finit(fp, FREAD | FWRITE, DTYPE_DOOR, door, &door_fileops);
	filecaps_init(&caps);
	(void)filecaps_copy(&offer->caps, &caps, true);
	error = finstall(td, fp, &fd, O_CLOEXEC, &caps);
	filecaps_free(&caps);
	if (error == 0) {
		error = door_callback_owner_claim(door, td, offer->epoch);
		if (error != 0)
			fdclose(td, fp, fd);
		else
			*result = fd;
	}
	fdrop(fp, td);
drop_token:
	fdrop(token, td);
	return (error);
}

/* Watch files retain the endpoint object, never a service/client file count.
 * Closing the last actual endpoint file can therefore still orphan/revoke it. */
void
door_endpoint_notify_locked(struct door *door)
{
    if (door->d_revoked)
        door_receive_backup_invalidate_locked(door, DOOR_RECEIVE_BACKUP_DEAD);
    mtx_assert(&door->d_lock, MA_OWNED);
    selwakeup(&door->d_death_sel);
    KNOTE_LOCKED(&door->d_death_knlist, 0);
}

static int
door_endpoint_watch_close(struct file *fp, struct thread *td __unused)
{
    struct door *door = fp->f_data;
    fp->f_data = NULL;
    door_drop(door);
    return (0);
}

static void
door_endpoint_watch_detach(struct knote *kn)
{
    struct door *door = kn->kn_hook;
    knlist_remove(&door->d_death_knlist, kn, 0);
    door_drop(door);
}

static int
door_endpoint_watch_ready(struct knote *kn, long hint __unused)
{
    struct door *door = kn->kn_hook;
    mtx_assert(&door->d_lock, MA_OWNED);
    kn->kn_data = door->d_revoked ? 1 : 0;
    if (door->d_revoked)
        kn->kn_flags |= EV_EOF;
    return (door->d_revoked);
}

static struct filterops door_endpoint_watch_filter = {
    .f_isfd = 1,
    .f_detach = door_endpoint_watch_detach,
    .f_event = door_endpoint_watch_ready,
};

static int
door_endpoint_watch_kqfilter(struct file *fp, struct knote *kn)
{
    struct door *door = fp->f_data;
    if (kn->kn_filter != EVFILT_READ)
        return (EINVAL);
    door_hold(door);
    mtx_lock(&door->d_lock);
    kn->kn_hook = door;
    kn->kn_fop = &door_endpoint_watch_filter;
    knlist_add(&door->d_death_knlist, kn, 1);
    mtx_unlock(&door->d_lock);
    return (0);
}

static int
door_endpoint_watch_poll(struct file *fp, int events,
    struct ucred *cred __unused, struct thread *td)
{
    struct door *door = fp->f_data;
    int ready;
    mtx_lock(&door->d_lock);
    ready = door->d_revoked ? (events & (POLLIN | POLLRDNORM)) | POLLHUP : 0;
    if (ready == 0)
        selrecord(td, &door->d_death_sel);
    mtx_unlock(&door->d_lock);
    return (ready);
}

static int
door_endpoint_watch_stat(struct file *fp, struct stat *sb,
    struct ucred *cred __unused)
{
    bzero(sb, sizeof(*sb));
    sb->st_mode = S_IFCHR | 0400;
    sb->st_uid = fp->f_cred->cr_uid;
    sb->st_gid = fp->f_cred->cr_gid;
    return (0);
}

static int
door_endpoint_watch_kinfo(struct file *fp __unused, struct kinfo_file *kif,
    struct filedesc *fdp __unused)
{
    kif->kf_type = KF_TYPE_DOOR;
    strlcpy(kif->kf_path, "door-endpoint-watch:[death]", sizeof(kif->kf_path));
    return (0);
}

static const struct fileops door_endpoint_watch_fileops = {
    .fo_read = invfo_rdwr, .fo_write = invfo_rdwr,
    .fo_truncate = invfo_truncate, .fo_ioctl = invfo_ioctl,
    .fo_poll = door_endpoint_watch_poll, .fo_kqfilter = door_endpoint_watch_kqfilter,
    .fo_stat = door_endpoint_watch_stat, .fo_close = door_endpoint_watch_close,
    .fo_chmod = invfo_chmod, .fo_chown = invfo_chown,
    .fo_sendfile = invfo_sendfile, .fo_fill_kinfo = door_endpoint_watch_kinfo,
    .fo_flags = DFLAG_PASSABLE,
};

int
door_endpoint_watch_fd(struct thread *td, int source, int *result)
{
    static const cap_rights_t rights = CAP_RIGHTS_INITIALIZER(CAP_EVENT);
    struct door *door;
    struct file *endpoint, *watch;
    int fd, error;

    error = door_file_get_ref(td, source, &rights, &endpoint, &door);
    if (error != 0)
        return (error);
    error = falloc_noinstall(td, &watch);
    if (error == 0) {
        door_hold(door);
        finit(watch, FREAD, DTYPE_DOOR, door, &door_endpoint_watch_fileops);
        error = finstall(td, watch, &fd, O_CLOEXEC, NULL);
        fdrop(watch, td);
        if (error == 0)
            *result = fd;
    }
    fdrop(endpoint, td);
    return (error);
}

int
door_endpoint_status_fd(struct thread *td, int fd,
    struct door_ioc_endpoint_watch *arg)
{
    static const cap_rights_t rights = CAP_RIGHTS_INITIALIZER(CAP_EVENT);
    struct door *door;
    struct file *fp;
    int error;

    error = fget(td, fd, &rights, &fp);
    if (error != 0)
        return (error);
    if (fp->f_ops != &door_endpoint_watch_fileops) {
        fdrop(fp, td);
        return (EINVAL);
    }
    door = fp->f_data;
    mtx_lock(&door->d_lock);
    arg->diew_state = door->d_revoked ? DOOR_ENDPOINT_DEAD : DOOR_ENDPOINT_ALIVE;
    arg->diew_error = door->d_revoked ? EBADF : 0;
    mtx_unlock(&door->d_lock);
    fdrop(fp, td);
    return (0);
}


/* No-senders watches latch an epoch; a later client cannot erase history. */
struct door_no_senders_watch {
    struct door *door;
    u_int refs;
    uint64_t baseline;
    uint32_t state;
    uint64_t sync, event_generation, event_issued;
    bool linked;
    LIST_ENTRY(door_no_senders_watch) link;
};

void
door_no_senders_notify_locked(struct door *door)
{
    struct door_no_senders_watch *watch;
    mtx_assert(&door->d_lock, MA_OWNED);
    LIST_FOREACH(watch, &door->d_no_senders_watches, link) {
        if (watch->state != DOOR_NO_SENDERS_WAITING)
            continue;
        if (door->d_revoked)
            watch->state = DOOR_NO_SENDERS_DEAD;
        else if (door->d_client_count == 0 && door->d_client_issued >= watch->sync) {
            watch->state = DOOR_NO_SENDERS_FIRED;
            watch->event_generation = door->d_no_senders_generation;
            watch->event_issued = door->d_client_issued;
        }
    }
    selwakeup(&door->d_no_senders_sel);
    KNOTE_LOCKED(&door->d_no_senders_knlist, 0);
}

static void
door_no_senders_drop(struct door_no_senders_watch *watch)
{
    if (refcount_release(&watch->refs)) {
        mtx_lock(&watch->door->d_lock);
        if (watch->linked)
            LIST_REMOVE(watch, link);
        mtx_unlock(&watch->door->d_lock);
        door_drop(watch->door);
        free(watch, M_DOORFS);
    }
}

static uint32_t
door_no_senders_state_locked(struct door_no_senders_watch *watch)
{
    mtx_assert(&watch->door->d_lock, MA_OWNED);
    return (watch->state);
}

static int
door_no_senders_close(struct file *fp, struct thread *td __unused)
{
    struct door_no_senders_watch *watch = fp->f_data;
    fp->f_data = NULL;
    door_no_senders_drop(watch);
    return (0);
}

static void
door_no_senders_detach(struct knote *kn)
{
    struct door_no_senders_watch *watch = kn->kn_hook;
    knlist_remove(&watch->door->d_no_senders_knlist, kn, 0);
    door_no_senders_drop(watch);
}

static int
door_no_senders_ready(struct knote *kn, long hint __unused)
{
    struct door_no_senders_watch *watch = kn->kn_hook;
    uint32_t state = door_no_senders_state_locked(watch);
    kn->kn_data = state != DOOR_NO_SENDERS_WAITING;
    if (state == DOOR_NO_SENDERS_DEAD)
        kn->kn_flags |= EV_EOF;
    return (state != DOOR_NO_SENDERS_WAITING);
}

static struct filterops door_no_senders_filter = {
    .f_isfd = 1,
    .f_detach = door_no_senders_detach,
    .f_event = door_no_senders_ready,
};

static int
door_no_senders_kqfilter(struct file *fp, struct knote *kn)
{
    struct door_no_senders_watch *watch = fp->f_data;
    if (kn->kn_filter != EVFILT_READ)
        return (EINVAL);
    refcount_acquire(&watch->refs);
    mtx_lock(&watch->door->d_lock);
    kn->kn_hook = watch;
    kn->kn_fop = &door_no_senders_filter;
    knlist_add(&watch->door->d_no_senders_knlist, kn, 1);
    mtx_unlock(&watch->door->d_lock);
    return (0);
}

static int
door_no_senders_poll(struct file *fp, int events,
    struct ucred *cred __unused, struct thread *td)
{
    struct door_no_senders_watch *watch = fp->f_data;
    struct door *door = watch->door;
    uint32_t state;
    int ready;
    mtx_lock(&door->d_lock);
    state = door_no_senders_state_locked(watch);
    ready = state == DOOR_NO_SENDERS_WAITING ? 0 : events & (POLLIN | POLLRDNORM);
    if (state == DOOR_NO_SENDERS_DEAD)
        ready |= POLLHUP;
    if (state == DOOR_NO_SENDERS_WAITING)
        selrecord(td, &door->d_no_senders_sel);
    mtx_unlock(&door->d_lock);
    return (ready);
}

static int
door_no_senders_kinfo(struct file *fp __unused, struct kinfo_file *kif,
    struct filedesc *fdp __unused)
{
    kif->kf_type = KF_TYPE_DOOR;
    strlcpy(kif->kf_path, "door-no-senders:[one-shot]", sizeof(kif->kf_path));
    return (0);
}

static const struct fileops door_no_senders_fileops = {
    .fo_read = invfo_rdwr, .fo_write = invfo_rdwr,
    .fo_truncate = invfo_truncate, .fo_ioctl = invfo_ioctl,
    .fo_poll = door_no_senders_poll, .fo_kqfilter = door_no_senders_kqfilter,
    .fo_stat = door_endpoint_watch_stat, .fo_close = door_no_senders_close,
    .fo_chmod = invfo_chmod, .fo_chown = invfo_chown,
    .fo_sendfile = invfo_sendfile, .fo_fill_kinfo = door_no_senders_kinfo,
    .fo_flags = DFLAG_PASSABLE,
};

int
door_no_senders_watch_sync_fd(struct thread *td, int source, uint64_t sync, int *result)
{
    static const cap_rights_t rights =
        CAP_RIGHTS_INITIALIZER(CAP_DOOR_ADMIN | CAP_EVENT);
    struct door_no_senders_watch *watch;
    struct door *door;
    struct file *endpoint, *fp;
    int fd, error;

    error = door_file_get_ref(td, source, &rights, &endpoint, &door);
    if (error != 0)
        return (error);
    error = falloc_noinstall(td, &fp);
    if (error != 0)
        goto drop_endpoint;
    watch = malloc(sizeof(*watch), M_DOORFS, M_WAITOK | M_ZERO);
    watch->door = door;
    refcount_init(&watch->refs, 1);
    door_hold(door);
    finit(fp, FREAD, DTYPE_DOOR, watch, &door_no_senders_fileops);
    error = door_owner_lock_any(door, td->td_proc);
    if (error == 0) {
        watch->baseline = door->d_no_senders_generation;
        watch->event_generation = watch->baseline;
        watch->sync = sync;
        watch->state = door->d_revoked ? DOOR_NO_SENDERS_DEAD :
            door->d_client_count == 0 && door->d_client_issued >= sync ?
            DOOR_NO_SENDERS_FIRED : DOOR_NO_SENDERS_WAITING;
        if (watch->state == DOOR_NO_SENDERS_WAITING && watch->baseline == UINT64_MAX)
            error = EOVERFLOW;
        if (error == 0) {
            if (watch->state == DOOR_NO_SENDERS_FIRED)
                watch->event_issued = door->d_client_issued;
            LIST_INSERT_HEAD(&door->d_no_senders_watches, watch, link);
            watch->linked = true;
        }
        mtx_unlock(&door->d_lock);
    }
    if (error == 0) {
        error = finstall(td, fp, &fd, O_CLOEXEC, NULL);
        if (error == 0)
            *result = fd;
    }
    fdrop(fp, td);
drop_endpoint:
    fdrop(endpoint, td);
    return (error);
}

int
door_no_senders_watch_fd(struct thread *td, int source, int *result)
{
    return (door_no_senders_watch_sync_fd(td, source, 0, result));
}

int
door_no_senders_status_fd(struct thread *td, int fd,
    struct door_ioc_no_senders_watch *arg)
{
    static const cap_rights_t rights = CAP_RIGHTS_INITIALIZER(CAP_EVENT);
    struct door_no_senders_watch *watch;
    struct door *door;
    struct file *fp;
    int error;

    error = fget(td, fd, &rights, &fp);
    if (error != 0)
        return (error);
    if (fp->f_ops != &door_no_senders_fileops) {
        fdrop(fp, td);
        return (EINVAL);
    }
    watch = fp->f_data;
    door = watch->door;
    mtx_lock(&door->d_lock);
    arg->dins_state = door_no_senders_state_locked(watch);
    arg->dins_error = arg->dins_state == DOOR_NO_SENDERS_DEAD ? EBADF : 0;
    arg->dins_generation = watch->event_generation;
    arg->dins_clients = door->d_client_count;
    mtx_unlock(&door->d_lock);
    fdrop(fp, td);
    return (0);
}


int
door_client_issuance_fd(struct thread *td, int fd, struct door_ioc_no_senders_sync *arg)
{
    static const cap_rights_t rights = CAP_RIGHTS_INITIALIZER(CAP_DOOR_ADMIN);
    struct door *door;
    struct file *fp;
    int error = door_file_get_ref(td, fd, &rights, &fp, &door);
    if (error != 0)
        return (error);
    error = door_owner_lock_any(door, td->td_proc);
    if (error == 0) {
        arg->dins_issued = door->d_client_issued;
        arg->dins_clients = door->d_client_count;
        arg->dins_generation = door->d_no_senders_generation;
        arg->dins_state = door->d_revoked ? DOOR_NO_SENDERS_DEAD : DOOR_NO_SENDERS_WAITING;
        arg->dins_error = door->d_revoked ? EBADF : 0;
        mtx_unlock(&door->d_lock);
    }
    fdrop(fp, td);
    return (error);
}

int
door_no_senders_status_sync_fd(struct thread *td, int fd,
    struct door_ioc_no_senders_sync *arg)
{
    static const cap_rights_t rights = CAP_RIGHTS_INITIALIZER(CAP_EVENT);
    struct file *fp;
    struct door_no_senders_watch *watch;
    struct door *door;
    int error = fget(td, fd, &rights, &fp);
    if (error != 0)
        return (error);
    if (fp->f_ops != &door_no_senders_fileops) {
        fdrop(fp, td);
        return (EINVAL);
    }
    watch = fp->f_data;
    door = watch->door;
    mtx_lock(&door->d_lock);
    arg->dins_sync = watch->sync;
    arg->dins_state = watch->state;
    arg->dins_error = watch->state == DOOR_NO_SENDERS_DEAD ? EBADF : 0;
    arg->dins_generation = watch->event_generation;
    arg->dins_event_issued = watch->event_issued;
    arg->dins_issued = door->d_client_issued;
    arg->dins_clients = door->d_client_count;
    mtx_unlock(&door->d_lock);
    fdrop(fp, td);
    return (0);
}

/* Explicit client export reserves a descriptor before the owner/count commit. */
int
door_client_export_fd(struct thread *td, int source_fd,
    const struct door_ioc_client_export *arg, int *result)
{
    static const cap_rights_t rights =
        CAP_RIGHTS_INITIALIZER(CAP_DOOR_ADMIN | CAP_DOOR_CALL);
    struct file *source, *fp;
    struct filecaps caps;
    struct door *door;
    bool passable;
    int fd, error;

    if (arg->dice_version != DOOR_ABI_VERSION ||
        (arg->dice_flags & ~DOOR_CLIENT_F_NO_PASS) != 0 ||
        arg->dice_reserved[0] != 0 || arg->dice_reserved[1] != 0)
        return (EINVAL);
    filecaps_init(&caps);
    error = fget_cap(td, source_fd, &rights, NULL, &source, &caps);
    if (error != 0) {
        filecaps_free(&caps);
        return (error);
    }
    if (!door_file_is_door(source) || source->f_data == NULL) {
        error = ENOTTY;
        goto drop_source;
    }
    if ((source->f_flag & (FREAD | FWRITE)) == 0) {
        error = EBADF;
        goto drop_source;
    }
    door = source->f_data;
    passable = (source->f_ops->fo_flags & DFLAG_PASSABLE) != 0 &&
        (arg->dice_flags & DOOR_CLIENT_F_NO_PASS) == 0;
    cap_rights_clear(&caps.fc_rights, CAP_DOOR_ADMIN, CAP_DOOR_SERVICE);

    error = falloc_noinstall(td, &fp);
    if (error != 0)
        goto drop_source;
    /* Like falloc(), reserve a table slot while the new file still has
     * badfileops. No counted client exists if descriptor installation fails. */
    error = finstall(td, fp, &fd, O_CLOEXEC, &caps);
    if (error == 0) {
        /* Claim, revoke and export admission serialize on the owner/queue
         * locks. No faultable or fallible step follows this count commit. */
        error = door_owner_lock(door, td->td_proc);
        if (error == 0) {
            error = door_client_admit_locked(door);
            if (error != 0) {
                mtx_unlock(&door->d_lock);
                fdclose(td, fp, fd);
                goto drop_reserved;
            }
            door_hold(door);
            finit(fp, source->f_flag & (FREAD | FWRITE), DTYPE_DOOR, door,
                passable ? &door_client_fileops : &door_client_nopass_fileops);
            mtx_unlock(&door->d_lock);
            *result = fd;
        } else
            fdclose(td, fp, fd);
    }
drop_reserved:
    fdrop(fp, td);
drop_source:
    filecaps_free(&caps);
    fdrop(source, td);
    return (error);
}

/* A one-shot capacity hint never grants a slot. Registration checks the same
 * locked predicate used for admission, closing the EAGAIN -> subscribe gap.
 * Terminal watches leave the live list, but retain their immutable result. */
struct door_send_possible {
    struct door *door;
    u_int refs;
    uint32_t kind, state;
    bool linked;
    LIST_ENTRY(door_send_possible) link;
};

static bool
door_send_possible_available_locked(struct door *door, uint32_t kind)
{
    mtx_assert(&door->d_lock, MA_OWNED);
    return ((uint64_t)door->d_pending_count + door->d_async_reserved <
        DOOR_ONEWAY_PENDING_MAX && (kind == DOOR_SEND_POSSIBLE_REQUEST ||
        door->d_async_reserved < DOOR_ASYNC_OUTSTANDING_MAX));
}

void
door_send_possible_notify_locked(struct door *door)
{
    struct door_send_possible *watch, *next;
    bool changed = false;

    mtx_assert(&door->d_lock, MA_OWNED);
    LIST_FOREACH_SAFE(watch, &door->d_send_possible_watches, link, next) {
        if (door->d_revoked || door->d_orphaning)
            watch->state = DOOR_SEND_POSSIBLE_DEAD;
        else if (door_send_possible_available_locked(door, watch->kind))
            watch->state = DOOR_SEND_POSSIBLE_READY;
        else
            continue;
        LIST_REMOVE(watch, link);
        watch->linked = false;
        changed = true;
    }
    if (changed) {
        selwakeup(&door->d_send_possible_sel);
        KNOTE_LOCKED(&door->d_send_possible_knlist, 0);
    }
}

static void
door_send_possible_drop(struct door_send_possible *watch)
{
    if (!refcount_release(&watch->refs))
        return;
    mtx_lock(&watch->door->d_lock);
    if (watch->linked)
        LIST_REMOVE(watch, link);
    mtx_unlock(&watch->door->d_lock);
    door_drop(watch->door);
    free(watch, M_DOORFS);
}

static int
door_send_possible_close(struct file *fp, struct thread *td __unused)
{
    struct door_send_possible *watch = fp->f_data;
    fp->f_data = NULL;
    door_send_possible_drop(watch);
    return (0);
}

static void
door_send_possible_detach(struct knote *kn)
{
    struct door_send_possible *watch = kn->kn_hook;
    knlist_remove(&watch->door->d_send_possible_knlist, kn, 0);
    door_send_possible_drop(watch);
}

static int
door_send_possible_ready(struct knote *kn, long hint __unused)
{
    struct door_send_possible *watch = kn->kn_hook;
    mtx_assert(&watch->door->d_lock, MA_OWNED);
    kn->kn_data = watch->state != DOOR_SEND_POSSIBLE_WAITING;
    if (watch->state == DOOR_SEND_POSSIBLE_DEAD)
        kn->kn_flags |= EV_EOF;
    return (watch->state != DOOR_SEND_POSSIBLE_WAITING);
}

static struct filterops door_send_possible_filter = {
    .f_isfd = 1,
    .f_detach = door_send_possible_detach,
    .f_event = door_send_possible_ready,
};

static int
door_send_possible_kqfilter(struct file *fp, struct knote *kn)
{
    struct door_send_possible *watch = fp->f_data;
    if (kn->kn_filter != EVFILT_READ)
        return (EINVAL);
    refcount_acquire(&watch->refs);
    mtx_lock(&watch->door->d_lock);
    kn->kn_hook = watch;
    kn->kn_fop = &door_send_possible_filter;
    knlist_add(&watch->door->d_send_possible_knlist, kn, 1);
    mtx_unlock(&watch->door->d_lock);
    return (0);
}

static int
door_send_possible_poll(struct file *fp, int events,
    struct ucred *cred __unused, struct thread *td)
{
    struct door_send_possible *watch = fp->f_data;
    int ready;
    mtx_lock(&watch->door->d_lock);
    ready = watch->state != DOOR_SEND_POSSIBLE_WAITING ?
        events & (POLLIN | POLLRDNORM) : 0;
    if (watch->state == DOOR_SEND_POSSIBLE_DEAD)
        ready |= POLLHUP;
    if (ready == 0)
        selrecord(td, &watch->door->d_send_possible_sel);
    mtx_unlock(&watch->door->d_lock);
    return (ready);
}

static int
door_send_possible_kinfo(struct file *fp __unused, struct kinfo_file *kif,
    struct filedesc *fdp __unused)
{
    kif->kf_type = KF_TYPE_DOOR;
    strlcpy(kif->kf_path, "door-send-possible:[capacity]", sizeof(kif->kf_path));
    return (0);
}

static const struct fileops door_send_possible_fileops = {
    .fo_read = invfo_rdwr, .fo_write = invfo_rdwr,
    .fo_truncate = invfo_truncate, .fo_ioctl = invfo_ioctl,
    .fo_poll = door_send_possible_poll, .fo_kqfilter = door_send_possible_kqfilter,
    .fo_stat = door_endpoint_watch_stat, .fo_close = door_send_possible_close,
    .fo_chmod = invfo_chmod, .fo_chown = invfo_chown,
    .fo_sendfile = invfo_sendfile, .fo_fill_kinfo = door_send_possible_kinfo,
    .fo_flags = DFLAG_PASSABLE,
};

static int door_send_once_get(struct thread *, int, const cap_rights_t *,
    struct file **, struct door_send_once **);

int
door_send_possible_watch_fd(struct thread *td, int fd, uint32_t kind, int *result)
{
    static const cap_rights_t request_rights =
        CAP_RIGHTS_INITIALIZER(CAP_DOOR_CALL | CAP_EVENT);
    static const cap_rights_t completion_rights = CAP_RIGHTS_INITIALIZER(CAP_EVENT);
    const cap_rights_t *rights;
    struct door_send_possible *watch;
    struct door_send_once *cap;
    struct file *source, *fp;
    struct door *door;
    int error, out;

    if (kind > DOOR_SEND_POSSIBLE_COMPLETION)
        return (EINVAL);
    rights = kind == DOOR_SEND_POSSIBLE_REQUEST ? &request_rights : &completion_rights;
    error = door_file_get_ref(td, fd, rights, &source, &door);
    if (error == ENOTTY && kind == DOOR_SEND_POSSIBLE_REQUEST) {
        error = door_send_once_get(td, fd, rights, &source, &cap);
        if (error == 0)
            door = cap->door;
    }
    if (error != 0)
        return (error);
    if ((kind == DOOR_SEND_POSSIBLE_COMPLETION) != door->d_completion_manual) {
        error = EOPNOTSUPP;
        goto out;
    }
    watch = malloc(sizeof(*watch), M_DOORFS, M_WAITOK | M_ZERO);
    watch->door = door;
    watch->kind = kind;
    refcount_init(&watch->refs, 1);
    door_hold(door);
    error = falloc_noinstall(td, &fp);
    if (error != 0) {
        door_send_possible_drop(watch);
        goto out;
    }
    finit(fp, FREAD, DTYPE_DOOR, watch, &door_send_possible_fileops);
    error = finstall(td, fp, &out, O_CLOEXEC, NULL);
    if (error == 0) {
        mtx_lock(&door->d_lock);
        watch->linked = true;
        LIST_INSERT_HEAD(&door->d_send_possible_watches, watch, link);
        door_send_possible_notify_locked(door);
        mtx_unlock(&door->d_lock);
        *result = out;
    }
    fdrop(fp, td);
out:
    fdrop(source, td);
    return (error);
}

int
door_send_possible_status_fd(struct thread *td, int fd,
    struct door_ioc_send_possible *arg)
{
    static const cap_rights_t rights = CAP_RIGHTS_INITIALIZER(CAP_EVENT);
    struct door_send_possible *watch;
    struct file *fp;
    int error = fget(td, fd, &rights, &fp);
    if (error != 0)
        return (error);
    if (fp->f_ops != &door_send_possible_fileops) {
        fdrop(fp, td);
        return (EINVAL);
    }
    watch = fp->f_data;
    mtx_lock(&watch->door->d_lock);
    arg->disp_kind = watch->kind;
    arg->disp_state = watch->state;
    arg->disp_error = watch->state == DOOR_SEND_POSSIBLE_DEAD ? EBADF : 0;
    arg->disp_endpoint = watch->door->d_uniquifier;
    mtx_unlock(&watch->door->d_lock);
    fdrop(fp, td);
    return (0);
}

/* Watch files own only an object pin. No reference to the send-once file is
 * retained: last alias close must remain observable. All lists/state use d_lock.
 * Knotes retain this watch independently of its file, as no-senders watches do. */
struct door_send_once_watch {
    struct door *door;
    struct door_send_once *cap;
    u_int refs;
    uint32_t state;
    int error;
    bool linked;
    LIST_ENTRY(door_send_once_watch) cap_link, door_link;
};

static void
door_send_once_watch_fire_locked(struct door_send_once_watch *watch,
    uint32_t state)
{
    mtx_assert(&watch->door->d_lock, MA_OWNED);
    KASSERT(watch->linked && watch->state == DOOR_SEND_ONCE_WATCH_WAITING,
        ("repeated send-once watch terminal transition"));
    watch->state = state;
    watch->error = state == DOOR_SEND_ONCE_WATCH_UNUSED ? ECONNRESET :
        state == DOOR_SEND_ONCE_WATCH_DEAD ? EBADF : 0;
    LIST_REMOVE(watch, cap_link);
    LIST_REMOVE(watch, door_link);
    watch->linked = false;
    watch->cap = NULL;
}

static void
door_send_once_watch_wake_locked(struct door *door)
{
    selwakeup(&door->d_send_once_sel);
    KNOTE_LOCKED(&door->d_send_once_knlist, 0);
}

static void
door_send_once_fire_cap_locked(struct door_send_once *cap, uint32_t state)
{
    struct door_send_once_watch *watch;
    bool changed = false;

    mtx_assert(&cap->door->d_lock, MA_OWNED);
    while ((watch = LIST_FIRST(&cap->watches)) != NULL) {
        door_send_once_watch_fire_locked(watch, state);
        changed = true;
    }
    if (changed)
        door_send_once_watch_wake_locked(cap->door);
}

void
door_send_once_notify_locked(struct door_send_once *cap)
{
    mtx_assert(&cap->door->d_lock, MA_OWNED);
    if (cap->spent)
        door_send_once_fire_cap_locked(cap, DOOR_SEND_ONCE_WATCH_SENT);
    else if (!cap->busy && (cap->door->d_revoked || cap->door->d_orphaning))
        door_send_once_fire_cap_locked(cap, DOOR_SEND_ONCE_WATCH_DEAD);
}

/* BUSY may still commit after a reserved OOL consume. Defer that watch until
 * submit resolves busy/spent; never latch a premature DEAD instead of SENT. */
void
door_send_once_dead_locked(struct door *door)
{
    struct door_send_once_watch *watch, *next;
    bool changed = false;

    mtx_assert(&door->d_lock, MA_OWNED);
    LIST_FOREACH_SAFE(watch, &door->d_send_once_watches, door_link, next) {
        if (watch->cap->busy)
            continue;
        door_send_once_watch_fire_locked(watch, watch->cap->spent ?
            DOOR_SEND_ONCE_WATCH_SENT : DOOR_SEND_ONCE_WATCH_DEAD);
        changed = true;
    }
    if (changed)
        door_send_once_watch_wake_locked(door);
}

static void
door_send_once_watch_drop(struct door_send_once_watch *watch)
{
    struct door *door = watch->door;

    if (!refcount_release(&watch->refs))
        return;
    mtx_lock(&door->d_lock);
    if (watch->linked) {
        LIST_REMOVE(watch, cap_link);
        LIST_REMOVE(watch, door_link);
    }
    mtx_unlock(&door->d_lock);
    door_drop(door);
    free(watch, M_DOORFS);
}

static int
door_send_once_watch_close(struct file *fp, struct thread *td __unused)
{
    struct door_send_once_watch *watch = fp->f_data;
    fp->f_data = NULL;
    door_send_once_watch_drop(watch);
    return (0);
}

static void
door_send_once_watch_detach(struct knote *kn)
{
    struct door_send_once_watch *watch = kn->kn_hook;
    knlist_remove(&watch->door->d_send_once_knlist, kn, 0);
    door_send_once_watch_drop(watch);
}

static int
door_send_once_watch_ready(struct knote *kn, long hint __unused)
{
    struct door_send_once_watch *watch = kn->kn_hook;
    mtx_assert(&watch->door->d_lock, MA_OWNED);
    kn->kn_data = watch->state != DOOR_SEND_ONCE_WATCH_WAITING;
    if (watch->state == DOOR_SEND_ONCE_WATCH_UNUSED ||
        watch->state == DOOR_SEND_ONCE_WATCH_DEAD)
        kn->kn_flags |= EV_EOF;
    return (watch->state != DOOR_SEND_ONCE_WATCH_WAITING);
}

static struct filterops door_send_once_watch_filter = {
    .f_isfd = 1,
    .f_detach = door_send_once_watch_detach,
    .f_event = door_send_once_watch_ready,
};

static int
door_send_once_watch_kqfilter(struct file *fp, struct knote *kn)
{
    struct door_send_once_watch *watch = fp->f_data;
    if (kn->kn_filter != EVFILT_READ)
        return (EINVAL);
    refcount_acquire(&watch->refs);
    mtx_lock(&watch->door->d_lock);
    kn->kn_hook = watch;
    kn->kn_fop = &door_send_once_watch_filter;
    knlist_add(&watch->door->d_send_once_knlist, kn, 1);
    mtx_unlock(&watch->door->d_lock);
    return (0);
}

static int
door_send_once_watch_poll(struct file *fp, int events,
    struct ucred *cred __unused, struct thread *td)
{
    struct door_send_once_watch *watch = fp->f_data;
    int ready;
    mtx_lock(&watch->door->d_lock);
    ready = watch->state != DOOR_SEND_ONCE_WATCH_WAITING ?
        events & (POLLIN | POLLRDNORM) : 0;
    if (watch->state == DOOR_SEND_ONCE_WATCH_UNUSED ||
        watch->state == DOOR_SEND_ONCE_WATCH_DEAD)
        ready |= POLLHUP;
    if (ready == 0)
        selrecord(td, &watch->door->d_send_once_sel);
    mtx_unlock(&watch->door->d_lock);
    return (ready);
}

static int
door_send_once_watch_kinfo(struct file *fp __unused, struct kinfo_file *kif,
    struct filedesc *fdp __unused)
{
    kif->kf_type = KF_TYPE_DOOR;
    strlcpy(kif->kf_path, "door-send-once-watch:[terminal]", sizeof(kif->kf_path));
    return (0);
}

static const struct fileops door_send_once_watch_fileops = {
    .fo_read = invfo_rdwr, .fo_write = invfo_rdwr,
    .fo_truncate = invfo_truncate, .fo_ioctl = invfo_ioctl,
    .fo_poll = door_send_once_watch_poll, .fo_kqfilter = door_send_once_watch_kqfilter,
    .fo_stat = door_endpoint_watch_stat, .fo_close = door_send_once_watch_close,
    .fo_chmod = invfo_chmod, .fo_chown = invfo_chown,
    .fo_sendfile = invfo_sendfile, .fo_fill_kinfo = door_send_once_watch_kinfo,
    .fo_flags = DFLAG_PASSABLE,
};

/* All dup/fork/SCM aliases share this file and its single consumption state. */
static int
door_send_once_close(struct file *fp, struct thread *td __unused)
{
    struct door_send_once *cap = fp->f_data;
    struct door *door = cap->door;
    fp->f_data = NULL;
    mtx_lock(&door->d_lock);
    KASSERT(!cap->busy, ("closing send-once file during active submit"));
    door_send_once_fire_cap_locked(cap, cap->spent ? DOOR_SEND_ONCE_WATCH_SENT :
        door->d_revoked || door->d_orphaning ? DOOR_SEND_ONCE_WATCH_DEAD :
        DOOR_SEND_ONCE_WATCH_UNUSED);
    mtx_unlock(&door->d_lock);
    free(cap, M_DOORFS);
    door_drop(door);
    return (0);
}

static int
door_send_once_kinfo(struct file *fp __unused, struct kinfo_file *kif,
    struct filedesc *fdp __unused)
{
    kif->kf_type = KF_TYPE_DOOR;
    strlcpy(kif->kf_path, "door-send-once:[capability]", sizeof(kif->kf_path));
    return (0);
}

#define DOOR_SEND_ONCE_OPS \
    .fo_read = invfo_rdwr, .fo_write = invfo_rdwr, \
    .fo_truncate = invfo_truncate, .fo_ioctl = invfo_ioctl, \
    .fo_poll = invfo_poll, .fo_kqfilter = invfo_kqfilter, \
    .fo_stat = door_file_stat, .fo_close = door_send_once_close, \
    .fo_chmod = invfo_chmod, .fo_chown = invfo_chown, \
    .fo_sendfile = invfo_sendfile, .fo_fill_kinfo = door_send_once_kinfo
static const struct fileops door_send_once_fileops = {
    DOOR_SEND_ONCE_OPS, .fo_flags = DFLAG_PASSABLE,
};
static const struct fileops door_send_once_nopass_fileops = {
    DOOR_SEND_ONCE_OPS, .fo_fork = door_client_nopass_fork, .fo_flags = DFLAG_FORK,
};
#undef DOOR_SEND_ONCE_OPS

int
door_send_once_create_fd(struct thread *td, int source_fd,
    const struct door_ioc_send_once_create *arg, int *result)
{
    static const cap_rights_t rights =
        CAP_RIGHTS_INITIALIZER(CAP_DOOR_ADMIN | CAP_DOOR_CALL);
    struct file *source, *fp;
    struct filecaps caps;
    struct door_send_once *cap;
    struct door *door;
    bool passable;
    int fd, error;

    if (arg->disoc_version != DOOR_ABI_VERSION ||
        (arg->disoc_flags & ~DOOR_SEND_ONCE_NO_PASS) != 0 ||
        arg->disoc_reserved[0] != 0 || arg->disoc_reserved[1] != 0)
        return (EINVAL);
    filecaps_init(&caps);
    error = fget_cap(td, source_fd, &rights, NULL, &source, &caps);
    if (error != 0) {
        filecaps_free(&caps);
        return (error);
    }
    if (!door_file_is_door(source) || source->f_data == NULL) {
        error = ENOTTY;
        goto source_out;
    }
    if ((source->f_flag & (FREAD | FWRITE)) == 0) {
        error = EBADF;
        goto source_out;
    }
    door = source->f_data;
    passable = (source->f_ops->fo_flags & DFLAG_PASSABLE) != 0 &&
        (arg->disoc_flags & DOOR_SEND_ONCE_NO_PASS) == 0;
    cap_rights_clear(&caps.fc_rights, CAP_DOOR_ADMIN, CAP_DOOR_SERVICE);
    cap = malloc(sizeof(*cap), M_DOORFS, M_WAITOK | M_ZERO);
    error = falloc_noinstall(td, &fp);
    if (error != 0)
        goto cap_out;
    /* Reserve while unpublished. No fallible operation follows mint commit. */
    error = finstall(td, fp, &fd, O_CLOEXEC, &caps);
    if (error == 0) {
        error = door_owner_lock(door, td->td_proc);
        if (error == 0) {
            if (door->d_completion_manual)
                error = EOPNOTSUPP;
            else {
                cap->door = door;
                LIST_INIT(&cap->watches);
                door_hold(door);
                finit(fp, FREAD | FWRITE, DTYPE_DOOR, cap,
                    passable ? &door_send_once_fileops : &door_send_once_nopass_fileops);
                cap = NULL;
                *result = fd;
            }
            mtx_unlock(&door->d_lock);
        }
        if (error != 0)
            fdclose(td, fp, fd);
    }
    fdrop(fp, td);
cap_out:
    free(cap, M_DOORFS);
source_out:
    filecaps_free(&caps);
    fdrop(source, td);
    return (error);
}

static int
door_send_once_get(struct thread *td, int fd, const cap_rights_t *rights,
    struct file **fp, struct door_send_once **cap)
{
    int error = fget(td, fd, rights, fp);
    if (error != 0)
        return (error);
    if ((*fp)->f_ops != &door_send_once_fileops &&
        (*fp)->f_ops != &door_send_once_nopass_fileops) {
        fdrop(*fp, td);
        return (ENOTTY);
    }
    *cap = (*fp)->f_data;
    return (0);
}

int
door_send_once_send_fd(struct thread *td, int fd, const struct door_ioc_send_once_send *arg)
{
    static const cap_rights_t rights = CAP_RIGHTS_INITIALIZER(CAP_DOOR_CALL);
    struct door_send_once *cap;
    struct file *fp;
    int error = door_send_once_get(td, fd, &rights, &fp, &cap);
    if (error != 0)
        return (error);
    error = door_send_once_submit(cap, td, arg);
    fdrop(fp, td);
    return (error);
}

int
door_send_once_ool_fd(struct thread *td, int fd, const struct door_ioc_send_once_ool *arg)
{
    static const cap_rights_t rights = CAP_RIGHTS_INITIALIZER(CAP_DOOR_CALL);
    struct door_send_once *cap;
    struct file *fp;
    int error = door_send_once_get(td, fd, &rights, &fp, &cap);
    if (error != 0)
        return (error);
    error = door_send_once_ool_submit(cap, td, arg);
    fdrop(fp, td);
    return (error);
}

int
door_send_once_oolv_fd(struct thread *td, int fd,
    const struct door_ioc_send_once_send *message, const struct door_ool_batch *batch)
{
    static const cap_rights_t rights = CAP_RIGHTS_INITIALIZER(CAP_DOOR_CALL);
    struct door_send_once *cap;
    struct file *fp;
    struct door_ioc_send_once_ool arg = { .disoo_message = *message };
    int error = door_send_once_get(td, fd, &rights, &fp, &cap);

    if (error != 0)
        return (error);
    error = door_send_once_ool_submit_impl(cap, td, &arg, batch);
    fdrop(fp, td);
    return (error);
}

int
door_send_once_info_fd(struct thread *td, int fd, struct door_ioc_send_once_info *arg)
{
    static const cap_rights_t rights = CAP_RIGHTS_INITIALIZER(CAP_DOOR_INFO);
    struct door_send_once *cap;
    struct file *fp;
    int error;
    if (arg->disoi_version != DOOR_ABI_VERSION || arg->disoi_state != 0 ||
        arg->disoi_endpoint != 0 || arg->disoi_reserved != 0)
        return (EINVAL);
    error = door_send_once_get(td, fd, &rights, &fp, &cap);
    if (error != 0)
        return (error);
    mtx_lock(&cap->door->d_lock);
    arg->disoi_endpoint = cap->door->d_uniquifier;
    /* A reserved consume can finish after receiver death. BUSY must remain
     * observable until its success/failure, rather than report a false DEAD. */
    arg->disoi_state = cap->spent ? DOOR_SEND_ONCE_SPENT :
        cap->busy ? DOOR_SEND_ONCE_BUSY :
        cap->door->d_revoked || cap->door->d_orphaning ? DOOR_SEND_ONCE_DEAD :
        DOOR_SEND_ONCE_READY;
    mtx_unlock(&cap->door->d_lock);
    fdrop(fp, td);
    return (0);
}

/* Source get pins the capability only until registration has committed. A
 * concurrent last user close then fires UNUSED before this function returns. */
int
door_send_once_watch_fd(struct thread *td, int source_fd, int *result)
{
    static const cap_rights_t rights = CAP_RIGHTS_INITIALIZER(CAP_EVENT);
    struct door_send_once_watch *watch;
    struct door_send_once *cap;
    struct file *source, *fp;
    int error, fd;

    error = door_send_once_get(td, source_fd, &rights, &source, &cap);
    if (error != 0)
        return (error);
    watch = malloc(sizeof(*watch), M_DOORFS, M_WAITOK | M_ZERO);
    watch->door = cap->door;
    refcount_init(&watch->refs, 1);
    door_hold(watch->door);
    error = falloc_noinstall(td, &fp);
    if (error != 0) {
        door_send_once_watch_drop(watch);
        goto out;
    }
    finit(fp, FREAD, DTYPE_DOOR, watch, &door_send_once_watch_fileops);
    error = finstall(td, fp, &fd, O_CLOEXEC, NULL);
    if (error == 0) {
        mtx_lock(&cap->door->d_lock);
        watch->cap = cap;
        watch->linked = true;
        LIST_INSERT_HEAD(&cap->watches, watch, cap_link);
        LIST_INSERT_HEAD(&cap->door->d_send_once_watches, watch, door_link);
        door_send_once_notify_locked(cap);
        mtx_unlock(&cap->door->d_lock);
        *result = fd;
    }
    fdrop(fp, td);
out:
    fdrop(source, td);
    return (error);
}

int
door_send_once_watch_status_fd(struct thread *td, int fd,
    struct door_ioc_send_once_watch *arg)
{
    static const cap_rights_t rights = CAP_RIGHTS_INITIALIZER(CAP_EVENT);
    struct door_send_once_watch *watch;
    struct file *fp;
    int error;

    error = fget(td, fd, &rights, &fp);
    if (error != 0)
        return (error);
    if (fp->f_ops != &door_send_once_watch_fileops) {
        fdrop(fp, td);
        return (EINVAL);
    }
    watch = fp->f_data;
    mtx_lock(&watch->door->d_lock);
    arg->disow_state = watch->state;
    arg->disow_error = watch->error;
    arg->disow_endpoint = watch->door->d_uniquifier;
    mtx_unlock(&watch->door->d_lock);
    fdrop(fp, td);
    return (0);
}

int
door_send_once_cap_array_fd(struct thread *td, int fd,
    const struct door_ioc_cap_array_send *arg)
{
    static const cap_rights_t rights = CAP_RIGHTS_INITIALIZER(CAP_DOOR_CALL);
    struct door_send_once *cap;
    struct file *fp;
    int error = door_send_once_get(td, fd, &rights, &fp, &cap);
    if (error != 0)
        return (error);
    error = door_send_once_cap_array_submit(cap, td, arg);
    fdrop(fp, td);
    return (error);
}

/* Immutable capability arrays hold references and captured filecaps, never FD
 * numbers as authority. Exported clients and passable send-once rights keep
 * their identity. MOVE_RECEIVE adds one-shot READY escrow tokens, never a
 * duplicate live service owner; arrays still cannot nest. */
struct door_cap_array_item {
    struct file *file, *make_source, *receive_source;
    struct filecaps caps;
    uint32_t disposition;
};
struct door_cap_array {
    struct door_gc_record *gc;
    uint32_t count;
    u_int ready;
    struct door_cap_array_item items[];
};

static void
door_cap_array_destroy(struct door_cap_array *array, struct thread *td)
{
    door_gc_record_drop(array->gc);
    for (uint32_t i = 0; i < array->count; i++) {
        if (array->items[i].file != NULL)
            fdrop(array->items[i].file, td);
        if (array->items[i].make_source != NULL)
            fdrop(array->items[i].make_source, td);
        if (array->items[i].receive_source != NULL)
            fdrop(array->items[i].receive_source, td);
        filecaps_free(&array->items[i].caps);
    }
    free(array, M_DOORFS);
}

static int
door_cap_array_close(struct file *fp, struct thread *td)
{
    struct door_cap_array *array = fp->f_data;
    fp->f_data = NULL;
    door_cap_array_destroy(array, td);
    return (0);
}

static int
door_cap_array_kinfo(struct file *fp __unused, struct kinfo_file *kif,
    struct filedesc *fdp __unused)
{
    kif->kf_type = KF_TYPE_DOOR;
    strlcpy(kif->kf_path, "door-cap-array:[send-rights]", sizeof(kif->kf_path));
    return (0);
}

static const struct fileops door_cap_array_fileops = {
    .fo_read = invfo_rdwr, .fo_write = invfo_rdwr,
    .fo_truncate = invfo_truncate, .fo_ioctl = invfo_ioctl,
    .fo_poll = invfo_poll, .fo_kqfilter = invfo_kqfilter,
    .fo_stat = door_endpoint_watch_stat, .fo_close = door_cap_array_close,
    .fo_chmod = invfo_chmod, .fo_chown = invfo_chown,
    .fo_sendfile = invfo_sendfile, .fo_fill_kinfo = door_cap_array_kinfo,
    .fo_flags = DFLAG_PASSABLE,
};

bool
door_cap_array_is_file(const struct file *fp)
{
    return (fp != NULL && fp->f_ops == &door_cap_array_fileops);
}

/* Receive-dependency reservations are held by private request bundles, not
 * FD numbers. Endpoint/reply locks may precede the graph lock; graph code never
 * acquires either. Allocation under an endpoint lock must not sleep.
 * This guards native IPC resource admission, not opaque SCM_RIGHTS/socket graphs. */
struct door_receive_edge {
    struct door *to;
    struct door_receive_edge *next, *group_next;
};
struct door_receive_guard {
    struct door *from;
    struct door_receive_edge *edges;
    uint32_t count;
    struct door_receive_guard *group_next;
};
#define DOOR_RECEIVE_GRAPH_MAX_EDGES 4096U
static uint32_t door_receive_graph_edges;
static struct mtx door_receive_graph_lock;
MTX_SYSINIT(door_receive_graph, &door_receive_graph_lock,
    "door receive graph", MTX_DEF);

/* Intrusive BFS scratch is serialized by the graph lock. No recursion, heap
 * allocation, endpoint locking or persistent visit generation is needed. */
static bool
door_receive_graph_reaches(struct door *start, struct door *goal)
{
    struct door *head = start, *tail = start, *node, *next;
    bool found = false;

    start->d_receive_seen = true;
    start->d_receive_walk = NULL;
    for (node = head; node != NULL; node = node->d_receive_walk) {
        if (node == goal) {
            found = true;
            break;
        }
        for (struct door_receive_edge *e = node->d_receive_edges;
            e != NULL; e = e->next) {
            if (e->to->d_receive_seen)
                continue;
            e->to->d_receive_seen = true;
            e->to->d_receive_walk = NULL;
            tail->d_receive_walk = e->to;
            tail = e->to;
        }
    }
    for (node = head; node != NULL; node = next) {
        next = node->d_receive_walk;
        node->d_receive_seen = false;
        node->d_receive_walk = NULL;
    }
    return (found);
}

static void
door_receive_guard_free(struct door_receive_guard *guard)
{
    struct door_receive_edge *edge, *next;

    for (edge = guard->edges; edge != NULL; edge = next) {
        next = edge->group_next;
        door_drop(edge->to);
        free(edge, M_DOORFS);
    }
    door_drop(guard->from);
    free(guard, M_DOORFS);
}

static void
door_receive_guard_drop_one(struct door_receive_guard *guard)
{
    struct door_receive_edge **link;

    if (guard == NULL)
        return;
    mtx_lock(&door_receive_graph_lock);
    for (struct door_receive_edge *e = guard->edges; e != NULL;
        e = e->group_next) {
        for (link = &guard->from->d_receive_edges; *link != e;
            link = &(*link)->next)
            KASSERT(*link != NULL, ("missing receive dependency"));
        *link = e->next;
        KASSERT(door_receive_graph_edges != 0, ("receive graph underflow"));
        door_receive_graph_edges--;
    }
    mtx_unlock(&door_receive_graph_lock);
    door_receive_guard_free(guard);
}

void
door_receive_guard_drop(struct door_receive_guard *guard)
{
    struct door_receive_guard *next;

    for (; guard != NULL; guard = next) {
        next = guard->group_next;
        door_receive_guard_drop_one(guard);
    }
}

static bool
door_receive_guard_has(struct door_receive_guard *guard, struct door *target)
{
    for (; guard != NULL; guard = guard->group_next)
        if (guard->from == target)
            return (true);
    return (false);
}

static int
door_receive_guard_add(struct door_receive_guard *guard, struct door *to)
{
    struct door_receive_edge *edge;

    for (edge = guard->edges; edge != NULL; edge = edge->group_next)
        if (edge->to == to)
            return (0);
    if (guard->count == DOOR_RECEIVE_GRAPH_MAX_EDGES)
        return (ENOSPC);
    edge = malloc(sizeof(*edge), M_DOORFS, M_NOWAIT | M_ZERO);
    if (edge == NULL)
        return (ENOMEM);
    door_hold(to);
    edge->to = to;
    edge->group_next = guard->edges;
    guard->edges = edge;
    guard->count++;
    return (0);
}

static int
door_receive_guard_file(struct door_receive_guard *guard, struct file *file)
{
    struct door_cap_array *array;
    struct door *targets[3];
    uint32_t count;
    int error;

    if (file == NULL)
        return (0);
    if (file->f_ops == &door_receive_backup_fileops)
        return (door_receive_guard_add(guard,
            ((struct door_receive_backup *)file->f_data)->door));
    count = door_reply_cap_targets(file, targets);
    for (uint32_t i = 0; i < count; i++) {
        error = door_receive_guard_add(guard, targets[i]);
        if (error != 0)
            return (error);
    }
    if (!door_cap_array_is_file(file))
        return (0);
    array = file->f_data;
    /* Arrays cannot nest; immutable item references pin every token. */
    for (uint32_t i = 0; i < array->count; i++) {
        error = door_receive_guard_file(guard, array->items[i].file);
        if (error != 0)
            return (error);
    }
    return (0);
}

static int
door_receive_guard_publish(struct door_receive_guard *guard,
    struct door_receive_guard **result, int error)
{
    if (error != 0 || guard->edges == NULL) {
        door_receive_guard_free(guard);
        return (error);
    }
    mtx_lock(&door_receive_graph_lock);
    if (guard->count > DOOR_RECEIVE_GRAPH_MAX_EDGES - door_receive_graph_edges)
        error = ENOSPC;
    /* All prospective edges have the same origin. Validate the entire group
     * before inserting any; competing admissions see either all or none. */
    for (struct door_receive_edge *e = guard->edges; error == 0 && e != NULL;
        e = e->group_next) {
        if (door_receive_graph_reaches(e->to, guard->from)) {
            error = ELOOP;
            break;
        }
    }
    if (error == 0) {
        for (struct door_receive_edge *e = guard->edges; e != NULL;
            e = e->group_next) {
            e->next = guard->from->d_receive_edges;
            guard->from->d_receive_edges = e;
        }
        door_receive_graph_edges += guard->count;
        guard->group_next = *result;
        *result = guard;
    }
    mtx_unlock(&door_receive_graph_lock);
    if (error != 0)
        door_receive_guard_free(guard);
    return (error);
}

int
door_receive_guard_prepare(struct door *target, struct file **files,
    uint32_t count, struct door_receive_guard **result)
{
    struct door_receive_guard *guard;
    int error = 0;
    bool needed = false;
    struct door *targets[3];

    if (door_receive_guard_has(*result, target))
        return (0); /* Same immutable bundle/holder, repeated check. */
    for (uint32_t i = 0; i < count; i++)
        if (files[i] != NULL && (files[i]->f_ops == &door_receive_backup_fileops ||
            door_cap_array_is_file(files[i]) ||
            door_reply_cap_targets(files[i], targets) != 0)) {
            needed = true;
            break;
        }
    if (!needed)
        return (0);
    guard = malloc(sizeof(*guard), M_DOORFS, M_NOWAIT | M_ZERO);
    if (guard == NULL)
        return (ENOMEM);
    guard->from = target;
    door_hold(target);
    for (uint32_t i = 0; i < count && error == 0; i++)
        error = door_receive_guard_file(guard, files[i]);
    return (door_receive_guard_publish(guard, result, error));
}

static int
door_cap_array_get(struct thread *td, int fd, bool unpack, struct file **fp)
{
    static const cap_rights_t read_rights = CAP_RIGHTS_INITIALIZER(CAP_READ);
    static const cap_rights_t info_rights = CAP_RIGHTS_INITIALIZER(CAP_FSTAT);
    int error;

    error = fget(td, fd, unpack ? &read_rights : &info_rights, fp);
    if (error != 0)
        return (error);
    if (!door_cap_array_is_file(*fp))
        error = EINVAL;
    else if (atomic_load_acq_int(&((struct door_cap_array *)(*fp)->f_data)->ready) == 0)
        error = EAGAIN;
    if (error != 0) {
        fdrop(*fp, td);
        *fp = NULL;
    }
    return (error);
}

/* Prepared arrays keep new MAKE_SEND files uncounted and uninstalled until
 * every owner/policy/admission check has succeeded under the batch locks. */
struct door_cap_array_txn {
    struct door_cap_array *array;
    struct door *target;
    struct file *file;
    struct door_cap_array_entry *entries;
    struct door_client_batch *batch;
    uint32_t locks;
    bool committed, receive_list_held;
    uint32_t receives;
};

/* Fresh transaction files have not been finit()ed yet. Inspect the private
 * array directly, reserving its dependencies before any owner/MOVE commit. */
int
door_cap_array_guard_prepare(struct door_cap_array_txn *txn, struct door *target,
    struct door_receive_guard **result)
{
    struct door_receive_guard *guard;
    int error = 0;

    if (door_receive_guard_has(*result, target) || txn->receives == 0)
        return (0);
    guard = malloc(sizeof(*guard), M_DOORFS, M_NOWAIT | M_ZERO);
    if (guard == NULL)
        return (ENOMEM);
    guard->from = target;
    door_hold(target);
    for (uint32_t i = 0; i < txn->array->count && error == 0; i++)
        error = door_receive_guard_file(guard, txn->array->items[i].file);
    return (door_receive_guard_publish(guard, result, error));
}

static int
door_cap_array_batch_add(struct door_cap_array_txn *txn, struct door *door,
    uint32_t makes)
{
    uint32_t i = 0, distinct = 0;
    for (uint32_t j = 0; j < txn->locks; j++)
        distinct += txn->batch[j].makes != 0;
    while (i < txn->locks && (uintptr_t)txn->batch[i].door < (uintptr_t)door)
        i++;
    if (i < txn->locks && txn->batch[i].door == door) {
        if (makes == 0 && txn->batch[i].move_receive)
            return (EINVAL); /* Never deliver through an endpoint being moved. */
        if (makes != 0 && txn->batch[i].makes == 0 &&
            distinct >= DOOR_CAP_ARRAY_MAKE_ENDPOINTS_MAX)
            return (E2BIG);
        txn->batch[i].makes += makes;
        return (0);
    }
    if (makes != 0 && distinct >= DOOR_CAP_ARRAY_MAKE_ENDPOINTS_MAX)
        return (E2BIG);
    for (uint32_t j = txn->locks; j > i; j--)
        txn->batch[j] = txn->batch[j - 1];
    txn->batch[i] = (struct door_client_batch){.door = door, .makes = makes};
    txn->locks++;
    return (0);
}

void
door_cap_array_txn_drop(struct thread *td, struct door_cap_array_txn *txn)
{
    if (txn == NULL)
        return;
    if (!txn->committed)
        door_cap_array_destroy(txn->array, td);
    if (txn->file != NULL)
        fdrop(txn->file, td);
    free(txn->entries, M_DOORFS);
    free(txn->batch, M_DOORFS);
    free(txn, M_DOORFS);
}

static int
door_cap_array_prepare_receive(struct thread *td, struct door_cap_array_txn *txn,
    struct door_cap_array_item *item)
{
    struct door *door = item->receive_source->f_data;
    struct door_receive_backup *backup;
    uint32_t index;
    uint64_t epoch;
    bool callback;
    int error;

    if (door == txn->target)
        return (EINVAL);
    if (txn->receives >= DOOR_CAP_ARRAY_RECEIVE_ENDPOINTS_MAX)
        return (E2BIG);
    /* Existing transport/continuation endpoints are not receive sources. A MAKE
     * on another alias of this service is permitted in the same transaction. */
    for (index = 0; index < txn->locks; index++) {
        if (txn->batch[index].door == door &&
            (txn->batch[index].move_receive || txn->batch[index].makes == 0 ||
            txn->batch[index].owner_required))
            return (EINVAL);
    }
    error = door_owner_lock(door, td->td_proc);
    if (error != 0)
        return (error);
    epoch = door->d_receive_epoch;
    callback = !door->d_receive_manual;
    error = door->d_completion_manual ? EOPNOTSUPP : 0;
    mtx_unlock(&door->d_lock);
    if (error != 0)
        return (error);
    error = door_cap_array_batch_add(txn, door, 0);
    if (error != 0)
        return (error);
    for (index = 0; txn->batch[index].door != door; index++)
        ;
    txn->batch[index].move_receive = true;
    txn->batch[index].receive_epoch = epoch;
    txn->receives++;
    error = falloc_noinstall(td, &item->file);
    if (error != 0)
        return (error);
    backup = malloc(sizeof(*backup), M_DOORFS, M_WAITOK | M_ZERO);
    backup->door = door;
    backup->epoch = epoch;
    backup->callback = callback;
    refcount_init(&backup->refs, 1);
    filecaps_init(&backup->caps);
    (void)filecaps_copy(&item->caps, &backup->caps, true);
    knlist_init_mtx(&backup->knlist, &door->d_lock);
    door_hold(door);
    backup->file = item->file;
    finit(item->file, FREAD | FWRITE, DTYPE_DOOR, backup,
        &door_receive_backup_fileops);
    /* The claim token is a new object. The eventual service inherits the
     * original captured policy, including ioctl/fcntl restrictions. */
    filecaps_free(&item->caps);
    filecaps_init(&item->caps);
    /* init uses -1 (all ioctls); a new token has no CAP_IOCTL. Keep the
     * source policy only in backup->caps for the eventual claimed service. */
    item->caps.fc_nioctls = 0;
    cap_rights_init(&item->caps.fc_rights, CAP_READ, CAP_WRITE, CAP_EVENT, CAP_FSTAT);
    return (0);
}

int
door_cap_array_prepare(struct thread *td, uint64_t ptr, uint32_t count,
    struct door *target, struct door_cap_array_txn **result)
{
    static const cap_rights_t send_rights = CAP_RIGHTS_INITIALIZER(CAP_DOOR_CALL);
    static const cap_rights_t make_rights =
        CAP_RIGHTS_INITIALIZER(CAP_DOOR_ADMIN | CAP_DOOR_CALL);
    static const cap_rights_t receive_rights =
        CAP_RIGHTS_INITIALIZER(CAP_DOOR_ADMIN | CAP_DOOR_SERVICE);
    struct door_cap_array_txn *txn;
    int error;

    *result = NULL;
    if (count > DOOR_CAP_ARRAY_MAX)
        return (E2BIG);
    if ((count == 0) != (ptr == 0))
        return (EINVAL);
    txn = malloc(sizeof(*txn), M_DOORFS, M_WAITOK | M_ZERO);
    txn->target = target;
    txn->entries = mallocarray(count, sizeof(*txn->entries), M_DOORFS, M_WAITOK | M_ZERO);
    /* Forward may add destination, bound source and original completion. */
    txn->batch = mallocarray(count + 3, sizeof(*txn->batch), M_DOORFS, M_WAITOK | M_ZERO);
    txn->array = malloc(sizeof(*txn->array) + count * sizeof(txn->array->items[0]),
        M_DOORFS, M_WAITOK | M_ZERO);
    txn->array->count = count;
    for (uint32_t i = 0; i < count; i++)
        filecaps_init(&txn->array->items[i].caps);
    if (target != NULL) {
        error = door_cap_array_batch_add(txn, target, 0);
        if (error != 0)
            goto fail;
    }
    if (count != 0) {
        error = copyin((const void *)(uintptr_t)ptr, txn->entries,
            count * sizeof(*txn->entries));
        if (error != 0)
            goto fail;
    }
    for (uint32_t i = 0; i < count; i++) {
        const struct door_cap_array_entry *entry = &txn->entries[i];
        bool move = entry->dca_disposition == DOOR_CAP_MOVE_SEND ||
            entry->dca_disposition == DOOR_CAP_MOVE_SEND_ONCE ||
            entry->dca_disposition == DOOR_CAP_MOVE_RECEIVE;
        if (entry->dca_fd < 0 || entry->dca_disposition < DOOR_CAP_COPY_SEND ||
            entry->dca_disposition > DOOR_CAP_MOVE_RECEIVE) {
            error = EINVAL;
            goto fail;
        }
        for (uint32_t j = 0; j < i; j++) {
            if (entry->dca_fd == txn->entries[j].dca_fd &&
                (move || txn->entries[j].dca_disposition == DOOR_CAP_MOVE_SEND ||
                txn->entries[j].dca_disposition == DOOR_CAP_MOVE_SEND_ONCE ||
                txn->entries[j].dca_disposition == DOOR_CAP_MOVE_RECEIVE)) {
                error = EINVAL;
                goto fail;
            }
        }
    }
    error = falloc_noinstall(td, &txn->file);
    if (error != 0)
        goto fail;
    for (uint32_t i = 0; i < count; i++) {
        struct door_cap_array_item *item = &txn->array->items[i];
        struct file *source = NULL;
        bool make = txn->entries[i].dca_disposition == DOOR_CAP_MAKE_SEND;
        bool receive = txn->entries[i].dca_disposition == DOOR_CAP_MOVE_RECEIVE;
        item->disposition = txn->entries[i].dca_disposition;
        error = fget_cap(td, txn->entries[i].dca_fd,
            receive ? &receive_rights : make ? &make_rights : &send_rights,
            NULL, &source, &item->caps);
        if (error != 0)
            goto fail;
        if (receive)
            item->receive_source = source;
        else if (make)
            item->make_source = source;
        else
            item->file = source;
        if (make && (source->f_flag & (FREAD | FWRITE)) == 0)
            error = EBADF;
        else if ((source->f_ops->fo_flags & DFLAG_PASSABLE) == 0)
            error = EOPNOTSUPP;
        else if ((make || receive) ? source->f_ops != &door_fileops :
            item->disposition == DOOR_CAP_MOVE_SEND_ONCE ?
            source->f_ops != &door_send_once_fileops : source->f_ops != &door_client_fileops)
            error = EINVAL;
        if (error != 0)
            goto fail;
        if (receive) {
            error = door_cap_array_prepare_receive(td, txn, item);
            if (error != 0)
                goto fail;
        } else if (make) {
            cap_rights_clear(&item->caps.fc_rights, CAP_DOOR_ADMIN, CAP_DOOR_SERVICE);
            error = falloc_noinstall(td, &item->file);
            if (error != 0)
                goto fail;
            error = door_cap_array_batch_add(txn, source->f_data, 1);
            if (error != 0)
                goto fail;
        }
    }
    struct file **gc_files = mallocarray(count, sizeof(*gc_files), M_DOORFS, M_WAITOK);
    for (uint32_t i = 0; i < count; i++)
        gc_files[i] = txn->array->items[i].file;
    txn->array->gc = door_gc_record_create(txn->file, NULL, gc_files, count,
        &txn->array->ready, true, M_WAITOK);
    free(gc_files, M_DOORFS);
    if (txn->array->gc == NULL) {
        error = ENOMEM;
        goto fail;
    }
    *result = txn;
    return (0);
fail:
    door_cap_array_txn_drop(td, txn);
    return (error);
}

/* Pinning is supplied by the caller; this adds liveness, not owner authority. */
int
door_cap_array_txn_add_endpoint(struct door_cap_array_txn *txn, struct door *door)
{
    return (door_cap_array_batch_add(txn, door, 0));
}

/* The completion receiver shares the owner/admission lock boundary with MAKE. */
int
door_cap_array_txn_add_completion(struct door_cap_array_txn *txn, struct door *door)
{
    int error = door_cap_array_batch_add(txn, door, 0);

    if (error != 0)
        return (error);
    for (uint32_t i = 0; i < txn->locks; i++) {
        if (txn->batch[i].door == door) {
            txn->batch[i].owner_required = true;
            return (0);
        }
    }
    panic("completion endpoint missing from capability array batch");
}

int
door_cap_array_txn_lock(struct thread *td, struct door_cap_array_txn *txn)
{
    if (txn->receives != 0) {
        int error = door_receive_batch_lock(txn->batch, txn->locks, td->td_proc);
        txn->receive_list_held = error == 0;
        return (error);
    }
    return (door_client_batch_lock(txn->batch, txn->locks, td->td_proc));
}

void
door_cap_array_txn_unlock(struct door_cap_array_txn *txn)
{
    if (txn->receive_list_held) {
        door_receive_batch_release_list();
        txn->receive_list_held = false;
    }
    door_client_batch_unlock(txn->batch, txn->locks);
}

/* Commit is complete; release MAKE/source locks before target dispatch. */
void
door_cap_array_txn_unlock_except(struct door_cap_array_txn *txn, struct door *keep)
{
    for (uint32_t i = txn->locks; i != 0; i--)
        if (txn->batch[i - 1].door != keep)
            mtx_unlock(&txn->batch[i - 1].door->d_lock);
}

struct file *
door_cap_array_txn_file(struct door_cap_array_txn *txn)
{
    bool held;

    /* The transaction owns a live reference throughout bundle preparation. */
    held = fhold(txn->file);
    KASSERT(held, ("capability array transaction lost its file reference"));
    (void)held;
    return (txn->file);
}

void
door_cap_array_commit_locked(struct door_cap_array_txn *txn)
{
    struct door_cap_array *array = txn->array;

    KASSERT(!txn->committed, ("repeated capability array commit"));
    for (uint32_t i = 0; i < array->count; i++) {
        struct door_cap_array_item *item = &array->items[i];
        if (item->make_source != NULL) {
            struct door *door = item->make_source->f_data;
            int error = door_client_admit_locked(door);
            KASSERT(error == 0, ("preflighted MAKE_SEND failed: %d", error));
            (void)error;
            door_hold(door);
            finit(item->file, item->make_source->f_flag & (FREAD | FWRITE),
                DTYPE_DOOR, door, &door_client_fileops);
        }
    }
    for (uint32_t i = 0; i < array->count; i++) {
        struct door_cap_array_item *item = &array->items[i];
        if (item->receive_source != NULL)
            door_receive_move_commit_locked(item->file->f_data);
    }
    if (txn->receive_list_held) {
        door_receive_batch_release_list();
        txn->receive_list_held = false;
    }
    finit(txn->file, FREAD, DTYPE_DOOR, array, &door_cap_array_fileops);
    txn->committed = true;
}

void
door_cap_array_finish(struct thread *td, struct door_cap_array_txn *txn)
{
    struct door_cap_array *array = txn->array;

    KASSERT(txn->committed, ("finishing uncommitted capability array"));
    for (uint32_t i = 0; i < array->count; i++) {
        if (txn->entries[i].dca_disposition == DOOR_CAP_MOVE_SEND ||
            txn->entries[i].dca_disposition == DOOR_CAP_MOVE_SEND_ONCE)
            fdclose(td, array->items[i].file, txn->entries[i].dca_fd);
        if (array->items[i].make_source != NULL) {
            fdrop(array->items[i].make_source, td);
            array->items[i].make_source = NULL;
        }
        if (array->items[i].receive_source != NULL) {
            struct file *source = array->items[i].receive_source;
            struct door *door = source->f_data;
            /* Finish runs outside the list, batch and reply locks. In
             * particular, wake old workers only after those locks are gone. */
            mtx_lock(&door->d_lock);
            door_receive_backup_notify_locked(door);
            if (door->d_receive_manual)
                door_receiver_notify_locked(door);
            else
                door_callback_notify_locked(door);
            mtx_unlock(&door->d_lock);
            fdclose(td, source, txn->entries[i].dca_fd);
            fdrop(source, td);
            array->items[i].receive_source = NULL;
            door_drop(door); /* detached owner-list anchor */
        }
    }
    atomic_store_rel_int(&array->ready, 1);
}

int
door_cap_array_create_fd(struct thread *td, const struct door_ioc_cap_array *arg,
    int *result)
{
    struct door_cap_array_txn *txn;
    int error, fd;

    error = door_cap_array_prepare(td, arg->dica_entries, arg->dica_count, NULL, &txn);
    if (error != 0)
        return (error);
    /* Reserve an unusable badfileops slot, as client_export does. Nothing
     * provisional can escape through a passable array file on failed MAKE. */
    error = finstall(td, txn->file, &fd, O_CLOEXEC, NULL);
    if (error == 0) {
        error = door_cap_array_txn_lock(td, txn);
        if (error == 0) {
            door_cap_array_commit_locked(txn);
            door_cap_array_txn_unlock(txn);
            door_cap_array_finish(td, txn);
            *result = fd;
        } else
            fdclose(td, txn->file, fd);
    }
    door_cap_array_txn_drop(td, txn);
    return (error);
}

int
door_cap_array_count_fd(struct thread *td, int fd, uint32_t *count)
{
    struct file *fp;
    int error = door_cap_array_get(td, fd, false, &fp);

    if (error != 0)
        return (error);
    *count = ((struct door_cap_array *)fp->f_data)->count;
    fdrop(fp, td);
    return (0);
}

int
door_cap_array_unpack_fd(struct thread *td, int fd,
    struct door_ioc_cap_array *arg, void *user_record)
{
    struct door_cap_array_entry *out;
    struct door_cap_array *array;
    struct file *fp;
    uint32_t installed = 0;
    int error;

    error = door_cap_array_get(td, fd, true, &fp);
    if (error != 0)
        return (error);
    array = fp->f_data;
    arg->dica_count = array->count;
    if (arg->dica_capacity < array->count) {
        error = copyout(arg, user_record, sizeof(*arg));
        if (error == 0)
            error = EMSGSIZE;
        goto drop_array;
    }
    /* Both outputs precede commit. Overlap could overwrite a returned FD. */
    if (array->count != 0 &&
        arg->dica_entries < (uintptr_t)user_record + sizeof(*arg) &&
        (uintptr_t)user_record < arg->dica_entries + array->count * sizeof(*out)) {
        error = EINVAL;
        goto drop_array;
    }
    out = mallocarray(array->count, sizeof(*out), M_DOORFS, M_WAITOK | M_ZERO);
    for (uint32_t i = 0; i < array->count; i++) {
        struct filecaps caps;
        filecaps_init(&caps);
        (void)filecaps_copy(&array->items[i].caps, &caps, true);
        error = finstall(td, array->items[i].file, &out[i].dca_fd,
            O_CLOEXEC, &caps);
        filecaps_free(&caps);
        if (error != 0)
            goto rollback;
        installed++;
        out[i].dca_disposition = array->items[i].disposition;
    }
    if (array->count != 0)
        error = copyout(out, (void *)(uintptr_t)arg->dica_entries,
            array->count * sizeof(*out));
    if (error == 0)
        error = copyout(arg, user_record, sizeof(*arg));
rollback:
    if (error != 0) {
        for (uint32_t i = 0; i < installed; i++)
            fdclose(td, array->items[i].file, out[i].dca_fd);
    }
    free(out, M_DOORFS);
drop_array:
    fdrop(fp, td);
    return (error);
}

/* Prepared service files are private pins until FD installation. The queued
 * call pins every original token and its immutable source-policy snapshot. */
struct door_receive_claim_txn {
    struct door *receiver;
    struct file *tokens[DOOR_RECEIVE_CLAIM_MAX];
    struct file *services[DOOR_RECEIVE_CLAIM_MAX];
    struct door_receive_backup *backups[DOOR_RECEIVE_CLAIM_MAX];
    struct door *locks[DOOR_RECEIVE_CLAIM_MAX + 1];
    uint32_t count, nlocks;
    bool committed;
};

void
door_receive_claim_drop(struct thread *td, struct door_receive_claim_txn *txn)
{
    if (txn == NULL)
        return;
    for (uint32_t i = 0; i < txn->count; i++) {
        if (txn->committed) {
            struct door *source = txn->backups[i]->door;
            mtx_lock(&source->d_lock);
            door_receive_backup_emit_locked(txn->backups[i]);
            door_receiver_notify_locked(source);
            mtx_unlock(&source->d_lock);
        }
        if (txn->services[i] != NULL)
            fdrop(txn->services[i], td);
    }
    free(txn, M_DOORFS);
}

int
door_receive_claim_prepare(struct thread *td, struct door *receiver,
    const struct door_fd_bundle *bundle, struct door_receive_claim_txn **result)
{
    struct door_receive_claim_txn *txn;
    int error = 0;

    *result = NULL;
    txn = malloc(sizeof(*txn), M_DOORFS, M_WAITOK | M_ZERO);
    txn->receiver = receiver;
    txn->locks[txn->nlocks++] = receiver;
    for (uint32_t i = 0; i < bundle->df_count; i++) {
        struct file *token = bundle->df_files[i];
        if (token->f_ops != &door_receive_backup_fileops)
            continue;
        if (!cap_rights_is_set(&bundle->df_caps[i].fc_rights, CAP_WRITE)) {
            error = ENOTCAPABLE;
            break;
        }
        struct door_receive_backup *backup = token->f_data;
        struct door *source = backup->door;
        if (backup->callback) { error = EOPNOTSUPP; break; }
        if (source == receiver) { error = EINVAL; break; }
        for (uint32_t j = 0; j < txn->count; j++)
            if (txn->backups[j]->door == source) { error = EINVAL; break; }
        if (error != 0)
            break;
        if (txn->count == DOOR_RECEIVE_CLAIM_MAX) { error = E2BIG; break; }
        uint32_t slot = txn->count++;
        txn->tokens[slot] = token;
        txn->backups[slot] = backup;
        struct file *service;
        error = falloc_noinstall(td, &service);
        if (error != 0)
            break;
        mtx_lock(&source->d_lock);
        if (source->d_file_count == UINT_MAX)
            error = EOVERFLOW;
        else {
            door_hold(source);
            source->d_file_count++;
        }
        mtx_unlock(&source->d_lock);
        if (error != 0) { fdrop(service, td); break; }
        finit(service, FREAD | FWRITE, DTYPE_DOOR, source, &door_fileops);
        txn->services[slot] = service;
        uint32_t j = txn->nlocks;
        while (j != 0 && (uintptr_t)txn->locks[j - 1] > (uintptr_t)source) {
            txn->locks[j] = txn->locks[j - 1];
            j--;
        }
        txn->locks[j] = source;
        txn->nlocks++;
    }
    if (error != 0 || txn->count == 0) {
        door_receive_claim_drop(td, txn);
        return (error);
    }
    *result = txn;
    return (0);
}

struct file *
door_receive_claim_import(struct door_receive_claim_txn *txn, struct file *original,
    const struct filecaps **policy)
{
    if (txn != NULL)
        for (uint32_t i = 0; i < txn->count; i++)
            if (txn->tokens[i] == original) {
                if (policy != NULL)
                    *policy = &txn->backups[i]->caps;
                return (txn->services[i]);
            }
    return (original);
}

int
door_receive_claim_lock(struct thread *td, struct door_receive_claim_txn *txn)
{
    return (door_receive_claim_batch_lock(td, txn->locks, txn->nlocks,
        txn->backups, txn->count));
}

void
door_receive_claim_commit(struct thread *td, struct door_receive_claim_txn *txn)
{
    for (uint32_t i = 0; i < txn->count; i++)
        door_receive_claim_batch_commit(td, txn->backups[i]);
    txn->committed = true;
}

void
door_receive_claim_unlock(struct thread *td, struct door_receive_claim_txn *txn)
{
    door_receive_claim_batch_unlock(td, txn->locks, txn->nlocks, txn->receiver);
}

/* A file hold pins backup and its Door across this immutable lookup. */
struct door *
door_gc_file_target(const struct file *fp)
{
    if (fp != NULL && fp->f_ops == &door_receive_backup_fileops)
        return (((struct door_receive_backup *)fp->f_data)->door);
    if (fp != NULL && fp->f_ops == &door_fileops && fp->f_data != NULL &&
        ((struct door *)fp->f_data)->d_completion_manual)
        return (fp->f_data);
    return (NULL);
}
