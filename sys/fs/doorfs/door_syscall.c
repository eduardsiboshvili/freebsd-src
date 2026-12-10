/*-
 * Copyright (c) 2026 Eduard Siboshvili
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include "opt_doorfs.h"

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/systm.h>
#include <sys/file.h>
#include <sys/limits.h>
#include <sys/proc.h>
#include <sys/signalvar.h>
#include <sys/syscallsubr.h>
#include <sys/sysproto.h>
#include <sys/sysent.h>
#include <sys/door_core.h>
#ifdef COMPAT_FREEBSD32
#include <compat/freebsd32/freebsd32_proto.h>
#endif

#ifdef DOORFS
#include <sys/door_impl.h>
#include <sys/door_compat.h>

static const cap_rights_t door_call_rights =
    CAP_RIGHTS_INITIALIZER(CAP_DOOR_CALL);
static const cap_rights_t door_service_rights =
    CAP_RIGHTS_INITIALIZER(CAP_DOOR_SERVICE);
static const cap_rights_t door_admin_rights =
    CAP_RIGHTS_INITIALIZER(CAP_DOOR_ADMIN);
static const cap_rights_t door_info_rights =
    CAP_RIGHTS_INITIALIZER(CAP_DOOR_INFO);
static const cap_rights_t door_shm_rights =
    CAP_RIGHTS_INITIALIZER(CAP_DOOR_SHM);
static const cap_rights_t door_call_shm_rights =
    CAP_RIGHTS_INITIALIZER(CAP_DOOR_CALL | CAP_DOOR_SHM);

/* SIZE_MAX is the kernel data model, not the caller's data model. */
static __inline bool
door_sys_ilp32(struct thread *td)
{
    return ((td->td_proc->p_sysent->sv_flags & SV_ILP32) != 0);
}

static int
door_sys_range(struct thread *td, uint64_t ptr, uint64_t size)
{
    if (!door_sys_ilp32(td))
        return (0);
    return (door_compat_range(ptr, size,
        vm_map_max(&td->td_proc->p_vmspace->vm_map)));
}

static int
door_sys_copyin(struct thread *td, const void *user, void *data, size_t size)
{
    int error;

    error = door_sys_range(td, (uintptr_t)user, size);
    if (error != 0)
        return (error);
    return (copyin(user, data, size));
}

static int
door_sys_copyout(struct thread *td, const void *data, void *user, size_t size)
{
    int error;

    error = door_sys_range(td, (uintptr_t)user, size);
    if (error != 0)
        return (error);
    return (copyout(data, user, size));
}

static int
door_sys_check_call(struct thread *td, const struct door_ioc_call *arg)
{
    int error;

    error = door_sys_range(td, arg->dic_request_ptr, arg->dic_request_size);
    if (error == 0)
        error = door_sys_range(td, arg->dic_reply_ptr, arg->dic_reply_size);
    if (error == 0)
        error = door_sys_range(td, arg->dic_send_desc_ptr,
            (uint64_t)arg->dic_send_desc_count * sizeof(struct door_kdesc));
    if (error == 0)
        error = door_sys_range(td, arg->dic_recv_desc_ptr,
            (uint64_t)arg->dic_recv_desc_count * sizeof(struct door_kdesc));
    return (error);
}

static int
door_sys_check_return(struct thread *td, const struct door_ioc_return *arg)
{
    int error;

    error = door_sys_range(td, arg->dir_reply_ptr, arg->dir_reply_size);
    if (error == 0)
        error = door_sys_range(td, arg->dir_request_ptr, arg->dir_request_size);
    if (error == 0)
        error = door_sys_range(td, arg->dir_reply_desc_ptr,
            (uint64_t)arg->dir_reply_desc_count * sizeof(struct door_kdesc));
    if (error == 0)
        error = door_sys_range(td, arg->dir_request_desc_ptr,
            (uint64_t)arg->dir_request_desc_count * sizeof(struct door_kdesc));
    return (error);
}

static int
door_sys_decode_fd(long value, int *fdp)
{
	if (value < INT_MIN || value > INT_MAX)
		return (EINVAL);
	*fdp = (int)value;
	return (0);
}

static int
door_sys_enter(struct thread *td, int fd, const cap_rights_t *rights,
    bool vfork_safe, int deferstop, struct file **fpp, struct door **doorp,
    int *stop_prevp)
{
	struct proc *p;
	bool vfork_child;
	int error;

	error = door_file_get_ref(td, fd, rights, fpp, doorp);

	if (error != 0) {
		return (error);
	}
	*stop_prevp = sigdeferstop_impl(deferstop);

	if (!vfork_safe) {
		p = td->td_proc;
		vfork_child = false;
		if (__predict_false((p->p_flag & P_PPWAIT) != 0)) {
			PROC_LOCK(p);
			vfork_child = (p->p_flag & P_PPWAIT) != 0;
			PROC_UNLOCK(p);
		}
		if (__predict_false(vfork_child)) {
			if (*stop_prevp != SIGDEFERSTOP_VAL_NCHG)
				sigallowstop_impl(*stop_prevp);
			fdrop(*fpp, td);
			return (EBUSY);
		}
	}

	return (0);
}

static void
door_sys_leave(struct thread *td, struct file *fp, int stop_prev)
{
	if (stop_prev != SIGDEFERSTOP_VAL_NCHG)
		sigallowstop_impl(stop_prev);

	fdrop(fp, td);
}

static int
door_sys_forward(struct thread *td, long uptr, bool resources)
{
	struct door_ioc_forward_resources record = {0};
	struct door_ioc_forward *arg = &record.difr_forward;
	struct door *target;
	struct file *fp;
	int error, stop_prev;

	/* Snapshot the complete selected wire record once; do not reread a
	 * mutable userspace header when selecting the vector extension. */
	error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &record,
	    resources ? sizeof(record) : sizeof(*arg));
	if (error != 0)
		return (error);
	error = door_sys_range(td, arg->dif_request_ptr, arg->dif_request_size);
	if (error != 0)
		return (error);
	if (resources) {
		if (record.difr_count > DOOR_MAX_DESC)
			return (E2BIG);
		error = door_sys_range(td, record.difr_resources_ptr,
		    record.difr_count * sizeof(struct door_forward_resource));
		if (error != 0)
			return (error);
	}
	error = door_sys_enter(td, arg->dif_target_fd, &door_call_rights, false,
	    SIGDEFERSTOP_EINTR, &fp, &target, &stop_prev);
	if (error != 0)
		return (error);
	error = door_forward_bound(target, td, arg, resources ? &record : NULL);
	door_sys_leave(td, fp, stop_prev);
	return (error);
}

static int
door_sys_forward_cap_array(struct thread *td, unsigned long uptr)
{
    struct door_ioc_forward_cap_array record;
    struct door_ioc_forward *arg = &record.difca_forward;
    struct door *target;
    struct file *fp;
    int error, stop_prev;

    error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &record, sizeof(record));
    if (error != 0)
        return (error);
    if (record.difca_count > DOOR_CAP_ARRAY_MAX)
        return (E2BIG);
    error = door_sys_range(td, arg->dif_request_ptr, arg->dif_request_size);
    if (error == 0)
        error = door_sys_range(td, record.difca_entries,
            (uint64_t)record.difca_count * sizeof(struct door_cap_array_entry));
    if (error != 0)
        return (error);
    error = door_sys_enter(td, arg->dif_target_fd, &door_call_rights, false,
        SIGDEFERSTOP_SILENT, &fp, &target, &stop_prev);
    if (error != 0)
        return (error);
    error = door_forward_cap_array_bound(target, td, &record);
    door_sys_leave(td, fp, stop_prev);
    if (error == 0)
        td->td_retval[0] = 0;
    return (error);
}

static int
door_sys_forward_ool_consumev(struct thread *td, unsigned long uptr)
{
    struct door_ioc_forward_oolv record;
    struct door_ool_batch sources;
    struct door_ioc_forward_resources *vector = &record.difov_forward;
    struct door_ioc_forward *arg = &vector->difr_forward;
    struct door *target;
    struct file *fp;
    int error, stop_prev;
    bool child;

    error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &record, sizeof(record));
    if (error != 0)
        return (error);
    if (record.difov_reserved != 0 || (record.difov_count != 0 && record.difov_ranges == 0))
        return (EINVAL);
    if (record.difov_count > DOOR_OOL_CONSUMEV_MAX ||
        vector->difr_count > DOOR_MAX_DESC - record.difov_count)
        return (E2BIG);
    error = door_sys_range(td, arg->dif_request_ptr, arg->dif_request_size);
    if (error == 0)
        error = door_sys_range(td, vector->difr_resources_ptr,
            (uint64_t)vector->difr_count * sizeof(struct door_forward_resource));
    sources.count = record.difov_count;
    if (error == 0)
        error = door_sys_range(td, record.difov_ranges,
            (uint64_t)sources.count * sizeof(sources.ranges[0]));
    if (error == 0 && sources.count != 0)
        error = door_sys_copyin(td, (void *)(uintptr_t)record.difov_ranges,
            sources.ranges, sources.count * sizeof(sources.ranges[0]));
    for (uint32_t i = 0; error == 0 && i < sources.count; i++)
        error = door_sys_range(td, sources.ranges[i].dor_address, sources.ranges[i].dor_size);
    if (error != 0)
        return (error);
    PROC_LOCK(td->td_proc);
    child = (td->td_proc->p_flag & P_PPWAIT) != 0;
    PROC_UNLOCK(td->td_proc);
    if (child)
        return (EBUSY);
    error = door_sys_enter(td, arg->dif_target_fd, &door_call_rights, false,
        SIGDEFERSTOP_SILENT, &fp, &target, &stop_prev);
    if (error != 0)
        return (error);
    error = door_forward_ool_consumev_bound(target, td, &record, &sources);
    door_sys_leave(td, fp, stop_prev);
    if (error == 0)
        td->td_retval[0] = 0;
    return (error);
}

static int
door_sys_forward_ool_consume(struct thread *td, unsigned long uptr)
{
    struct door_ioc_forward_ool record;
    struct door_ioc_forward_resources *vector = &record.difo_forward;
    struct door_ioc_forward *arg = &vector->difr_forward;
    struct door *target;
    struct file *fp;
    int error, stop_prev;
    bool child;

    error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &record, sizeof(record));
    if (error != 0)
        return (error);
    if (vector->difr_count >= DOOR_MAX_DESC)
        return (E2BIG);
    error = door_sys_range(td, arg->dif_request_ptr, arg->dif_request_size);
    if (error == 0)
        error = door_sys_range(td, vector->difr_resources_ptr,
            (uint64_t)vector->difr_count * sizeof(struct door_forward_resource));
    if (error == 0)
        error = door_sys_range(td, record.difo_source, record.difo_size);
    if (error != 0)
        return (error);
    PROC_LOCK(td->td_proc);
    child = (td->td_proc->p_flag & P_PPWAIT) != 0;
    PROC_UNLOCK(td->td_proc);
    if (child)
        return (EBUSY);
    error = door_sys_enter(td, arg->dif_target_fd, &door_call_rights, false,
        SIGDEFERSTOP_SILENT, &fp, &target, &stop_prev);
    if (error != 0)
        return (error);
    error = door_forward_ool_consume_bound(target, td, &record);
    door_sys_leave(td, fp, stop_prev);
    if (error == 0)
        td->td_retval[0] = 0;
    return (error);
}

static int
door_sys_reply_export(struct thread *td, long uptr)
{
	struct door_ioc_reply_export arg;
	int error, fd, stop_prev;

	error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
	if (error != 0)
		return (error);
	stop_prev = sigdeferstop_impl(SIGDEFERSTOP_EINTR);
	error = door_reply_export_bound(td, &arg, &fd);
	if (stop_prev != SIGDEFERSTOP_VAL_NCHG)
		sigallowstop_impl(stop_prev);
	if (error == 0)
		td->td_retval[0] = fd;
	return (error);
}

static int
door_sys_reply_send(struct thread *td, long value, long uptr)
{
	struct door_ioc_reply_send arg;
	int error, fd, stop_prev;

	error = door_sys_decode_fd(value, &fd);
	if (error != 0)
		return (error);
	error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
	if (error != 0)
		return (error);
	error = door_sys_range(td, arg.dirs_ptr, arg.dirs_size);
	if (error != 0)
		return (error);
	stop_prev = sigdeferstop_impl(SIGDEFERSTOP_EINTR);
	error = door_reply_send_fd(td, fd, &arg);
	if (stop_prev != SIGDEFERSTOP_VAL_NCHG)
		sigallowstop_impl(stop_prev);
	return (error);
}

static int
door_sys_reply_send_desc(struct thread *td, long value, long uptr)
{
    struct door_ioc_reply_send_desc arg;
    int error, fd, stop_prev;

    error = door_sys_decode_fd(value, &fd);
    if (error != 0)
        return (error);
    error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
    if (error != 0)
        return (error);
    if (arg.dirsd_count > DOOR_RECEIVE_MAX_DESC)
        return (E2BIG);
    error = door_sys_range(td, arg.dirsd_reply.dirs_ptr, arg.dirsd_reply.dirs_size);
    if (error == 0)
        error = door_sys_range(td, arg.dirsd_desc_ptr,
            (uint64_t)arg.dirsd_count * sizeof(struct door_kdesc));
    if (error != 0)
        return (error);
    stop_prev = sigdeferstop_impl(SIGDEFERSTOP_EINTR);
    error = door_reply_send_desc_fd(td, fd, &arg);
    if (stop_prev != SIGDEFERSTOP_VAL_NCHG)
        sigallowstop_impl(stop_prev);
    return (error);
}

static int
door_sys_return_cap_array(struct thread *td, unsigned long uptr)
{
    struct door_ioc_return_cap_array arg;
    int error, previous;

    error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
    if (error != 0)
        return (error);
    if (arg.dirtca_reply.dirca_count > DOOR_CAP_ARRAY_MAX)
        return (E2BIG);
    error = door_sys_range(td, arg.dirtca_reply.dirca_data, arg.dirtca_reply.dirca_size);
    if (error == 0)
        error = door_sys_range(td, arg.dirtca_reply.dirca_entries,
            (uint64_t)arg.dirtca_reply.dirca_count * sizeof(struct door_cap_array_entry));
    if (error != 0)
        return (error);
    previous = sigdeferstop_impl(SIGDEFERSTOP_SILENT);
    error = door_return_cap_array_bound(td, &arg);
    if (previous != SIGDEFERSTOP_VAL_NCHG)
        sigallowstop_impl(previous);
    if (error == 0)
        td->td_retval[0] = 0;
    return (error);
}

static int
door_sys_return_ool_consumev(struct thread *td, unsigned long uptr)
{
    struct door_ioc_return_oolv arg;
    struct door_ool_batch batch;
    struct door_ioc_reply_oolv *reply = &arg.dirtv_reply;
    int error, stop_prev;
    bool child;

    error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
    if (error != 0)
        return (error);
    if (reply->dirov_reserved != 0 || (reply->dirov_count != 0 && reply->dirov_ranges == 0))
        return (EINVAL);
    if (reply->dirov_count > DOOR_OOL_CONSUMEV_MAX ||
        reply->dirov_reply.dirsd_count > DOOR_MAX_DESC - reply->dirov_count)
        return (E2BIG);
    error = door_sys_range(td, reply->dirov_reply.dirsd_reply.dirs_ptr,
        reply->dirov_reply.dirsd_reply.dirs_size);
    if (error == 0)
        error = door_sys_range(td, reply->dirov_reply.dirsd_desc_ptr,
            (uint64_t)reply->dirov_reply.dirsd_count * sizeof(struct door_kdesc));
    batch.count = reply->dirov_count;
    if (error == 0)
        error = door_sys_range(td, reply->dirov_ranges,
            (uint64_t)batch.count * sizeof(batch.ranges[0]));
    if (error == 0 && batch.count != 0)
        error = door_sys_copyin(td, (void *)(uintptr_t)reply->dirov_ranges,
            batch.ranges, batch.count * sizeof(batch.ranges[0]));
    for (uint32_t i = 0; error == 0 && i < batch.count; i++)
        error = door_sys_range(td, batch.ranges[i].dor_address, batch.ranges[i].dor_size);
    if (error != 0)
        return (error);
    PROC_LOCK(td->td_proc);
    child = (td->td_proc->p_flag & P_PPWAIT) != 0;
    PROC_UNLOCK(td->td_proc);
    if (child)
        return (EBUSY);
    stop_prev = sigdeferstop_impl(SIGDEFERSTOP_SILENT);
    error = door_return_ool_consumev_bound(td, &arg, &batch);
    if (stop_prev != SIGDEFERSTOP_VAL_NCHG)
        sigallowstop_impl(stop_prev);
    if (error == 0)
        td->td_retval[0] = 0;
    return (error);
}

static int
door_sys_return_ool_consume(struct thread *td, unsigned long uptr)
{
    struct door_ioc_return_ool arg;
    struct door_ioc_reply_ool *reply = &arg.dirt_reply;
    int error, stop_prev;
    bool child;

    error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
    if (error != 0)
        return (error);
    if (reply->diroo_reply.dirsd_count >= DOOR_MAX_DESC)
        return (E2BIG);
    error = door_sys_range(td, reply->diroo_reply.dirsd_reply.dirs_ptr,
        reply->diroo_reply.dirsd_reply.dirs_size);
    if (error == 0)
        error = door_sys_range(td, reply->diroo_reply.dirsd_desc_ptr,
            (uint64_t)reply->diroo_reply.dirsd_count * sizeof(struct door_kdesc));
    if (error == 0)
        error = door_sys_range(td, reply->diroo_source, reply->diroo_size);
    if (error != 0)
        return (error);
    PROC_LOCK(td->td_proc);
    child = (td->td_proc->p_flag & P_PPWAIT) != 0;
    PROC_UNLOCK(td->td_proc);
    if (child)
        return (EBUSY);
    stop_prev = sigdeferstop_impl(SIGDEFERSTOP_SILENT);
    error = door_return_ool_consume_bound(td, &arg);
    if (stop_prev != SIGDEFERSTOP_VAL_NCHG)
        sigallowstop_impl(stop_prev);
    if (error == 0)
        td->td_retval[0] = 0;
    return (error);
}

static int
door_sys_reply_cap_array(struct thread *td, long value, unsigned long uptr)
{
    struct door_ioc_reply_cap_array arg;
    int fd, error, previous;

    error = door_sys_decode_fd(value, &fd);
    if (error != 0)
        return (error);
    error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
    if (error != 0)
        return (error);
    if (arg.dirca_count > DOOR_CAP_ARRAY_MAX)
        return (E2BIG);
    error = door_sys_range(td, arg.dirca_data, arg.dirca_size);
    if (error == 0)
        error = door_sys_range(td, arg.dirca_entries,
            (uint64_t)arg.dirca_count * sizeof(struct door_cap_array_entry));
    if (error != 0)
        return (error);
    previous = sigdeferstop_impl(SIGDEFERSTOP_SILENT);
    error = door_reply_cap_array_fd(td, fd, &arg);
    if (previous != SIGDEFERSTOP_VAL_NCHG)
        sigallowstop_impl(previous);
    if (error == 0)
        td->td_retval[0] = 0;
    return (error);
}

static int
door_sys_reply_ool_consumev(struct thread *td, long value, unsigned long uptr)
{
    struct door_ioc_reply_oolv arg;
    struct door_ool_batch batch;
    int error, fd, stop_prev;
    bool child;

    error = door_sys_decode_fd(value, &fd);
    if (error != 0)
        return (error);
    error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
    if (error != 0)
        return (error);
    if (arg.dirov_reserved != 0 || (arg.dirov_count != 0 && arg.dirov_ranges == 0))
        return (EINVAL);
    if (arg.dirov_count > DOOR_OOL_CONSUMEV_MAX ||
        arg.dirov_reply.dirsd_count > DOOR_MAX_DESC - arg.dirov_count)
        return (E2BIG);
    error = door_sys_range(td, arg.dirov_reply.dirsd_reply.dirs_ptr,
        arg.dirov_reply.dirsd_reply.dirs_size);
    if (error == 0)
        error = door_sys_range(td, arg.dirov_reply.dirsd_desc_ptr,
            (uint64_t)arg.dirov_reply.dirsd_count * sizeof(struct door_kdesc));
    batch.count = arg.dirov_count;
    if (error == 0)
        error = door_sys_range(td, arg.dirov_ranges,
            (uint64_t)batch.count * sizeof(batch.ranges[0]));
    if (error == 0 && batch.count != 0)
        error = door_sys_copyin(td, (void *)(uintptr_t)arg.dirov_ranges,
            batch.ranges, batch.count * sizeof(batch.ranges[0]));
    for (uint32_t i = 0; error == 0 && i < batch.count; i++)
        error = door_sys_range(td, batch.ranges[i].dor_address, batch.ranges[i].dor_size);
    if (error != 0)
        return (error);
    PROC_LOCK(td->td_proc);
    child = (td->td_proc->p_flag & P_PPWAIT) != 0;
    PROC_UNLOCK(td->td_proc);
    if (child)
        return (EBUSY);
    stop_prev = sigdeferstop_impl(SIGDEFERSTOP_SILENT);
    error = door_reply_ool_consumev_fd(td, fd, &arg, &batch);
    if (stop_prev != SIGDEFERSTOP_VAL_NCHG)
        sigallowstop_impl(stop_prev);
    if (error == 0)
        td->td_retval[0] = 0;
    return (error);
}

static int
door_sys_reply_ool_consume(struct thread *td, long value, unsigned long uptr)
{
    struct door_ioc_reply_ool arg;
    int error, fd, stop_prev;
    bool child;

    error = door_sys_decode_fd(value, &fd);
    if (error != 0)
        return (error);
    error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
    if (error != 0)
        return (error);
    if (arg.diroo_reply.dirsd_count >= DOOR_MAX_DESC)
        return (E2BIG);
    error = door_sys_range(td, arg.diroo_reply.dirsd_reply.dirs_ptr,
        arg.diroo_reply.dirsd_reply.dirs_size);
    if (error == 0)
        error = door_sys_range(td, arg.diroo_reply.dirsd_desc_ptr,
            (uint64_t)arg.diroo_reply.dirsd_count * sizeof(struct door_kdesc));
    if (error == 0)
        error = door_sys_range(td, arg.diroo_source, arg.diroo_size);
    if (error != 0)
        return (error);
    PROC_LOCK(td->td_proc);
    child = (td->td_proc->p_flag & P_PPWAIT) != 0;
    PROC_UNLOCK(td->td_proc);
    if (child)
        return (EBUSY);
    stop_prev = sigdeferstop_impl(SIGDEFERSTOP_SILENT);
    error = door_reply_ool_consume_fd(td, fd, &arg);
    if (stop_prev != SIGDEFERSTOP_VAL_NCHG)
        sigallowstop_impl(stop_prev);
    if (error == 0)
        td->td_retval[0] = 0;
    return (error);
}

static int
door_sys_ool_consumev(struct thread *td, long uptr)
{
    struct door_ioc_ool_consumev arg;
    struct door_ool_range ranges[DOOR_OOL_CONSUMEV_MAX];
    int error, previous;

    error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
    if (error != 0)
        return (error);
    if (arg.diocv_version != DOOR_ABI_VERSION || arg.diocv_flags != 0 ||
        arg.diocv_reserved != 0 || (arg.diocv_count != 0 && arg.diocv_ranges == 0))
        return (EINVAL);
    if (arg.diocv_count > DOOR_OOL_CONSUMEV_MAX)
        return (E2BIG);
    error = door_sys_range(td, arg.diocv_ranges,
        (uint64_t)arg.diocv_count * sizeof(*ranges));
    if (error == 0)
        error = door_sys_range(td, arg.diocv_fds,
            (uint64_t)arg.diocv_count * sizeof(int32_t));
    if (error == 0 && arg.diocv_count != 0)
        error = door_sys_copyin(td, (void *)(uintptr_t)arg.diocv_ranges, ranges,
            arg.diocv_count * sizeof(*ranges));
    for (uint32_t i = 0; error == 0 && i < arg.diocv_count; i++)
        error = door_sys_range(td, ranges[i].dor_address, ranges[i].dor_size);
    if (error != 0)
        return (error);
    previous = sigdeferstop_impl(SIGDEFERSTOP_EINTR);
    error = door_ool_consumev_fd(td, ranges, arg.diocv_count, arg.diocv_fds);
    if (error == 0)
        td->td_retval[0] = 0;
    if (previous != SIGDEFERSTOP_VAL_NCHG)
        sigallowstop_impl(previous);
    return (error);
}

static int
door_sys_ool_create(struct thread *td, long uptr)
{
    struct door_ioc_ool_create arg;
    int fd, error, stop_prev;

    error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
    if (error != 0)
        return (error);
    error = door_sys_range(td, arg.dioc_data_ptr, arg.dioc_size);
    if (error != 0)
        return (error);
    stop_prev = sigdeferstop_impl(SIGDEFERSTOP_EINTR);
    error = door_ool_create_fd(td, &arg, &fd);
    if (error == 0)
        td->td_retval[0] = fd;
    if (stop_prev != SIGDEFERSTOP_VAL_NCHG)
        sigallowstop_impl(stop_prev);
    return (error);
}

static int
door_sys_ool_info(struct thread *td, long value, long uptr)
{
    struct door_ioc_ool_info arg;
    int fd, error;

    error = door_sys_decode_fd(value, &fd);
    if (error != 0)
        return (error);
    error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
    if (error == 0)
        error = door_ool_info_fd(td, fd, &arg);
    if (error == 0)
        error = door_sys_copyout(td, &arg, (void *)(uintptr_t)uptr, sizeof(arg));
    return (error);
}

static int
door_sys_no_senders_sync(struct thread *td, long value, long uptr)
{
    struct door_ioc_no_senders_sync arg;
    int fd, error, result, stop_prev;
    error = door_sys_decode_fd(value, &fd);
    if (error != 0)
        return (error);
    error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
    if (error != 0)
        return (error);
    if (arg.dins_version != DOOR_ABI_VERSION ||
        (arg.dins_flags != 0 && arg.dins_flags != DOOR_NO_SENDERS_SYNC_CREATE &&
         arg.dins_flags != DOOR_NO_SENDERS_SYNC_ISSUANCE) ||
        (arg.dins_flags != DOOR_NO_SENDERS_SYNC_CREATE && arg.dins_sync != 0) ||
        arg.dins_state != 0 || arg.dins_error != 0 || arg.dins_generation != 0 ||
        arg.dins_issued != 0 || arg.dins_event_issued != 0 ||
        arg.dins_clients != 0 || arg.dins_reserved != 0)
        return (EINVAL);
    stop_prev = sigdeferstop_impl(SIGDEFERSTOP_EINTR);
    if (arg.dins_flags == DOOR_NO_SENDERS_SYNC_CREATE) {
        error = door_no_senders_watch_sync_fd(td, fd, arg.dins_sync, &result);
        if (error == 0)
            td->td_retval[0] = result;
    } else {
        error = arg.dins_flags == DOOR_NO_SENDERS_SYNC_ISSUANCE ?
            door_client_issuance_fd(td, fd, &arg) : door_no_senders_status_sync_fd(td, fd, &arg);
        if (error == 0)
            error = door_sys_copyout(td, &arg, (void *)(uintptr_t)uptr, sizeof(arg));
    }
    if (stop_prev != SIGDEFERSTOP_VAL_NCHG)
        sigallowstop_impl(stop_prev);
    return (error);
}

static int
door_sys_send_once(struct thread *td, long value, long uptr, unsigned op)
{
    struct door_ioc_send_once_create create;
    struct door_ioc_send_once_send send;
    struct door_ioc_send_once_info info;
    int error, fd, result, previous;
    error = door_sys_decode_fd(value, &fd);
    if (error != 0) return (error);
    if (op == DOOR_SC_SEND_ONCE_CREATE)
        error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &create, sizeof(create));
    else if (op == DOOR_SC_SEND_ONCE_INFO)
        error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &info, sizeof(info));
    else {
        error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &send, sizeof(send));
        if (error == 0) error = door_sys_range(td, send.disos_data_ptr, send.disos_data_size);
        if (error == 0 && send.disos_desc_count > DOOR_MAX_DESC) error = E2BIG;
        if (error == 0) error = door_sys_range(td, send.disos_desc_ptr,
            (uint64_t)send.disos_desc_count * sizeof(struct door_kdesc));
    }
    if (error != 0) return (error);
    if (__predict_false((td->td_proc->p_flag & P_PPWAIT) != 0)) {
        bool child;
        PROC_LOCK(td->td_proc);
        child = (td->td_proc->p_flag & P_PPWAIT) != 0;
        PROC_UNLOCK(td->td_proc);
        if (child) return (EBUSY);
    }
    previous = sigdeferstop_impl(SIGDEFERSTOP_EINTR);
    if (op == DOOR_SC_SEND_ONCE_CREATE) {
        error = door_send_once_create_fd(td, fd, &create, &result);
        if (error == 0) td->td_retval[0] = result;
    } else if (op == DOOR_SC_SEND_ONCE_INFO) {
        error = door_send_once_info_fd(td, fd, &info);
        if (error == 0) error = door_sys_copyout(td, &info, (void *)(uintptr_t)uptr, sizeof(info));
        if (error == 0) td->td_retval[0] = 0;
    } else {
        error = door_send_once_send_fd(td, fd, &send);
        if (error == 0) td->td_retval[0] = 0;
    }
    if (previous != SIGDEFERSTOP_VAL_NCHG) sigallowstop_impl(previous);
    return (error);
}

static int
door_sys_send_once_oolv(struct thread *td, long value, long uptr)
{
    struct door_ioc_send_once_oolv arg;
    struct door_ool_batch batch;
    int fd, error, previous;

    error = door_sys_decode_fd(value, &fd);
    if (error != 0)
        return (error);
    error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
    if (error != 0)
        return (error);
    if (arg.disov_reserved != 0 || (arg.disov_count != 0 && arg.disov_ranges == 0))
        return (EINVAL);
    if (arg.disov_count > DOOR_OOL_CONSUMEV_MAX ||
        arg.disov_message.disos_desc_count > DOOR_MAX_DESC - arg.disov_count)
        return (E2BIG);
    batch.count = arg.disov_count;
    error = door_sys_range(td, arg.disov_ranges, (uint64_t)batch.count * sizeof(batch.ranges[0]));
    if (error == 0)
        error = door_sys_range(td, arg.disov_message.disos_data_ptr, arg.disov_message.disos_data_size);
    if (error == 0)
        error = door_sys_range(td, arg.disov_message.disos_desc_ptr,
            (uint64_t)arg.disov_message.disos_desc_count * sizeof(struct door_kdesc));
    if (error == 0 && batch.count != 0)
        error = door_sys_copyin(td, (void *)(uintptr_t)arg.disov_ranges, batch.ranges,
            batch.count * sizeof(batch.ranges[0]));
    for (uint32_t i = 0; error == 0 && i < batch.count; i++)
        error = door_sys_range(td, batch.ranges[i].dor_address, batch.ranges[i].dor_size);
    if (error != 0)
        return (error);
    if (__predict_false((td->td_proc->p_flag & P_PPWAIT) != 0)) {
        bool child;
        PROC_LOCK(td->td_proc);
        child = (td->td_proc->p_flag & P_PPWAIT) != 0;
        PROC_UNLOCK(td->td_proc);
        if (child)
            return (EBUSY);
    }
    previous = sigdeferstop_impl(SIGDEFERSTOP_EINTR);
    error = door_send_once_oolv_fd(td, fd, &arg.disov_message, &batch);
    if (error == 0)
        td->td_retval[0] = 0;
    if (previous != SIGDEFERSTOP_VAL_NCHG)
        sigallowstop_impl(previous);
    return (error);
}

static int
door_sys_send_once_ool(struct thread *td, long value, long uptr)
{
	struct door_ioc_send_once_ool arg;
	const struct door_ioc_send_once_send *message = &arg.disoo_message;
	int fd, error, previous;
	bool child;
	error = door_sys_decode_fd(value, &fd);
	if (error != 0) return (error);
	error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
	if (error == 0) error = door_sys_range(td, message->disos_data_ptr, message->disos_data_size);
	if (error == 0) error = door_sys_range(td, arg.disoo_source, arg.disoo_size);
	if (error == 0 && message->disos_desc_count >= DOOR_MAX_DESC) error = E2BIG;
	if (error == 0) error = door_sys_range(td, message->disos_desc_ptr,
		(uint64_t)message->disos_desc_count * sizeof(struct door_kdesc));
	if (error != 0) return (error);
	if (__predict_false((td->td_proc->p_flag & P_PPWAIT) != 0)) {
		PROC_LOCK(td->td_proc);
		child = (td->td_proc->p_flag & P_PPWAIT) != 0;
		PROC_UNLOCK(td->td_proc);
		if (child) return (EBUSY);
	}
	previous = sigdeferstop_impl(SIGDEFERSTOP_EINTR);
	error = door_send_once_ool_fd(td, fd, &arg);
	if (error == 0) td->td_retval[0] = 0;
	if (previous != SIGDEFERSTOP_VAL_NCHG) sigallowstop_impl(previous);
	return (error);
}

static int
door_sys_client_export(struct thread *td, long value, long uptr)
{
    struct door_ioc_client_export arg;
    int fd, error, result, stop_prev;

    error = door_sys_decode_fd(value, &fd);
    if (error != 0)
        return (error);
    error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
    if (error != 0)
        return (error);
    stop_prev = sigdeferstop_impl(SIGDEFERSTOP_EINTR);
    error = door_client_export_fd(td, fd, &arg, &result);
    if (error == 0)
        td->td_retval[0] = result;
    if (stop_prev != SIGDEFERSTOP_VAL_NCHG)
        sigallowstop_impl(stop_prev);
    return (error);
}

static int
door_sys_send_once_cap_array(struct thread *td, long value, unsigned long uptr)
{
    struct door_ioc_cap_array_send arg;
    int fd, error, previous;

    error = door_sys_decode_fd(value, &fd);
    if (error != 0)
        return (error);
    error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
    if (error != 0)
        return (error);
    if (arg.dicas_count > DOOR_CAP_ARRAY_MAX)
        return (E2BIG);
    error = door_sys_range(td, arg.dicas_data, arg.dicas_size);
    if (error == 0)
        error = door_sys_range(td, arg.dicas_entries,
            (uint64_t)arg.dicas_count * sizeof(struct door_cap_array_entry));
    if (error != 0)
        return (error);
    previous = sigdeferstop_impl(SIGDEFERSTOP_SILENT);
    error = door_send_once_cap_array_fd(td, fd, &arg);
    if (error == 0)
        td->td_retval[0] = 0;
    if (previous != SIGDEFERSTOP_VAL_NCHG)
        sigallowstop_impl(previous);
    return (error);
}

static int
door_sys_cap_array(struct thread *td, long value, unsigned long uptr)
{
    struct door_ioc_cap_array arg;
    int fd, error, result, stop_prev;

    error = door_sys_decode_fd(value, &fd);
    if (error != 0)
        return (error);
    if (uptr > UINTPTR_MAX - sizeof(arg))
        return (EFAULT);
    error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
    if (error != 0)
        return (error);
    if (arg.dica_version != DOOR_ABI_VERSION || arg.dica_reserved != 0 ||
        arg.dica_operation < DOOR_CAP_ARRAY_CREATE ||
        arg.dica_operation > DOOR_CAP_ARRAY_UNPACK)
        return (EINVAL);
    if (arg.dica_count > DOOR_CAP_ARRAY_MAX || arg.dica_capacity > DOOR_CAP_ARRAY_MAX)
        return (E2BIG);
    if (arg.dica_operation == DOOR_CAP_ARRAY_CREATE) {
        if (fd != -1 || arg.dica_capacity != 0 ||
            (arg.dica_count == 0) != (arg.dica_entries == 0))
            return (EINVAL);
    } else if (arg.dica_count != 0 ||
        (arg.dica_operation == DOOR_CAP_ARRAY_INFO &&
        (arg.dica_entries != 0 || arg.dica_capacity != 0)) ||
        (arg.dica_operation == DOOR_CAP_ARRAY_UNPACK &&
        (arg.dica_capacity == 0) != (arg.dica_entries == 0)))
        return (EINVAL);
    uint64_t bytes = (uint64_t)(arg.dica_operation == DOOR_CAP_ARRAY_CREATE ?
        arg.dica_count : arg.dica_capacity) * sizeof(struct door_cap_array_entry);
    if (arg.dica_entries > UINTPTR_MAX - bytes)
        return (EINVAL);
    error = door_sys_range(td, arg.dica_entries, bytes);
    if (error != 0)
        return (error);
    stop_prev = sigdeferstop_impl(SIGDEFERSTOP_SILENT);
    if (arg.dica_operation == DOOR_CAP_ARRAY_CREATE) {
        error = door_cap_array_create_fd(td, &arg, &result);
        if (error == 0)
            td->td_retval[0] = result;
    } else if (arg.dica_operation == DOOR_CAP_ARRAY_INFO) {
        error = door_cap_array_count_fd(td, fd, &arg.dica_count);
        if (error == 0)
            error = door_sys_copyout(td, &arg, (void *)(uintptr_t)uptr, sizeof(arg));
        if (error == 0)
            td->td_retval[0] = 0;
    } else {
        error = door_cap_array_unpack_fd(td, fd, &arg, (void *)(uintptr_t)uptr);
        if (error == 0)
            td->td_retval[0] = 0;
    }
    if (stop_prev != SIGDEFERSTOP_VAL_NCHG)
        sigallowstop_impl(stop_prev);
    return (error);
}

static int
door_sys_send_possible(struct thread *td, long value, unsigned long uptr)
{
    struct door_ioc_send_possible arg;
    int fd, error, result, stop_prev;

    error = door_sys_decode_fd(value, &fd);
    if (error != 0)
        return (error);
    error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
    if (error != 0)
        return (error);
    if (arg.disp_version != DOOR_ABI_VERSION ||
        (arg.disp_flags & ~DOOR_SEND_POSSIBLE_CREATE) != 0 ||
        arg.disp_kind > DOOR_SEND_POSSIBLE_COMPLETION ||
        (arg.disp_flags == 0 && arg.disp_kind != 0) ||
        arg.disp_state != 0 || arg.disp_error != 0 ||
        arg.disp_reserved != 0 || arg.disp_endpoint != 0)
        return (EINVAL);
    stop_prev = sigdeferstop_impl(SIGDEFERSTOP_EINTR);
    if ((arg.disp_flags & DOOR_SEND_POSSIBLE_CREATE) != 0) {
        error = door_send_possible_watch_fd(td, fd, arg.disp_kind, &result);
        if (error == 0)
            td->td_retval[0] = result;
    } else {
        error = door_send_possible_status_fd(td, fd, &arg);
        if (error == 0)
            error = door_sys_copyout(td, &arg, (void *)(uintptr_t)uptr, sizeof(arg));
        if (error == 0)
            td->td_retval[0] = 0;
    }
    if (stop_prev != SIGDEFERSTOP_VAL_NCHG)
        sigallowstop_impl(stop_prev);
    return (error);
}

static int
door_sys_send_once_watch(struct thread *td, long value, unsigned long uptr)
{
    struct door_ioc_send_once_watch arg;
    int fd, error, result, stop_prev;

    error = door_sys_decode_fd(value, &fd);
    if (error != 0)
        return (error);
    error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
    if (error != 0)
        return (error);
    if (arg.disow_version != DOOR_ABI_VERSION ||
        (arg.disow_flags & ~DOOR_SEND_ONCE_WATCH_CREATE) != 0 ||
        arg.disow_state != 0 || arg.disow_error != 0 || arg.disow_endpoint != 0)
        return (EINVAL);
    stop_prev = sigdeferstop_impl(SIGDEFERSTOP_EINTR);
    if ((arg.disow_flags & DOOR_SEND_ONCE_WATCH_CREATE) != 0) {
        error = door_send_once_watch_fd(td, fd, &result);
        if (error == 0)
            td->td_retval[0] = result;
    } else {
        error = door_send_once_watch_status_fd(td, fd, &arg);
        if (error == 0)
            error = door_sys_copyout(td, &arg, (void *)(uintptr_t)uptr, sizeof(arg));
        if (error == 0)
            td->td_retval[0] = 0;
    }
    if (stop_prev != SIGDEFERSTOP_VAL_NCHG)
        sigallowstop_impl(stop_prev);
    return (error);
}

static int
door_sys_no_senders_watch(struct thread *td, long value, long uptr)
{
    struct door_ioc_no_senders_watch arg;
    int fd, error, result, stop_prev;

    error = door_sys_decode_fd(value, &fd);
    if (error != 0)
        return (error);
    error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
    if (error != 0)
        return (error);
    if (arg.dins_version != DOOR_ABI_VERSION ||
        (arg.dins_flags & ~DOOR_NO_SENDERS_WATCH_CREATE) != 0 ||
        arg.dins_state != 0 || arg.dins_error != 0 ||
        arg.dins_generation != 0 || arg.dins_clients != 0 || arg.dins_reserved != 0)
        return (EINVAL);
    stop_prev = sigdeferstop_impl(SIGDEFERSTOP_EINTR);
    if (arg.dins_flags == DOOR_NO_SENDERS_WATCH_CREATE) {
        error = door_no_senders_watch_fd(td, fd, &result);
        if (error == 0)
            td->td_retval[0] = result;
    } else {
        error = door_no_senders_status_fd(td, fd, &arg);
        if (error == 0)
            error = door_sys_copyout(td, &arg, (void *)(uintptr_t)uptr, sizeof(arg));
    }
    if (stop_prev != SIGDEFERSTOP_VAL_NCHG)
        sigallowstop_impl(stop_prev);
    return (error);
}


static int
door_sys_endpoint_watch(struct thread *td, long value, long uptr)
{
    struct door_ioc_endpoint_watch arg;
    int fd, error, result, stop_prev;

    error = door_sys_decode_fd(value, &fd);
    if (error != 0)
        return (error);
    error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
    if (error != 0)
        return (error);
    if (arg.diew_version != DOOR_ABI_VERSION ||
        (arg.diew_flags & ~DOOR_ENDPOINT_WATCH_CREATE) != 0 ||
        arg.diew_state != 0 || arg.diew_error != 0)
        return (EINVAL);
    stop_prev = sigdeferstop_impl(SIGDEFERSTOP_EINTR);
    if (arg.diew_flags == DOOR_ENDPOINT_WATCH_CREATE) {
        error = door_endpoint_watch_fd(td, fd, &result);
        if (error == 0)
            td->td_retval[0] = result;
    } else {
        error = door_endpoint_status_fd(td, fd, &arg);
        if (error == 0)
            error = door_sys_copyout(td, &arg, (void *)(uintptr_t)uptr, sizeof(arg));
    }
    if (stop_prev != SIGDEFERSTOP_VAL_NCHG)
        sigallowstop_impl(stop_prev);
    return (error);
}

static int
door_sys_reply_watch(struct thread *td, long value, long uptr)
{
    struct door_ioc_reply_watch arg;
    int fd, error, stop_prev;
    error = door_sys_decode_fd(value, &fd);
    if (error != 0)
        return (error);
    error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
    if (error != 0)
        return (error);
    if (arg.dirw_version != DOOR_ABI_VERSION || arg.dirw_flags != 0)
        return (EINVAL);
    stop_prev = sigdeferstop_impl(SIGDEFERSTOP_EINTR);
    error = door_reply_watch_fd(td, fd, &arg);
    if (error == 0)
        error = copyout(&arg, (void *)(uintptr_t)uptr, sizeof(arg));
    if (stop_prev != SIGDEFERSTOP_VAL_NCHG)
        sigallowstop_impl(stop_prev);
    return (error);
}

static int
door_sys_backup_queue(struct thread *td, unsigned long uptr)
{
    struct door_ioc_backup_queue arg;
    int error, result = -1, previous;
    error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
    if (error != 0)
        return (error);
    if (arg.dibq_version != DOOR_ABI_VERSION || arg.dibq_flags != 0 ||
        arg.dibq_reserved != 0 || arg.dibq_source < 0 ||
        arg.dibq_operation < DOOR_BACKUP_QUEUE_MANUAL ||
        arg.dibq_operation > DOOR_BACKUP_QUEUE_CANCEL ||
        (arg.dibq_operation == DOOR_BACKUP_QUEUE_CANCEL ?
        (arg.dibq_target != -1 || arg.dibq_cookie != 0) : arg.dibq_target < 0))
        return (EINVAL);
    if ((td->td_proc->p_flag & P_PPWAIT) != 0)
        return (EBUSY);
    previous = sigdeferstop_impl(SIGDEFERSTOP_SILENT);
    if (arg.dibq_operation == DOOR_BACKUP_QUEUE_CANCEL) {
        error = door_backup_queue_cancel_fd(td, arg.dibq_source);
        result = 0;
    } else
        error = door_backup_queue_create_fd(td, arg.dibq_source, arg.dibq_target,
            arg.dibq_cookie, arg.dibq_operation == DOOR_BACKUP_QUEUE_CALLBACK, &result);
    if (previous != SIGDEFERSTOP_VAL_NCHG)
        sigallowstop_impl(previous);
    if (error == 0)
        td->td_retval[0] = result;
    return (error);
}

static int
door_sys_receive_backup(struct thread *td, long value, unsigned long uptr, unsigned op)
{
    struct door_ioc_receive_backup status;
    int fd, result, error, previous;
    error = door_sys_decode_fd(value, &fd);
    if (error != 0)
        return (error);
    if (op == DOOR_SC_RECEIVE_BACKUP_QUERY) {
        error = door_sys_range(td, uptr, sizeof(status));
        if (error == 0)
            error = door_receive_backup_query_fd(td, fd, &status);
        if (error == 0)
            error = copyout(&status, (void *)(uintptr_t)uptr, sizeof(status));
        if (error == 0)
            td->td_retval[0] = 0;
        return (error);
    }
    if ((td->td_proc->p_flag & P_PPWAIT) != 0)
        return (EBUSY);
    previous = sigdeferstop_impl(SIGDEFERSTOP_SILENT);
    switch (op) {
    case DOOR_SC_CALLBACK_BACKUP_CREATE:
        error = door_callback_backup_create_fd(td, fd, &result);
        break;
    case DOOR_SC_CALLBACK_BACKUP_CLAIM:
        error = door_callback_backup_claim_fd(td, fd, &result);
        break;
    case DOOR_SC_RECEIVE_BACKUP_CREATE:
        error = door_receive_backup_create_fd(td, fd, &result);
        break;
    default:
        error = door_receive_backup_claim_fd(td, fd, &result);
        break;
    }
    if (previous != SIGDEFERSTOP_VAL_NCHG)
        sigallowstop_impl(previous);
    if (error == 0)
        td->td_retval[0] = result;
    return (error);
}

static int
door_sys_callback_right(struct thread *td, long value, bool claim)
{
    int fd, result, error, previous;
    error = door_sys_decode_fd(value, &fd);
    if (error != 0)
        return (error);
    if ((td->td_proc->p_flag & P_PPWAIT) != 0)
        return (EBUSY);
    previous = sigdeferstop_impl(SIGDEFERSTOP_SILENT);
    error = claim ? door_callback_claim_fd(td, fd, &result) :
        door_callback_offer_fd(td, fd, &result);
    if (previous != SIGDEFERSTOP_VAL_NCHG)
        sigallowstop_impl(previous);
    if (error == 0)
        td->td_retval[0] = result;
    return (error);
}

static int
door_sys_callback_control(struct thread *td, long value, unsigned long uptr)
{
    struct door_ioc_callback_control arg;
    struct door *door;
    struct file *fp;
    int fd, error, previous;
    error = door_sys_decode_fd(value, &fd);
    if (error != 0)
        return (error);
    error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
    if (error != 0)
        return (error);
    if (arg.dicb_operation == DOOR_CALLBACK_CONFIGURE ||
        arg.dicb_operation == DOOR_CALLBACK_CONFIGURE_POOL) {
        error = door_sys_range(td, arg.dicb_cookie, 0);
        if (error != 0)
            return (error);
    }
    error = door_sys_enter(td, fd, arg.dicb_operation == DOOR_CALLBACK_QUERY ?
        &door_info_rights : &door_service_rights, false,
        SIGDEFERSTOP_SILENT, &fp, &door, &previous);
    if (error != 0)
        return (error);
    error = door_callback_control(door, td, &arg);
    door_sys_leave(td, fp, previous);
    if (error == 0 && arg.dicb_operation == DOOR_CALLBACK_QUERY)
        error = door_sys_copyout(td, &arg, (void *)(uintptr_t)uptr, sizeof(arg));
    if (error == 0)
        td->td_retval[0] = 0;
    return (error);
}

static int
door_sys_receive_right(struct thread *td, long value, bool claim)
{
	int error, fd, result, previous;

	error = door_sys_decode_fd(value, &fd);
	if (error != 0)
		return (error);
	/* Never install receiver authority into a vfork-shared file table. */
	if ((td->td_proc->p_flag & P_PPWAIT) != 0)
		return (EBUSY);
	previous = sigdeferstop_impl(SIGDEFERSTOP_SILENT);
	error = claim ? door_receive_claim_fd(td, fd, &result) :
	    door_receive_offer_fd(td, fd, &result);
	if (previous != SIGDEFERSTOP_VAL_NCHG)
		sigallowstop_impl(previous);
	if (error == 0)
		td->td_retval[0] = result;
	return (error);
}

static int
door_sys_receive_ool(struct thread *td, long uptr, uint32_t flags,
    void *record, size_t size)
{
    struct door_receive_ool_ctl *ctl;
    int error;

    if ((flags & DOOR_RECEIVE_MAP_OOL) == 0)
        return (0);
    if ((flags & DOOR_RECEIVE_WITH_TRAILER) == 0)
        return (EINVAL);
    ctl = (void *)((char *)record + size - sizeof(*ctl));
    error = door_sys_range(td, (uint64_t)(uintptr_t)uptr, size);
    if (error == 0)
        error = door_sys_copyin(td, (void *)((uintptr_t)uptr + size - sizeof(*ctl)),
            ctl, sizeof(*ctl));
    if (error == 0 && ctl->droc_capacity > DOOR_MAX_DESC)
        error = E2BIG;
    if (error == 0 && ctl->droc_count != 0)
        error = EINVAL;
    if (error == 0)
        error = door_sys_range(td, ctl->droc_ptr,
            (uint64_t)ctl->droc_capacity * sizeof(struct door_receive_ool));
    return (error);
}

static int
door_sys_persistent_set(struct thread *td, long value, long uptr, unsigned op)
{
    struct door_ioc_receive_set_ctl ctl;
    struct door_ioc_receive_set_wait_ool extended;
    struct door_ioc_receive_set_wait *argp = &extended.dirswo_receive.dirswt_receive;
    struct door_ioc_receive *receive = &argp->dirsw_receive.dird_receive;
    int fd, result, error, previous;
    bzero(&extended, sizeof(extended));
    if (op == DOOR_SC_RECEIVE_SET_CREATE) {
        if (value != 0) return (EINVAL);
    } else {
        error = door_sys_decode_fd(value, &fd);
        if (error != 0) return (error);
        if (op == DOOR_SC_RECEIVE_SET_CTL) {
            error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &ctl, sizeof(ctl));
        } else {
            error = door_sys_copyin(td, (void *)(uintptr_t)uptr, argp, sizeof(*argp));
            if (error == 0)
                error = door_sys_receive_ool(td, uptr, receive->direc_flags, &extended, sizeof(extended));
            if (error == 0 && (receive->direc_flags & DOOR_RECEIVE_WITH_TRAILER) != 0)
                error = door_sys_range(td, (uint64_t)(uintptr_t)uptr, sizeof(struct door_ioc_receive_set_wait_trailer));
            if (error == 0) error = door_sys_range(td, receive->direc_ptr, receive->direc_capacity);
            if (error == 0 && argp->dirsw_receive.dird_capacity > DOOR_MAX_DESC) error = E2BIG;
            if (error == 0) error = door_sys_range(td, argp->dirsw_receive.dird_desc_ptr,
                (uint64_t)argp->dirsw_receive.dird_capacity * sizeof(struct door_kdesc));
        }
        if (error != 0) return (error);
    }
    if (__predict_false((td->td_proc->p_flag & P_PPWAIT) != 0)) {
        bool vfork_child;
        PROC_LOCK(td->td_proc);
        vfork_child = (td->td_proc->p_flag & P_PPWAIT) != 0;
        PROC_UNLOCK(td->td_proc);
        if (vfork_child) return (EBUSY);
    }
    previous = sigdeferstop_impl(SIGDEFERSTOP_EINTR);
    if (op == DOOR_SC_RECEIVE_SET_CREATE) {
        error = door_receive_set_create_fd(td, &result);
        if (error == 0) td->td_retval[0] = result;
    } else if (op == DOOR_SC_RECEIVE_SET_CTL) {
        error = door_receive_set_ctl_fd(td, fd, &ctl);
        /* QUERY is read-only. Mutating operations never copy after commit. */
        if (error == 0 && ctl.dirsc_op == DOOR_RECEIVE_SET_QUERY)
            error = copyout(&ctl, (void *)(uintptr_t)uptr, sizeof(ctl));
        if (error == 0) td->td_retval[0] = 0;
    } else {
        error = door_receive_set_wait_fd(td, fd, argp, (void *)(uintptr_t)uptr, &result);
        if (error == 0) td->td_retval[0] = result;
    }
    if (previous != SIGDEFERSTOP_VAL_NCHG) sigallowstop_impl(previous);
    return (error);
}

static int
door_sys_receive_set(struct thread *td, long uptr)
{
    struct door_ioc_receive_set_ool extended;
    struct door_ioc_receive_set *argp = &extended.dirso_receive.dirst_receive;
    struct door_ioc_receive *receive = &argp->dirs_receive.dird_receive;
    int error, fd, stop_prev;
    bzero(&extended, sizeof(extended));
    error = door_sys_copyin(td, (void *)(uintptr_t)uptr, argp, sizeof(*argp));
    if (error == 0)
        error = door_sys_receive_ool(td, uptr, receive->direc_flags, &extended, sizeof(extended));
    if (error == 0 && (receive->direc_flags & DOOR_RECEIVE_WITH_TRAILER) != 0)
        error = door_sys_range(td, (uint64_t)(uintptr_t)uptr, sizeof(struct door_ioc_receive_set_trailer));
    if (error == 0)
        error = door_sys_range(td, receive->direc_ptr, receive->direc_capacity);
    if (error == 0 && argp->dirs_count > DOOR_RECEIVE_SET_MAX)
        error = E2BIG;
    if (error == 0)
        error = door_sys_range(td, argp->dirs_fds, (uint64_t)argp->dirs_count * sizeof(int32_t));
    if (error == 0 && argp->dirs_receive.dird_capacity > DOOR_MAX_DESC)
        error = E2BIG;
    if (error == 0)
        error = door_sys_range(td, argp->dirs_receive.dird_desc_ptr,
            (uint64_t)argp->dirs_receive.dird_capacity * sizeof(struct door_kdesc));
    if (error != 0)
        return (error);
    if ((td->td_proc->p_flag & P_PPWAIT) != 0)
        return (EBUSY);
    stop_prev = sigdeferstop_impl(SIGDEFERSTOP_EINTR);
    error = door_receive_set_request(td, argp, (void *)(uintptr_t)uptr, &fd);
    if (error == 0)
        td->td_retval[0] = fd;
    if (stop_prev != SIGDEFERSTOP_VAL_NCHG)
        sigallowstop_impl(stop_prev);
    return (error);
}

static int
door_sys_receive(struct thread *td, long value, long uptr, bool descriptors)
{
    struct door_ioc_receive_desc_ool extended;
    struct door_ioc_receive_desc *recordp = &extended.diro_receive.dirt_receive;
    struct door_ioc_receive *arg;
    struct door *door;
    struct file *fp;
    size_t size;
    int error, fd, reply_fd, stop_prev;

    arg = &recordp->dird_receive;
    size = descriptors ? sizeof(*recordp) : sizeof(*arg);
    bzero(&extended, sizeof(extended));
    error = door_sys_decode_fd(value, &fd);
    if (error != 0)
        return (error);
    error = door_sys_copyin(td, (void *)(uintptr_t)uptr, recordp, size);
    if (error != 0)
        return (error);
    if ((arg->direc_flags & DOOR_RECEIVE_WITH_TRAILER) != 0) {
        if (!descriptors)
            return (EINVAL);
        error = door_sys_range(td, (uint64_t)(uintptr_t)uptr, sizeof(struct door_ioc_receive_desc_trailer));
        if (error != 0)
            return (error);
    }
    if ((arg->direc_flags & DOOR_RECEIVE_MAP_OOL) != 0 && !descriptors)
        return (EINVAL);
    error = door_sys_receive_ool(td, uptr, arg->direc_flags, &extended, sizeof(extended));
    if (error != 0)
        return (error);
    error = door_sys_range(td, arg->direc_ptr, arg->direc_capacity);
    if (error != 0)
        return (error);
    if (descriptors) {
        if (recordp->dird_capacity > DOOR_MAX_DESC)
            return (E2BIG);
        error = door_sys_range(td, recordp->dird_desc_ptr,
            recordp->dird_capacity * sizeof(struct door_kdesc));
        if (error != 0)
            return (error);
    }
    if ((arg->direc_flags & DOOR_RECEIVE_CLAIM_RIGHTS) != 0 &&
        (td->td_proc->p_flag & P_PPWAIT) != 0)
        return (EBUSY);
    error = door_sys_enter(td, fd, &door_service_rights, false,
        SIGDEFERSTOP_EINTR, &fp, &door, &stop_prev);
    if (error != 0)
        return (error);
    if ((arg->direc_flags & DOOR_RECEIVE_WITH_TRAILER) != 0) {
        error = door_receive_request_full(door, td, arg, (void *)(uintptr_t)uptr,
            &reply_fd, recordp, (arg->direc_flags & DOOR_RECEIVE_MAP_OOL) != 0 ?
            sizeof(extended) : sizeof(struct door_ioc_receive_desc_trailer), 0);
    } else {
        error = door_receive_request(door, td, arg,
            (void *)(uintptr_t)uptr, &reply_fd, descriptors ? recordp : NULL);
    }
    door_sys_leave(td, fp, stop_prev);
    if (error == 0)
        td->td_retval[0] = reply_fd;
    return (error);
}

static int
door_sys_call_scalar_direct(struct thread *td, int fd, uint64_t request_ptr,
    size_t request_size, uint64_t reply_ptr, size_t reply_capacity,
    uint64_t recv_desc_ptr, bool auto_map, uint64_t *reply_result_ptr,
    uint32_t *call_flagsp, uint64_t *packedp)
{
	struct door *door;
	struct file *fp;
	uint64_t packed;
	int error, stop_prev;

	packed = 0;
	error = door_sys_enter(td, fd, &door_call_rights, false,
	    SIGDEFERSTOP_SILENT, &fp, &door, &stop_prev);
	if (error != 0)
		return (error);
	error = door_call_scalar(door, td, request_ptr, request_size, reply_ptr,
	    reply_capacity, recv_desc_ptr, auto_map, reply_result_ptr,
	    call_flagsp, &packed);
	door_sys_leave(td, fp, stop_prev);
	if (error == 0)
		*packedp = packed;
	return (error);
}

/* RETURN is authorized by the current thread's live server binding. */
static int
door_sys_return_bound(
    struct thread *td, struct door_ioc_return_shm *ret, uint64_t *fast_result)
{
	struct door_server_binding *ds;
	struct door *door;
	int error, stop_prev;

	ds = td->td_door_server;
	if (__predict_false(ds == NULL || ds->ds_td != td || !ds->ds_linked ||
			    !ds->ds_door_ref || ds->ds_door == NULL))
		return (EINVAL);
	door = ds->ds_door;
	stop_prev = sigdeferstop_impl(SIGDEFERSTOP_EINTR);
	error = door_return_bound_direct(door, td, ds, ret, fast_result);
	if (stop_prev != SIGDEFERSTOP_VAL_NCHG)
		sigallowstop_impl(stop_prev);
	return (error);
}

static int
door_sys_create(struct thread *td, unsigned long value, unsigned long cookie,
    unsigned long flags)
{
	struct door *door;
	int error, fd;

	if (value > UINT32_MAX || flags > UINT32_MAX)
		return (EINVAL);
	error = door_alloc(
	    td->td_proc, cookie, (uint32_t)value, (uint32_t)flags, &door);
	if (error != 0)
		return (error);

	error = door_file_install(td, door, &fd);
	if (error != 0) {
		(void)door_revoke(door);
		door_owner_remove(door);
		door_drop(door);
		return (error);
	}

	door_drop(door);
	td->td_retval[0] = fd;
	return (0);
}

static int
door_sys_call(struct thread *td, long value, unsigned long arg)
{
	struct door_ioc_call call;
	struct door *door;
	struct file *fp;
	void *uptr;
	int error, fd, stop_prev;

	if (arg == 0)
		return (EINVAL);
	error = door_sys_decode_fd(value, &fd);
	if (error != 0)
		return (error);
	uptr = (void *)(uintptr_t)arg;
	error = door_sys_copyin(td, uptr, &call, sizeof(call));
	if (error != 0)
		return (error);
	error = door_sys_check_call(td, &call);
	if (error != 0)
		return (error);
	error = door_sys_enter(td, fd, &door_call_rights, false,
	    SIGDEFERSTOP_SILENT, &fp, &door, &stop_prev);
	if (error == 0) {
		error = door_call_full(door, &call, td);
		door_sys_leave(td, fp, stop_prev);
	}
	if (error == 0) {
		error = door_sys_copyout(td, &call, uptr, sizeof(call));
		if (error != 0 &&
		    (call.dic_flags & DOOR_CALL_F_AUTO_MAP) != 0)
			(void)kern_munmap(td, (vm_offset_t)call.dic_reply_ptr,
			    round_page((vm_size_t)call.dic_reply_size));
	}
	return (error);
}

/* Positive status preserves ownership information even for EINTR/EFAULT after
 * admission, on both ILP32 and LP64. Never expose a restartable syscall error
 * after consume; reply record copyout occurs inside CALL before FD install. */
static int
door_sys_call_ool_consumev(struct thread *td, long value, unsigned long uptr)
{
    struct door_ioc_call_oolv arg;
    struct door_ool_batch batch;
    struct door *door;
    struct file *fp;
    bool consumed = false;
    int error, fd, stop_prev;

    error = door_sys_decode_fd(value, &fd);
    if (error != 0)
        return (error);
    error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
    if (error != 0)
        return (error);
    if (arg.dicov_call.dic_version != DOOR_ABI_VERSION ||
        arg.dicov_call.dic_flags != 0 || arg.dicov_call.dic_call_id != 0 ||
        arg.dicov_call.dic_reserved2 != 0 || arg.dicov_call.dic_reserved3 != 0 ||
        arg.dicov_call.dic_send_fd != -1 || arg.dicov_call.dic_recv_fd != -1)
        return (EINVAL);
    if (arg.dicov_reserved != 0 ||
        (arg.dicov_count != 0 && arg.dicov_ranges == 0))
        return (EINVAL);
    if (arg.dicov_count > DOOR_OOL_CONSUMEV_MAX ||
        arg.dicov_call.dic_send_desc_count > DOOR_MAX_DESC - arg.dicov_count ||
        arg.dicov_call.dic_recv_desc_count > DOOR_MAX_DESC)
        return (E2BIG);
    if (arg.dicov_call.dic_request_size > DOOR_FORWARD_DATA_MAX)
        return (EMSGSIZE);
    batch.count = arg.dicov_count;
    error = door_sys_check_call(td, &arg.dicov_call);
    if (error == 0)
        error = door_sys_range(td, arg.dicov_ranges,
            (uint64_t)batch.count * sizeof(batch.ranges[0]));
    if (error == 0 && batch.count != 0)
        error = door_sys_copyin(td, (void *)(uintptr_t)arg.dicov_ranges,
            batch.ranges, batch.count * sizeof(batch.ranges[0]));
    for (uint32_t i = 0; error == 0 && i < batch.count; i++)
        error = door_sys_range(td, batch.ranges[i].dor_address, batch.ranges[i].dor_size);
    if (error != 0)
        return (error);
    error = door_sys_enter(td, fd, &door_call_rights, false,
        SIGDEFERSTOP_SILENT, &fp, &door, &stop_prev);
    if (error != 0)
        return (error);
    error = door_call_ool_consumev(door, &arg, &batch, td, uptr, &consumed);
    door_sys_leave(td, fp, stop_prev);
    KASSERT(error >= 0 && (unsigned)error <= DOOR_CALL_STATUS_MASK,
        ("invalid CALL consume status"));
    td->td_retval[0] = (consumed ? DOOR_CALL_CONSUMED : 0) | error;
    return (0);
}

static int
door_sys_call_ool_consume(struct thread *td, long value, unsigned long uptr)
{
	struct door_ioc_call_ool arg;
	struct door *door;
	struct file *fp;
	bool consumed = false;
	int error, fd, stop_prev;

	error = door_sys_decode_fd(value, &fd);
	if (error != 0)
		return (error);
	error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
	if (error != 0)
		return (error);
	if (arg.dico_call.dic_version != DOOR_ABI_VERSION ||
	    arg.dico_call.dic_flags != 0 || arg.dico_call.dic_call_id != 0 ||
	    arg.dico_call.dic_reserved2 != 0 || arg.dico_call.dic_reserved3 != 0 ||
	    arg.dico_call.dic_send_fd != -1 || arg.dico_call.dic_recv_fd != -1)
		return (EINVAL);
	if (arg.dico_call.dic_send_desc_count >= DOOR_MAX_DESC ||
	    arg.dico_call.dic_recv_desc_count > DOOR_MAX_DESC)
		return (E2BIG);
	if (arg.dico_call.dic_request_size > DOOR_FORWARD_DATA_MAX ||
	    arg.dico_size > DOOR_OOL_DATA_MAX)
		return (EMSGSIZE);
	error = door_sys_check_call(td, &arg.dico_call);
	if (error == 0)
		error = door_sys_range(td, arg.dico_source, arg.dico_size);
	if (error != 0)
		return (error);
	error = door_sys_enter(td, fd, &door_call_rights, false,
	    SIGDEFERSTOP_SILENT, &fp, &door, &stop_prev);
	if (error != 0)
		return (error);
	error = door_call_ool_consume(door, &arg, td, uptr, &consumed);
	door_sys_leave(td, fp, stop_prev);
	KASSERT(error >= 0 && (unsigned)error <= DOOR_CALL_STATUS_MASK,
	    ("invalid CALL consume status"));
	td->td_retval[0] = (consumed ? DOOR_CALL_CONSUMED : 0) | error;
	return (0);
}

/* Positive status prevents replay after accepted MAKE/MOVE and reply failure. */
static int
door_sys_call_cap_array(struct thread *td, long value, unsigned long uptr)
{
	struct door_ioc_call_cap_array arg;
	struct door *door;
	struct file *fp;
	bool admitted = false;
	int error, fd, stop_prev;

	error = door_sys_decode_fd(value, &fd);
	if (error != 0)
		return (error);
	error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
	if (error != 0)
		return (error);
	if (arg.dicac_call.dic_version != DOOR_ABI_VERSION ||
	    arg.dicac_call.dic_flags != 0 || arg.dicac_call.dic_call_id != 0 ||
	    arg.dicac_call.dic_reserved2 != 0 || arg.dicac_call.dic_reserved3 != 0 ||
	    arg.dicac_call.dic_send_fd != -1 || arg.dicac_call.dic_recv_fd != -1 ||
        arg.dicac_call.dic_send_desc_count != 0 ||
        arg.dicac_call.dic_send_desc_ptr != 0 || arg.dicac_reserved != 0 ||
        (arg.dicac_count == 0) != (arg.dicac_entries == 0))
		return (EINVAL);
	if (arg.dicac_count > DOOR_CAP_ARRAY_MAX ||
	    arg.dicac_call.dic_recv_desc_count > DOOR_MAX_DESC)
		return (E2BIG);
	if (arg.dicac_call.dic_request_size > DOOR_FORWARD_DATA_MAX)
		return (EMSGSIZE);
	error = door_sys_check_call(td, &arg.dicac_call);
	if (error == 0)
		error = door_sys_range(td, arg.dicac_entries,
            (uint64_t)arg.dicac_count * sizeof(struct door_cap_array_entry));
	if (error != 0)
		return (error);
	error = door_sys_enter(td, fd, &door_call_rights, false,
	    SIGDEFERSTOP_SILENT, &fp, &door, &stop_prev);
	if (error != 0)
		return (error);
	error = door_call_cap_array(door, &arg, td, uptr, &admitted);
	door_sys_leave(td, fp, stop_prev);
	KASSERT(error >= 0 && (unsigned)error <= DOOR_CALL_STATUS_MASK,
	    ("invalid CALL array status"));
	td->td_retval[0] = (admitted ? DOOR_CALL_ADMITTED : 0) | error;
	return (0);
}

static int
door_sys_return(struct thread *td, unsigned long arg)
{
	struct door_ioc_return_shm ret;
	void *uptr;
	int error;

	if (arg == 0)
		return (EINVAL);
	uptr = (void *)(uintptr_t)arg;
	error = door_sys_copyin(td, uptr, &ret, sizeof(ret));
	if (error != 0)
		return (error);
	error = door_sys_check_return(td, &ret.dirs_return);
	if (error != 0)
		return (error);
	error = door_sys_return_bound(td, &ret, NULL);
	if (error == 0)
		error = door_sys_copyout(td, &ret, uptr, sizeof(ret));
	return (error);
}

static int
door_sys_fast_call(struct thread *td, long value, unsigned long request_ptr,
    unsigned long request_size, unsigned long reply_ptr, unsigned long io_ptr)
{
	struct door_sys_fast_call_io io;
	uint64_t packed;
	int error, fd;

#if ULONG_MAX < UINT64_MAX
	return (ENOSYS);
#endif
	if (request_size > SIZE_MAX || io_ptr == 0 ||
	    (request_size != 0 && request_ptr == 0))
		return (EINVAL);
	error = door_sys_decode_fd(value, &fd);
	if (error != 0)
		return (error);
	error = door_sys_copyin(td, (void *)(uintptr_t)io_ptr, &io, sizeof(io));
	if (error != 0)
		return (error);
	if (io.dsfci_reply_capacity > SIZE_MAX ||
	    (io.dsfci_reply_capacity != 0 && reply_ptr == 0) ||
	    io.dsfci_recv_desc_ptr == 0)
		return (EINVAL);
	error = door_sys_call_scalar_direct(td, fd, request_ptr,
	    (size_t)request_size, reply_ptr, (size_t)io.dsfci_reply_capacity,
	    io.dsfci_recv_desc_ptr, false, NULL, NULL, &packed);
	if (error != 0)
		return (error);
	td->td_retval[0] = (register_t)packed;
	return (0);
}

static int
door_sys_empty_call(struct thread *td, long value, unsigned long reply_ptr,
    unsigned long reply_capacity, unsigned long recv_desc_ptr)
{
	uint64_t packed;
	int error, fd;

#if ULONG_MAX < UINT64_MAX
	return (ENOSYS);
#endif
	if (reply_capacity > SIZE_MAX ||
	    (reply_capacity != 0 && reply_ptr == 0) || recv_desc_ptr == 0)
		return (EINVAL);
	error = door_sys_decode_fd(value, &fd);
	if (error != 0)
		return (error);
	error = door_sys_call_scalar_direct(td, fd, 0, 0, reply_ptr,
	    (size_t)reply_capacity, recv_desc_ptr, false, NULL, NULL, &packed);
	if (error != 0)
		return (error);
	td->td_retval[0] = (register_t)packed;
	return (0);
}

static int
door_sys_fast_call_mapped(struct thread *td, long value,
    unsigned long request_ptr, unsigned long request_size,
    unsigned long reply_ptr, unsigned long io_ptr)
{
	struct door_sys_fast_call_mapped_io io;
	uint64_t packed, result_ptr;
	uint32_t call_flags;
	int error, fd;

#if ULONG_MAX < UINT64_MAX
	return (ENOSYS);
#endif
	if (request_size > SIZE_MAX || io_ptr == 0 ||
	    (request_size != 0 && request_ptr == 0))
		return (EINVAL);
	error = door_sys_decode_fd(value, &fd);
	if (error != 0)
		return (error);
	error = door_sys_copyin(td, (void *)(uintptr_t)io_ptr, &io, sizeof(io));
	if (error != 0)
		return (error);
	if (io.dsfcmi_version != DOOR_ABI_VERSION ||
	    io.dsfcmi_reply_capacity > SIZE_MAX ||
	    (io.dsfcmi_reply_capacity != 0 && reply_ptr == 0) ||
	    io.dsfcmi_recv_desc_ptr == 0)
		return (EINVAL);

	result_ptr = reply_ptr;
	call_flags = 0;
	error = door_sys_call_scalar_direct(td, fd, request_ptr,
	    (size_t)request_size, reply_ptr,
	    (size_t)io.dsfcmi_reply_capacity, io.dsfcmi_recv_desc_ptr, true,
	    &result_ptr, &call_flags, &packed);
	if (error != 0)
		return (error);
	io.dsfcmi_flags = call_flags;
	io.dsfcmi_reply_ptr = result_ptr;
	error = door_sys_copyout(td, &io, (void *)(uintptr_t)io_ptr, sizeof(io));
	if (error != 0) {
		if ((call_flags & DOOR_CALL_F_AUTO_MAP) != 0)
			(void)kern_munmap(td, (vm_offset_t)result_ptr,
			    round_page((vm_size_t)(packed &
			    DOOR_FAST_CALL_REPLY_MASK)));
		return (error);
	}
	td->td_retval[0] = (register_t)packed;
	return (0);
}

static int
door_sys_empty_call_mapped(struct thread *td, long value,
    unsigned long reply_ptr, unsigned long reply_capacity,
    unsigned long recv_desc_ptr, unsigned long io_ptr)
{
	struct door_sys_fast_call_mapped_io io;
	uint64_t packed, result_ptr;
	uint32_t call_flags;
	int error, fd;

#if ULONG_MAX < UINT64_MAX
	return (ENOSYS);
#endif
	if (reply_capacity > SIZE_MAX || io_ptr == 0 ||
	    (reply_capacity != 0 && reply_ptr == 0) || recv_desc_ptr == 0)
		return (EINVAL);
	error = door_sys_decode_fd(value, &fd);
	if (error != 0)
		return (error);
	error = door_sys_copyin(td, (void *)(uintptr_t)io_ptr, &io, sizeof(io));
	if (error != 0)
		return (error);
	if (io.dsfcmi_version != DOOR_ABI_VERSION ||
	    io.dsfcmi_reply_capacity != reply_capacity ||
	    io.dsfcmi_recv_desc_ptr != recv_desc_ptr)
		return (EINVAL);

	result_ptr = reply_ptr;
	call_flags = 0;
	error = door_sys_call_scalar_direct(td, fd, 0, 0, reply_ptr,
	    (size_t)reply_capacity, recv_desc_ptr, true, &result_ptr,
	    &call_flags, &packed);
	if (error != 0)
		return (error);
	io.dsfcmi_flags = call_flags;
	io.dsfcmi_reply_ptr = result_ptr;
	error = door_sys_copyout(td, &io, (void *)(uintptr_t)io_ptr, sizeof(io));
	if (error != 0) {
		if ((call_flags & DOOR_CALL_F_AUTO_MAP) != 0)
			(void)kern_munmap(td, (vm_offset_t)result_ptr,
			    round_page((vm_size_t)(packed &
			    DOOR_FAST_CALL_REPLY_MASK)));
		return (error);
	}
	td->td_retval[0] = (register_t)packed;
	return (0);
}

static int
door_sys_fast_return(struct thread *td, unsigned long call_id,
    unsigned long reply_ptr, unsigned long reply_size,
    unsigned long request_ptr, unsigned long io_ptr)
{
	struct door_sys_fast_return_io io;
	struct door_sys_fast_return_out out;
	struct door_ioc_return_shm ret;
	uint64_t fast_result;
	int error;

#if ULONG_MAX < UINT64_MAX
	return (ENOSYS);
#endif
	if (io_ptr == 0 || reply_size > SIZE_MAX ||
	    (reply_size != 0 && reply_ptr == 0))
		return (EINVAL);
	error = door_sys_copyin(td, (void *)(uintptr_t)io_ptr, &io, sizeof(io));
	if (error != 0)
		return (error);
	if (io.dsfri_request_capacity > SIZE_MAX ||
	    (io.dsfri_request_capacity != 0 && request_ptr == 0) ||
	    io.dsfri_out_ptr == 0)
		return (EINVAL);

	bzero(&ret, sizeof(ret));
	fast_result = 0;
	ret.dirs_return.dir_flags =
	    DOOR_RETURN_F_RESIZABLE | DOOR_RETURN_F_CRED_LAZY;
	ret.dirs_return.dir_call_id = call_id;
	ret.dirs_return.dir_reply_ptr = reply_ptr;
	ret.dirs_return.dir_reply_size = (size_t)reply_size;
	ret.dirs_return.dir_request_ptr = request_ptr;
	ret.dirs_return.dir_request_size = (size_t)io.dsfri_request_capacity;
	ret.dirs_return.dir_reply_fd = -1;
	ret.dirs_return.dir_request_fd = -1;
	ret.dirs_return.dir_request_desc_ptr = 1;

	error = door_sys_return_bound(td, &ret, &fast_result);
	if (error != 0)
		return (error);
	if (__predict_true(fast_result != 0)) {
		td->td_retval[0] = (register_t)fast_result;
		return (0);
	}

	bzero(&out, sizeof(out));
	out.dsfro_call_id = ret.dirs_return.dir_call_id;
	out.dsfro_request_size = ret.dirs_return.dir_request_size;
	out.dsfro_request_desc_count = ret.dirs_return.dir_request_desc_count;
	out.dsfro_flags = ret.dirs_return.dir_flags | DOOR_RETURN_F_CRED_LAZY;
	if ((ret.dirs_return.dir_flags & DOOR_RETURN_F_SHM) != 0) {
		out.dsfro_shm = ret.dirs_shm;
		out.dsfro_shm_ptr = ret.dirs_shm_ptr;
	}
	return (
	    door_sys_copyout(td, &out, (void *)(uintptr_t)io.dsfri_out_ptr, sizeof(out)));
}

static int
door_sys_empty_return(struct thread *td, unsigned long call_id,
    unsigned long request_ptr, unsigned long request_capacity,
    unsigned long out_ptr)
{
	struct door_sys_fast_return_out out;
	struct door_ioc_return_shm ret;
	uint64_t fast_result;
	int error;

#if ULONG_MAX < UINT64_MAX
	return (ENOSYS);
#endif
	if (request_capacity > SIZE_MAX || out_ptr == 0 ||
	    (request_capacity != 0 && request_ptr == 0))
		return (EINVAL);
	fast_result = 0;
	ret.dirs_return.dir_flags =
	    DOOR_RETURN_F_RESIZABLE | DOOR_RETURN_F_CRED_LAZY;
	ret.dirs_return.dir_call_id = call_id;
	ret.dirs_return.dir_reply_ptr = 0;
	ret.dirs_return.dir_reply_size = 0;
	ret.dirs_return.dir_request_ptr = request_ptr;
	ret.dirs_return.dir_request_size = (size_t)request_capacity;
	ret.dirs_return.dir_reply_fd = -1;
	ret.dirs_return.dir_reply_desc_count = 0;
	ret.dirs_return.dir_request_fd = -1;
	ret.dirs_return.dir_request_desc_ptr = 1;
	ret.dirs_return.dir_request_desc_count = 0;

	error = door_sys_return_bound(td, &ret, &fast_result);
	if (error != 0)
		return (error);
	if (__predict_true(fast_result != 0)) {
		td->td_retval[0] = (register_t)fast_result;
		return (0);
	}

	bzero(&out, sizeof(out));
	out.dsfro_call_id = ret.dirs_return.dir_call_id;
	out.dsfro_request_size = ret.dirs_return.dir_request_size;
	out.dsfro_request_desc_count = ret.dirs_return.dir_request_desc_count;
	out.dsfro_flags = ret.dirs_return.dir_flags | DOOR_RETURN_F_CRED_LAZY;
	if ((ret.dirs_return.dir_flags & DOOR_RETURN_F_SHM) != 0) {
		out.dsfro_shm = ret.dirs_shm;
		out.dsfro_shm_ptr = ret.dirs_shm_ptr;
	}
	return (door_sys_copyout(td, &out, (void *)(uintptr_t)out_ptr, sizeof(out)));
}

static int
door_sys_revoke(struct thread *td, long fd)
{
	struct door *door;
	struct file *fp;
	int decoded, error, stop_prev;

	error = door_sys_decode_fd(fd, &decoded);
	if (error != 0)
		return (error);
	error = door_sys_enter(td, decoded, &door_admin_rights, false,
	    SIGDEFERSTOP_SILENT, &fp, &door, &stop_prev);
	if (error != 0)
		return (error);
	error = door_revoke_owned(door, td->td_proc);
	door_sys_leave(td, fp, stop_prev);
	return (error);
}

static int
door_sys_bind(struct thread *td, long fd)
{
	struct door *door;
	struct file *fp;
	int decoded, error, stop_prev;

	error = door_sys_decode_fd(fd, &decoded);
	if (error != 0)
		return (error);
	error = door_sys_enter(td, decoded, &door_service_rights, false,
	    SIGDEFERSTOP_SILENT, &fp, &door, &stop_prev);
	if (error != 0)
		return (error);
	error = door_server_bind(door, td);
	door_sys_leave(td, fp, stop_prev);
	return (error);
}

static int
door_sys_info(struct thread *td, long fd, unsigned long uptr)
{
	struct door_ioc_info arg;
	struct door *door;
	struct file *fp;
	int decoded, error, stop_prev;

	if (uptr == 0)
		return (EINVAL);
	error = door_sys_decode_fd(fd, &decoded);
	if (error != 0)
		return (error);
	error = door_sys_enter(td, decoded, &door_info_rights, true,
	    SIGDEFERSTOP_SILENT, &fp, &door, &stop_prev);
	if (error == 0) {
		error = door_info(door, &arg, td);
		door_sys_leave(td, fp, stop_prev);
	}
	if (error == 0)
		error = door_sys_copyout(td, &arg, (void *)(uintptr_t)uptr, sizeof(arg));
	return (error);
}

static int
door_sys_param(struct thread *td, long fd, unsigned long uptr, bool set)
{
	struct door_ioc_param arg;
	struct door *door;
	struct file *fp;
	int decoded, error, stop_prev;

	if (uptr == 0)
		return (EINVAL);
	error = door_sys_decode_fd(fd, &decoded);
	if (error != 0)
		return (error);
	error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
	if (error != 0)
		return (error);
	error = door_sys_enter(td, decoded,
	    set ? &door_admin_rights : &door_info_rights, !set,
	    SIGDEFERSTOP_SILENT, &fp, &door, &stop_prev);
	if (error == 0) {
		error = set ? door_setparam(door, &arg, td)
			    : door_getparam(door, &arg);
		door_sys_leave(td, fp, stop_prev);
	}
	if (error == 0 && !set)
		error = door_sys_copyout(td, &arg, (void *)(uintptr_t)uptr, sizeof(arg));
	return (error);
}

static int
door_sys_cancel(struct thread *td, long fd, unsigned long uptr)
{
	struct door_ioc_cancel arg;
	struct door *door;
	struct file *fp;
	int decoded, error, stop_prev;

	if (uptr == 0)
		return (EINVAL);
	error = door_sys_decode_fd(fd, &decoded);
	if (error != 0)
		return (error);
	error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
	if (error == 0)
		error = door_sys_enter(td, decoded, &door_call_rights, false,
		    SIGDEFERSTOP_SILENT, &fp, &door, &stop_prev);
	if (error == 0) {
		error = door_cancel(door, &arg, td);
		door_sys_leave(td, fp, stop_prev);
	}
	return (error);
}

static int
door_sys_cred(struct thread *td, unsigned long uptr)
{
	struct door_ioc_cred arg;
	int error;

	if (uptr == 0)
		return (EINVAL);
	error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
	if (error == 0)
		error = door_server_cred_bound(td, &arg);
	if (error == 0)
		error = door_sys_copyout(td, &arg, (void *)(uintptr_t)uptr, sizeof(arg));
	return (error);
}

static int
door_sys_shm_create(struct thread *td, long fd, unsigned long uptr)
{
	struct door_ioc_shm_create arg;
	struct door *door;
	struct file *fp;
	int decoded, error, stop_prev;

	if (uptr == 0)
		return (EINVAL);
	error = door_sys_decode_fd(fd, &decoded);
	if (error != 0)
		return (error);
	error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
	if (error == 0)
		error = door_sys_enter(td, decoded, &door_shm_rights, false,
		    SIGDEFERSTOP_SILENT, &fp, &door, &stop_prev);
	if (error == 0) {
		error = door_shm_create(door, &arg, td);
		door_sys_leave(td, fp, stop_prev);
	}
	if (error == 0)
		error = door_sys_copyout(td, &arg, (void *)(uintptr_t)uptr, sizeof(arg));
	return (error);
}

static int
door_sys_shm_attach(struct thread *td, long fd, unsigned long uptr)
{
	struct door_ioc_shm_attach arg;
	struct door *door;
	struct file *fp;
	int decoded, error, stop_prev;

	if (uptr == 0)
		return (EINVAL);
	error = door_sys_decode_fd(fd, &decoded);
	if (error != 0)
		return (error);
	error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
	if (error == 0)
		error = door_sys_enter(td, decoded, &door_shm_rights, false,
		    SIGDEFERSTOP_SILENT, &fp, &door, &stop_prev);
	if (error == 0) {
		error = door_shm_attach(door, &arg, td);
		door_sys_leave(td, fp, stop_prev);
	}
	if (error == 0)
		error = door_sys_copyout(td, &arg, (void *)(uintptr_t)uptr, sizeof(arg));
	return (error);
}

static int
door_sys_shm_next(struct thread *td, long fd, unsigned long uptr)
{
	struct door_ioc_shm_next arg;
	struct door *door;
	struct file *fp;
	int decoded, error, stop_prev;

	if (uptr == 0)
		return (EINVAL);
	error = door_sys_decode_fd(fd, &decoded);
	if (error != 0)
		return (error);
	error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
	if (error == 0)
		error = door_sys_enter(td, decoded, &door_shm_rights, false,
		    SIGDEFERSTOP_SILENT, &fp, &door, &stop_prev);
	if (error == 0) {
		error = door_shm_next(door, &arg, td);
		door_sys_leave(td, fp, stop_prev);
	}
	if (error == 0)
		error = door_sys_copyout(td, &arg, (void *)(uintptr_t)uptr, sizeof(arg));
	return (error);
}

static int
door_sys_shm_destroy(struct thread *td, long fd, unsigned long uptr)
{
	struct door_ioc_shm_destroy arg;
	struct door *door;
	struct file *fp;
	int decoded, error, stop_prev;

	if (uptr == 0)
		return (EINVAL);
	error = door_sys_decode_fd(fd, &decoded);
	if (error != 0)
		return (error);
	error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
	if (error == 0)
		error = door_sys_enter(td, decoded, &door_shm_rights, false,
		    SIGDEFERSTOP_SILENT, &fp, &door, &stop_prev);
	if (error == 0) {
		error = door_shm_destroy_handle(door, &arg, td);
		door_sys_leave(td, fp, stop_prev);
	}
	return (error);
}

static int
door_sys_call_shm(struct thread *td, long fd, unsigned long uptr)
{
	struct door_ioc_call_shm arg;
	struct door *door;
	struct file *fp;
	int decoded, error, stop_prev;

	if (uptr == 0)
		return (EINVAL);
	error = door_sys_decode_fd(fd, &decoded);
	if (error != 0)
		return (error);
	error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
	if (error == 0)
		error = door_sys_check_call(td, &arg.dics_call);
	if (error == 0)
		error = door_sys_enter(td, decoded, &door_call_shm_rights, false,
		    SIGDEFERSTOP_SILENT, &fp, &door, &stop_prev);
	if (error == 0) {
		error = door_call_shm(door, &arg, td);
		door_sys_leave(td, fp, stop_prev);
	}
	if (error == 0) {
		error = door_sys_copyout(td, &arg, (void *)(uintptr_t)uptr, sizeof(arg));
		if (error != 0 &&
		    (arg.dics_call.dic_flags & DOOR_CALL_F_AUTO_MAP) != 0)
			(void)kern_munmap(td,
			    (vm_offset_t)arg.dics_call.dic_reply_ptr,
			    round_page((vm_size_t)arg.dics_call.dic_reply_size));
	}
	return (error);
}

static int
door_sys_oneway(struct thread *td, long value, unsigned long data,
    unsigned long size)
{
	struct door *door;
	struct file *fp;
	int error, fd;

	if (size > SIZE_MAX || (size != 0 && data == 0))
		return (EINVAL);
	error = door_sys_range(td, data, size);
	if (error != 0)
		return (error);
	error = door_sys_decode_fd(value, &fd);
	if (error != 0)
		return (error);
	error = door_file_get_ref(td, fd, &door_call_rights, &fp, &door);
	if (error != 0)
		return (error);
	error = door_oneway_submit(door, td, data, (size_t)size);
	fdrop(fp, td);
	return (error);
}

static int
door_sys_async_call(struct thread *td, long value, unsigned long uptr,
    bool with_descriptors)
{
	struct door_ioc_async_call_desc extended;
	struct door_ioc_async_call arg;
	uint64_t desc_ptr;
	uint32_t count;
	struct door *door, *target;
	struct file *fp, *target_fp;
	int error, fd, stop_prev;

	if (uptr == 0) {
		return (EINVAL);
	}
	error = door_sys_decode_fd(value, &fd);
	if (error != 0) {
		return (error);
	}
	desc_ptr = 0;
	count = 0;
	if (with_descriptors) {
		error = door_sys_copyin(td, (void *)(uintptr_t)uptr,
		    &extended, sizeof(extended));
		if (error != 0)
			return (error);
		if (extended.diacd_reserved != 0)
			return (EINVAL);
		arg = extended.diacd_call;
		desc_ptr = extended.diacd_desc_ptr;
		count = extended.diacd_count;
	} else
		error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
	if (error != 0) {
		return (error);
	}
	if (arg.diac_version != DOOR_ABI_VERSION ||
	    (arg.diac_flags & ~DOOR_ASYNC_F_MASK) != 0 ||
	    arg.diac_reserved != 0 || arg.diac_call_id == 0) {
		return (EINVAL);
	}

	if (count > DOOR_ASYNC_DESC_MAX)
		return (E2BIG);
	if (count != 0 && desc_ptr == 0)
		return (EINVAL);
	error = door_sys_range(td, desc_ptr,
	    (uint64_t)count * sizeof(struct door_kdesc));
	if (error != 0)
		return (error);
	error = door_sys_range(td, arg.diac_request_ptr, arg.diac_request_size);
	if (error != 0)
		return (error);
	error = door_sys_enter(td, fd, &door_call_rights, false,
	    SIGDEFERSTOP_NOP, &fp, &door, &stop_prev);

	if (error != 0) {
		return (error);
	}
	error = door_file_get_ref(td, arg.diac_completion_fd,
	    &door_service_rights, &target_fp, &target);

	if (error == 0) {
		/* An untrusted caller cannot redirect replies to another process. */
		if (!door_is_owner(target, td->td_proc))
			error = EPERM;

		if (error == 0) {
			error = door_async_call(door, target, &arg, td, desc_ptr, count);
		}

		fdrop(target_fp, td);
	}
	door_sys_leave(td, fp, stop_prev);

	return (error);
}

static int
door_sys_async_call_ool_consumev(struct thread *td, long value, unsigned long uptr)
{
    struct door_ioc_async_call_oolv arg;
    struct door_ool_batch batch;
    const struct door_ioc_async_call *base = &arg.diacov_message.diacd_call;
    struct door *door, *target;
    struct file *fp, *target_fp;
    int error, fd, stop_prev;

    if (uptr == 0)
        return (EINVAL);
    error = door_sys_decode_fd(value, &fd);
    if (error != 0)
        return (error);
    error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
    if (error != 0)
        return (error);
    if (base->diac_version != DOOR_ABI_VERSION ||
        (base->diac_flags & ~DOOR_ASYNC_F_MASK) != 0 || base->diac_reserved != 0 ||
        base->diac_call_id == 0 || arg.diacov_message.diacd_reserved != 0 ||
        arg.diacov_reserved != 0 || (arg.diacov_count != 0 && arg.diacov_ranges == 0))
        return (EINVAL);
    if (arg.diacov_count > DOOR_OOL_CONSUMEV_MAX ||
        arg.diacov_message.diacd_count > DOOR_ASYNC_DESC_MAX - arg.diacov_count)
        return (E2BIG);
    if (base->diac_request_size > DOOR_FORWARD_DATA_MAX)
        return (EMSGSIZE);
    error = door_sys_range(td, base->diac_request_ptr, base->diac_request_size);
    if (error == 0)
        error = door_sys_range(td, arg.diacov_message.diacd_desc_ptr,
            (uint64_t)arg.diacov_message.diacd_count * sizeof(struct door_kdesc));
    batch.count = arg.diacov_count;
    if (error == 0)
        error = door_sys_range(td, arg.diacov_ranges,
            (uint64_t)batch.count * sizeof(batch.ranges[0]));
    if (error == 0 && batch.count != 0)
        error = door_sys_copyin(td, (void *)(uintptr_t)arg.diacov_ranges,
            batch.ranges, batch.count * sizeof(batch.ranges[0]));
    for (uint32_t i = 0; error == 0 && i < batch.count; i++)
        error = door_sys_range(td, batch.ranges[i].dor_address, batch.ranges[i].dor_size);
    if (error != 0)
        return (error);
    error = door_sys_enter(td, fd, &door_call_rights, false,
        SIGDEFERSTOP_SILENT, &fp, &door, &stop_prev);
    if (error != 0)
        return (error);
    error = door_file_get_ref(td, base->diac_completion_fd, &door_service_rights,
        &target_fp, &target);
    if (error == 0) {
        if (!door_is_owner(target, td->td_proc))
            error = EPERM;
        else
            error = door_async_call_ool_consumev(door, target, &arg, &batch, td);
        fdrop(target_fp, td);
    }
    door_sys_leave(td, fp, stop_prev);
    if (error == 0)
        td->td_retval[0] = 0;
    return (error);
}

static int
door_sys_async_call_ool_consume(struct thread *td, long value, unsigned long uptr)
{
	struct door_ioc_async_call_ool arg;
	const struct door_ioc_async_call *base = &arg.diaco_message.diacd_call;
	struct door *door, *target;
	struct file *fp, *target_fp;
	int error, fd, stop_prev;

	if (uptr == 0)
		return (EINVAL);
	error = door_sys_decode_fd(value, &fd);
	if (error != 0)
		return (error);
	error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
	if (error != 0)
		return (error);
	if (base->diac_version != DOOR_ABI_VERSION ||
	    (base->diac_flags & ~DOOR_ASYNC_F_MASK) != 0 || base->diac_reserved != 0 ||
	    base->diac_call_id == 0 || arg.diaco_message.diacd_reserved != 0)
		return (EINVAL);
	if (arg.diaco_message.diacd_count >= DOOR_ASYNC_DESC_MAX)
		return (E2BIG);
	if (base->diac_request_size > DOOR_FORWARD_DATA_MAX || arg.diaco_size > DOOR_OOL_DATA_MAX)
		return (EMSGSIZE);
	error = door_sys_range(td, base->diac_request_ptr, base->diac_request_size);
	if (error == 0)
		error = door_sys_range(td, arg.diaco_message.diacd_desc_ptr,
		    (uint64_t)arg.diaco_message.diacd_count * sizeof(struct door_kdesc));
	if (error == 0)
		error = door_sys_range(td, arg.diaco_source, arg.diaco_size);
	if (error != 0)
		return (error);
	error = door_sys_enter(td, fd, &door_call_rights, false,
	    SIGDEFERSTOP_SILENT, &fp, &door, &stop_prev);
	if (error != 0)
		return (error);
	error = door_file_get_ref(td, base->diac_completion_fd, &door_service_rights,
	    &target_fp, &target);
	if (error == 0) {
		if (!door_is_owner(target, td->td_proc))
			error = EPERM;
		else
			error = door_async_call_ool_consume(door, target, &arg, td);
		fdrop(target_fp, td);
	}
	door_sys_leave(td, fp, stop_prev);
	if (error == 0)
		td->td_retval[0] = 0;
	return (error);
}

static int
door_sys_async_call_cap_array(struct thread *td, long value, unsigned long uptr)
{
	struct door_ioc_async_call_cap_array arg;
	const struct door_ioc_async_call *base = &arg.diaca_call;
	struct door *door, *target;
	struct file *fp, *target_fp;
	int error, fd, stop_prev;

	if (uptr == 0)
		return (EINVAL);
	error = door_sys_decode_fd(value, &fd);
	if (error != 0)
		return (error);
	error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
	if (error != 0)
		return (error);
	if (base->diac_version != DOOR_ABI_VERSION ||
	    (base->diac_flags & ~DOOR_ASYNC_F_MASK) != 0 || base->diac_reserved != 0 ||
	    base->diac_call_id == 0 || arg.diaca_reserved != 0 ||
        (arg.diaca_count == 0) != (arg.diaca_entries == 0))
		return (EINVAL);
	if (arg.diaca_count > DOOR_CAP_ARRAY_MAX)
		return (E2BIG);
	if (base->diac_request_size > DOOR_FORWARD_DATA_MAX)
		return (EMSGSIZE);
	error = door_sys_range(td, base->diac_request_ptr, base->diac_request_size);
	if (error == 0)
		error = door_sys_range(td, arg.diaca_entries,
		    (uint64_t)arg.diaca_count * sizeof(struct door_cap_array_entry));
	if (error != 0)
		return (error);
	error = door_sys_enter(td, fd, &door_call_rights, false,
	    SIGDEFERSTOP_SILENT, &fp, &door, &stop_prev);
	if (error != 0)
		return (error);
	error = door_file_get_ref(td, base->diac_completion_fd, &door_service_rights,
	    &target_fp, &target);
	if (error == 0) {
		if (!door_is_owner(target, td->td_proc))
			error = EPERM;
		else
			error = door_async_call_cap_array(door, target, &arg, td);
		fdrop(target_fp, td);
	}
	door_sys_leave(td, fp, stop_prev);
	if (error == 0)
		td->td_retval[0] = 0;
	return (error);
}

static int
door_sys_async_recv_desc(struct thread *td, long value, unsigned long uptr)
{
	struct door_ioc_async_recv_desc arg;
	struct door *door, *target;
	struct file *fp, *target_fp;
	uint32_t count;
	int error, fd, stop_prev;

	error = door_sys_decode_fd(value, &fd);
	if (error != 0)
		return (error);
	error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
	if (error != 0)
		return (error);
	if (arg.diard_version != DOOR_ABI_VERSION || arg.diard_reserved != 0 ||
	    arg.diard_call_id == 0 || arg.diard_capacity == 0 ||
	    arg.diard_capacity > DOOR_MAX_DESC || arg.diard_desc_ptr == 0)
		return (EINVAL);
	error = door_sys_range(td, arg.diard_desc_ptr,
	    (uint64_t)arg.diard_capacity * sizeof(struct door_kdesc));
	if (error != 0)
		return (error);
	/* A published descriptor transfer must finish or roll back atomically. */
	error = door_sys_enter(td, fd, &door_call_rights, false,
	    SIGDEFERSTOP_SILENT, &fp, &door, &stop_prev);
	if (error != 0)
		return (error);
	error = door_file_get_ref(td, arg.diard_completion_fd,
	    &door_service_rights, &target_fp, &target);
	if (error == 0) {
		if (!door_is_owner(target, td->td_proc))
			error = EPERM;
		else
			error = door_async_recv_desc(door, target, &arg, td, &count);
		fdrop(target_fp, td);
	}
	if (error == 0)
		td->td_retval[0] = count;
	door_sys_leave(td, fp, stop_prev);
	return (error);
}

static int
door_sys_async_cancel(struct thread *td, long value, long completion_fd,
    uint64_t id)
{
	struct door *door, *target;
	struct file *fp, *target_fp;
	int error, fd, target_fd, stop_prev;

	if (id == 0)
		return (EINVAL);
	error = door_sys_decode_fd(value, &fd);
	if (error != 0)
		return (error);
	error = door_sys_decode_fd(completion_fd, &target_fd);
	if (error != 0)
		return (error);
	error = door_sys_enter(td, fd, &door_call_rights, false,
	    SIGDEFERSTOP_SILENT, &fp, &door, &stop_prev);
	if (error != 0)
		return (error);
	error = door_file_get_ref(td, target_fd, &door_service_rights,
	    &target_fp, &target);
	if (error == 0) {
		if (!door_is_owner(target, td->td_proc))
			error = EPERM;
		else
			error = door_async_cancel(door, target, (uint64_t)id);
		fdrop(target_fp, td);
	}
	door_sys_leave(td, fp, stop_prev);
	return (error);
}
static int
door_sys_async_cancel_full(struct thread *td, long value, unsigned long uptr)
{
    struct door_ioc_async_cancel arg;
    int error;

    if (uptr == 0)
        return (EINVAL);
    error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
    if (error != 0)
        return (error);
    if (arg.diacc_version != DOOR_ABI_VERSION || arg.diacc_flags != 0 ||
        arg.diacc_reserved != 0 || arg.diacc_call_id == 0)
        return (EINVAL);
    return (door_sys_async_cancel(td, value, arg.diacc_completion_fd,
        arg.diacc_call_id));
}

static int
door_sys_shm_pair(struct thread *td, long value, unsigned long uptr,
    unsigned int op)
{
    struct door_ioc_shm_pair arg;
    struct door *door;
    struct file *fp;
    int error, fd, stop_prev;

    error = door_sys_decode_fd(value, &fd);
    if (error != 0)
        return (error);

    error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
    if (error != 0)
        return (error);

    error = door_sys_enter(td, fd, &door_shm_rights, false,
        SIGDEFERSTOP_SILENT, &fp, &door, &stop_prev);
    if (error != 0)
        return (error);

    error = door_shm_pair_op(door, &arg, op, td);
    door_sys_leave(td, fp, stop_prev);
    return (error);
}

static int
door_sys_shm_view(struct thread *td, long value, unsigned long uptr,
    unsigned int op)
{
    struct door_ioc_shm_view arg;
    struct door_ioc_shm_view_segment segments[DOOR_SHM_VIEW_MAX_SEGMENTS];
    struct door *door;
    struct file *fp;
    int error, fd, stop_prev;
    bool attached = false;

    error = door_sys_decode_fd(value, &fd);
    if (error != 0)
        return (error);

    error = door_sys_copyin(td, (void *)(uintptr_t)uptr, &arg, sizeof(arg));
    if (error != 0)
        return (error);

    if (arg.disv_version != DOOR_ABI_VERSION ||
        (arg.disv_flags != 0 && !(op == DOOR_SC_SHM_VIEW_ATTACH &&
        arg.disv_flags == DOOR_SHM_VIEW_RECOVER)))
        return (EINVAL);

    if (op == DOOR_SC_SHM_VIEW_PUBLISH) {
        if (arg.disv_segment_count == 0 ||
            arg.disv_segment_count > DOOR_SHM_VIEW_MAX_SEGMENTS)
            return (EINVAL);

        error = door_sys_range(td, arg.disv_segments_ptr,
            arg.disv_segment_count * sizeof(segments[0]));
        if (error != 0)
            return (error);

        error = door_sys_copyin(td, (void *)(uintptr_t)arg.disv_segments_ptr,
            segments, arg.disv_segment_count * sizeof(segments[0]));
        if (error != 0)
            return (error);
    }

    error = door_sys_enter(td, fd, &door_shm_rights, false,
        SIGDEFERSTOP_SILENT, &fp, &door, &stop_prev);
    if (error != 0)
        return (error);

    error = door_shm_view_op(door, &arg, segments, op, td);
    if (error == 0) {
        attached = op == DOOR_SC_SHM_VIEW_ATTACH;
        error = door_sys_copyout(td, &arg, (void *)(uintptr_t)uptr, sizeof(arg));
        /* Roll back only a committed operation whose output was not delivered. */
        if (error != 0) {
            if (op == DOOR_SC_SHM_VIEW_PUBLISH)
                (void)door_shm_view_op(door, &arg, NULL,
                    DOOR_SC_SHM_VIEW_DESTROY, td);
        }
    }

    if (attached)
        door_shm_view_attach_complete(door, &arg, error == 0);
    door_sys_leave(td, fp, stop_prev);
    return (error);
}

#endif

int kern_door(struct thread *, long, long, long, long, long, long);

int
kern_door(struct thread *td, long op, long arg1, long arg2, long arg3,
    long arg4, long arg5)
{
#ifdef DOORFS
	switch (op) {
    case DOOR_SC_OOL_CONSUMEV:
        return (door_sys_ool_consumev(td, arg1));
    case DOOR_SC_OOL_CREATE:
        return (door_sys_ool_create(td, arg1));
    case DOOR_SC_OOL_INFO:
        return (door_sys_ool_info(td, arg1, arg2));
    case DOOR_SC_SHM_PAIR_WAIT:
    case DOOR_SC_SHM_PAIR_WAKE:
        return (door_sys_shm_pair(td, arg1, arg2, (unsigned int)op));
    case DOOR_SC_SHM_VIEW_PUBLISH:
    case DOOR_SC_SHM_VIEW_ATTACH:
    case DOOR_SC_SHM_VIEW_QUERY:
    case DOOR_SC_SHM_VIEW_RELEASE:
    case DOOR_SC_SHM_VIEW_DESTROY:
        return (door_sys_shm_view(td, arg1, arg2, (unsigned int)op));
	case DOOR_SC_CALL_CAP_ARRAY:
        return (door_sys_call_cap_array(td, arg1, arg2));
	case DOOR_SC_CALL_OOL_CONSUMEV:
		return (door_sys_call_ool_consumev(td, arg1, arg2));
	case DOOR_SC_CALL_OOL_CONSUME:
		return (door_sys_call_ool_consume(td, arg1, arg2));
	case DOOR_SC_CALL:
		return (door_sys_call(td, arg1, arg2));
	case DOOR_SC_RECEIVE_SET_CREATE:
	case DOOR_SC_RECEIVE_SET_CTL:
	case DOOR_SC_RECEIVE_SET_WAIT:
		return (door_sys_persistent_set(td, arg1, arg2, (unsigned)op));
	case DOOR_SC_RECEIVE_SET:
		return (door_sys_receive_set(td, arg1));
	case DOOR_SC_RECEIVE:
		return (door_sys_receive(td, arg1, arg2, false));
    case DOOR_SC_CALLBACK_OFFER:
        return (door_sys_callback_right(td, arg1, false));
    case DOOR_SC_CALLBACK_CLAIM:
        return (door_sys_callback_right(td, arg1, true));
    case DOOR_SC_CALLBACK_CONTROL:
        return (door_sys_callback_control(td, arg1, arg2));
    case DOOR_SC_BACKUP_QUEUE:
        return (door_sys_backup_queue(td, arg1));
    case DOOR_SC_CALLBACK_BACKUP_CREATE:
    case DOOR_SC_CALLBACK_BACKUP_CLAIM:
    case DOOR_SC_RECEIVE_BACKUP_CREATE:
    case DOOR_SC_RECEIVE_BACKUP_CLAIM:
    case DOOR_SC_RECEIVE_BACKUP_QUERY:
        return (door_sys_receive_backup(td, arg1, arg2, op));
	case DOOR_SC_RECEIVE_OFFER:
		return (door_sys_receive_right(td, arg1, false));
	case DOOR_SC_RECEIVE_CLAIM:
		return (door_sys_receive_right(td, arg1, true));
	case DOOR_SC_RECEIVE_DESC:
		return (door_sys_receive(td, arg1, arg2, true));
	case DOOR_SC_REPLY_EXPORT:
		return (door_sys_reply_export(td, arg1));
	case DOOR_SC_NO_SENDERS_SYNC:
		return (door_sys_no_senders_sync(td, arg1, arg2));
	case DOOR_SC_SEND_ONCE_OOL_CONSUMEV:
        return (door_sys_send_once_oolv(td, arg1, arg2));
	case DOOR_SC_SEND_ONCE_OOL_CONSUME:
		return (door_sys_send_once_ool(td, arg1, arg2));
    case DOOR_SC_SEND_ONCE_CREATE:
    case DOOR_SC_SEND_ONCE_SEND:
    case DOOR_SC_SEND_ONCE_INFO:
        return (door_sys_send_once(td, arg1, arg2, op));
	case DOOR_SC_CLIENT_EXPORT:
		return (door_sys_client_export(td, arg1, arg2));
	case DOOR_SC_NO_SENDERS_WATCH:
		return (door_sys_no_senders_watch(td, arg1, arg2));
	case DOOR_SC_SEND_ONCE_CAP_ARRAY:
		return (door_sys_send_once_cap_array(td, arg1, arg2));
	case DOOR_SC_CAP_ARRAY:
		return (door_sys_cap_array(td, arg1, arg2));
	case DOOR_SC_SEND_POSSIBLE:
		return (door_sys_send_possible(td, arg1, arg2));
	case DOOR_SC_SEND_ONCE_WATCH:
		return (door_sys_send_once_watch(td, arg1, arg2));
	case DOOR_SC_ENDPOINT_WATCH:
		return (door_sys_endpoint_watch(td, arg1, arg2));
	case DOOR_SC_REPLY_WATCH:
		return (door_sys_reply_watch(td, arg1, arg2));
	case DOOR_SC_FORWARD_CAP_ARRAY:
        return (door_sys_forward_cap_array(td, arg1));
	case DOOR_SC_RETURN_CAP_ARRAY:
        return (door_sys_return_cap_array(td, arg1));
	case DOOR_SC_RETURN_OOL_CONSUMEV:
		return (door_sys_return_ool_consumev(td, arg1));
	case DOOR_SC_RETURN_OOL_CONSUME:
		return (door_sys_return_ool_consume(td, arg1));
	case DOOR_SC_REPLY_CAP_ARRAY:
        return (door_sys_reply_cap_array(td, arg1, arg2));
	case DOOR_SC_REPLY_OOL_CONSUMEV:
		return (door_sys_reply_ool_consumev(td, arg1, arg2));
	case DOOR_SC_REPLY_OOL_CONSUME:
		return (door_sys_reply_ool_consume(td, arg1, arg2));
	case DOOR_SC_REPLY_SEND_DESC:
		return (door_sys_reply_send_desc(td, arg1, arg2));
	case DOOR_SC_REPLY_SEND:
		return (door_sys_reply_send(td, arg1, arg2));
	case DOOR_SC_FORWARD_OOL_CONSUMEV:
		return (door_sys_forward_ool_consumev(td, arg1));
	case DOOR_SC_FORWARD_OOL_CONSUME:
		return (door_sys_forward_ool_consume(td, arg1));
	case DOOR_SC_FORWARD:
		return (door_sys_forward(td, arg1, false));
	case DOOR_SC_FORWARD_RESOURCES:
		return (door_sys_forward(td, arg1, true));
	case DOOR_SC_RETURN:
		return (door_sys_return(td, arg1));
	case DOOR_SC_FAST_CALL:
		return (door_sys_fast_call(td, arg1, arg2, arg3, arg4, arg5));
	case DOOR_SC_FAST_RETURN:
		return (door_sys_fast_return(td, arg1, arg2, arg3, arg4, arg5));
	case DOOR_SC_EMPTY_CALL:
		return (door_sys_empty_call(td, arg1, arg2, arg3, arg4));
	case DOOR_SC_EMPTY_RETURN:
		return (door_sys_empty_return(td, arg1, arg2, arg3, arg4));
	case DOOR_SC_FAST_CALL_MAPPED:
		return (door_sys_fast_call_mapped(
		    td, arg1, arg2, arg3, arg4, arg5));
	case DOOR_SC_EMPTY_CALL_MAPPED:
		return (door_sys_empty_call_mapped(
		    td, arg1, arg2, arg3, arg4, arg5));
	case DOOR_SC_ONEWAY:
		return (door_sys_oneway(td, arg1, arg2, arg3));
	case DOOR_SC_ASYNC_RECV_DESC:
		return (door_sys_async_recv_desc(td, arg1, arg2));
	case DOOR_SC_ASYNC_CALL_CAP_ARRAY:
        return (door_sys_async_call_cap_array(td, arg1, arg2));
	case DOOR_SC_ASYNC_CALL_OOL_CONSUMEV:
		return (door_sys_async_call_ool_consumev(td, arg1, arg2));
	case DOOR_SC_ASYNC_CALL_OOL_CONSUME:
		return (door_sys_async_call_ool_consume(td, arg1, arg2));
	case DOOR_SC_ASYNC_CALL:
		return (door_sys_async_call(td, arg1, arg2, false));
	case DOOR_SC_ASYNC_CALL_DESC:
		return (door_sys_async_call(td, arg1, arg2, true));
	case DOOR_SC_ASYNC_CANCEL:
		return (door_sys_async_cancel(td, arg1, arg2, (unsigned long)arg3));
	case DOOR_SC_ASYNC_CANCEL_FULL:
		return (door_sys_async_cancel_full(td, arg1, arg2));
	case DOOR_SC_CREATE:
		return (door_sys_create(td, arg1, arg2, arg3));
	case DOOR_SC_REVOKE:
		return (door_sys_revoke(td, arg1));
	case DOOR_SC_INFO:
		return (door_sys_info(td, arg1, arg2));
	case DOOR_SC_CANCEL:
		return (door_sys_cancel(td, arg1, arg2));
	case DOOR_SC_GETPARAM:
		return (door_sys_param(td, arg1, arg2, false));
	case DOOR_SC_SETPARAM:
		return (door_sys_param(td, arg1, arg2, true));
	case DOOR_SC_BIND:
		return (door_sys_bind(td, arg1));
	case DOOR_SC_UNBIND:
		return (door_server_unbind_bound(td));
	case DOOR_SC_WORKER_EXIT:
		return (door_server_worker_exit_bound(td));
	case DOOR_SC_CRED:
		return (door_sys_cred(td, arg1));
	case DOOR_SC_SHM_CREATE:
		return (door_sys_shm_create(td, arg1, arg2));
	case DOOR_SC_SHM_NEXT:
        return (door_sys_shm_next(td, arg1, arg2));
	case DOOR_SC_SHM_ATTACH:
		return (door_sys_shm_attach(td, arg1, arg2));
	case DOOR_SC_CALL_SHM:
		return (door_sys_call_shm(td, arg1, arg2));
	case DOOR_SC_SHM_DESTROY:
		return (door_sys_shm_destroy(td, arg1, arg2));
	default:
		return (EINVAL);
	}
#else
	(void)td;
	(void)op;
	(void)arg1;
	(void)arg2;
	(void)arg3;
	(void)arg4;
	(void)arg5;
	return (ENOSYS);
#endif
}

int
sys_door(struct thread *td, struct door_args *uap)
{
	return (kern_door(td, uap->op, uap->arg1, uap->arg2, uap->arg3,
	    uap->arg4, uap->arg5));
}

#ifdef COMPAT_FREEBSD32
/* Generated from the native long operands by freebsd32/syscalls.conf. */
int
freebsd32_door(struct thread *td, struct freebsd32_door_args *uap)
{
#ifdef DOORFS
    struct door_compat_args args;
    uint32_t words[5];
    int error;

    /* __syscall() observes both i386 result registers, including for int ops. */
    td->td_retval[0] = 0;
    td->td_retval[1] = 0;
    words[0] = (uint32_t)uap->arg1;
    words[1] = (uint32_t)uap->arg2;
    words[2] = (uint32_t)uap->arg3;
    words[3] = (uint32_t)uap->arg4;
    words[4] = (uint32_t)uap->arg5;
    error = door_compat_decode((uint32_t)uap->op, words, &args);
    if (error != 0)
        return (error);
    return (kern_door(td, args.op, (long)args.arg[0], (long)args.arg[1],
        (long)args.arg[2], (long)args.arg[3], (long)args.arg[4]));
#else
    (void)td;
    (void)uap;
    return (ENOSYS);
#endif
}
#endif
