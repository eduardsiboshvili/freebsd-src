/*-
 * Copyright (c) 2026 Eduard Siboshvili
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include "opt_doorfs.h"
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/capsicum.h>
#include <sys/fcntl.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/lock.h>
#include <sys/kernel.h>
#include <sys/mutex.h>
#include <sys/queue.h>
#include <sys/rwlock.h>
#include <sys/proc.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/stdint.h>
#include <sys/user.h>
#include <vm/vm.h>
#include <vm/vm_param.h>
#include <vm/vm_object.h>
#include <vm/vm_page.h>
#include <vm/pmap.h>
#include <vm/vm_map.h>
#include <vm/vm_extern.h>
#include <vm/vm_kern.h>
#include <vm/swap_pager.h>
#include <machine/atomic.h>
#include <sys/door_impl.h>

/* File identity is the capability; neither seals nor caller metadata confer it.
 * COPY objects are privately filled here; COW objects are protected before
 * publication. Once published, both exact length and contents are immutable. */
static volatile u_int door_ool_files;

bool
door_ool_busy(void)
{
	return (atomic_load_acq_int(&door_ool_files) != 0);
}

struct door_ool_object {
	vm_object_t object;
	LIST_ENTRY(door_ool_object) frozen_link;
	bool registered;
	vm_size_t size;
	vm_size_t rounded;
	vm_ooffset_t offset; /* COW may retain a subrange of a larger object. */
};

/* A live native capability proves immutability only for its captured range.
 * No VM object lock is ever taken while holding this registry mutex. Removing
 * a record precedes dropping its object reference, so pointer reuse cannot
 * authenticate an unrelated object. Mappings alone need no DoorFS callbacks. */
#define DOOR_OOL_FROZEN_BUCKETS 64
static LIST_HEAD(door_ool_frozen_head, door_ool_object)
	door_ool_frozen[DOOR_OOL_FROZEN_BUCKETS];
static struct mtx door_ool_frozen_lock;
MTX_SYSINIT(door_ool_frozen_lock, &door_ool_frozen_lock, "door OOL frozen", MTX_DEF);

static unsigned
door_ool_frozen_bucket(vm_object_t object)
{
	return (((uintptr_t)object >> 6) & (DOOR_OOL_FROZEN_BUCKETS - 1));
}

static void
door_ool_frozen_register(struct door_ool_object *ool)
{
	if (ool->object == NULL)
		return;
	mtx_lock(&door_ool_frozen_lock);
	LIST_INSERT_HEAD(&door_ool_frozen[door_ool_frozen_bucket(ool->object)],
	    ool, frozen_link);
	ool->registered = true;
	mtx_unlock(&door_ool_frozen_lock);
}

static void
door_ool_frozen_remove(struct door_ool_object *ool)
{
	mtx_lock(&door_ool_frozen_lock);
	if (ool->registered) {
		LIST_REMOVE(ool, frozen_link);
		ool->registered = false;
	}
	mtx_unlock(&door_ool_frozen_lock);
}

static bool
door_ool_frozen_range(vm_object_t object, vm_ooffset_t offset, vm_size_t size)
{
	struct door_ool_object *ool;
	bool frozen = false;

	mtx_lock(&door_ool_frozen_lock);
	LIST_FOREACH(ool, &door_ool_frozen[door_ool_frozen_bucket(object)], frozen_link) {
		if (ool->object == object && offset >= ool->offset &&
		    (uint64_t)(offset - ool->offset) <= ool->rounded &&
		    size <= ool->rounded - (uint64_t)(offset - ool->offset)) {
			frozen = true;
			break;
		}
	}
	mtx_unlock(&door_ool_frozen_lock);
	return (frozen);
}

static int
door_ool_close(struct file *fp, struct thread *td __unused)
{
	struct door_ool_object *ool = fp->f_data;

	fp->f_data = NULL;
	door_ool_frozen_remove(ool);
	if (ool->object != NULL)
		vm_object_deallocate(ool->object);
	free(ool, M_DOORFS);
	atomic_subtract_int(&door_ool_files, 1);
	return (0);
}

static int
door_ool_stat(struct file *fp, struct stat *sb, struct ucred *cred __unused)
{
	struct door_ool_object *ool = fp->f_data;

	bzero(sb, sizeof(*sb));
	sb->st_mode = S_IFCHR | 0400;
	sb->st_uid = fp->f_cred->cr_uid;
	sb->st_gid = fp->f_cred->cr_gid;
	sb->st_size = ool->size;
	sb->st_blksize = PAGE_SIZE;
	return (0);
}

static int
door_ool_kinfo(struct file *fp __unused, struct kinfo_file *kif,
	struct filedesc *fdp __unused)
{
	kif->kf_type = KF_TYPE_DOOR;
	strlcpy(kif->kf_path, "door-ool:[immutable]", sizeof(kif->kf_path));
	return (0);
}

static int
door_ool_mmap(struct file *fp, vm_map_t map, vm_offset_t *addr,
	vm_size_t size, vm_prot_t prot, vm_prot_t cap_maxprot, int flags,
	vm_ooffset_t offset, struct thread *td)
{
	struct door_ool_object *ool = fp->f_data;
	vm_prot_t maxprot;
	bool private_write;
	int error;

	/* Only an explicitly writable PRIVATE map may get RW max protection.
	 * vm_mmap_object turns MAP_PRIVATE into MAP_COPY_ON_WRITE; snapshot
	 * backing is never exposed through a shared writable alias. Existing
	 * READ-only mappings keep READ maxprot, including MAP_PRIVATE ones. */
	if ((flags & (MAP_PRIVATE | MAP_SHARED)) != MAP_PRIVATE &&
	    (flags & (MAP_PRIVATE | MAP_SHARED)) != MAP_SHARED)
		return (EINVAL);
	private_write = (flags & MAP_PRIVATE) != 0 &&
	    (prot & VM_PROT_WRITE) != 0;
	maxprot = private_write ? VM_PROT_READ | VM_PROT_WRITE : VM_PROT_READ;
	if ((prot & ~maxprot) != 0 || (prot & cap_maxprot) != prot ||
	    (private_write && (maxprot & cap_maxprot) != maxprot))
		return (EACCES);
	if (offset < 0 || (offset & PAGE_MASK) != 0 || size == 0 ||
	    (size & PAGE_MASK) != 0 || (uint64_t)offset >= ool->rounded ||
	    size > ool->rounded - (vm_size_t)offset)
		return (EINVAL);
	vm_object_reference(ool->object);
	error = vm_mmap_object(map, addr, size, prot,
	    maxprot & cap_maxprot, flags, ool->object,
	    ool->offset + offset, FALSE, td);
	if (error != 0)
		vm_object_deallocate(ool->object);
	return (error);
}

static const struct fileops door_ool_fileops = {
	.fo_read = invfo_rdwr,
	.fo_write = invfo_rdwr,
	.fo_truncate = invfo_truncate,
	.fo_ioctl = invfo_ioctl,
	.fo_poll = invfo_poll,
	.fo_kqfilter = invfo_kqfilter,
	.fo_stat = door_ool_stat,
	.fo_close = door_ool_close,
	.fo_chmod = invfo_chmod,
	.fo_chown = invfo_chown,
	.fo_sendfile = invfo_sendfile,
	.fo_fill_kinfo = door_ool_kinfo,
	.fo_mmap = door_ool_mmap,
	.fo_flags = DFLAG_PASSABLE,
};

/* Bound transient KVA and wired pages independently of the snapshot size.
 * VM owns the swap reservation until the last file OR mapping reference dies.
 * The source must be stable during this copy, as for ordinary IPC copyin. */
static int
door_ool_capture(struct door_ool_object *ool, uint64_t source)
{
	vm_offset_t address;
	vm_size_t offset, chunk, bytes;
	int error;

	for (offset = 0; offset < ool->rounded; offset += chunk) {
		chunk = MIN(ool->rounded - offset, 16 * PAGE_SIZE);
		address = vm_map_min(kernel_map);
		vm_object_reference(ool->object);
		error = vm_map_find(kernel_map, ool->object, offset, &address,
		    chunk, 0, VMFS_ANY_SPACE, VM_PROT_READ | VM_PROT_WRITE,
		    VM_PROT_READ | VM_PROT_WRITE, 0);
		if (error != KERN_SUCCESS) {
			vm_object_deallocate(ool->object);
			return (ENOMEM);
		}
		error = vm_map_wire(kernel_map, address, address + chunk,
		    VM_MAP_WIRE_SYSTEM | VM_MAP_WIRE_NOHOLES);
		if (error == KERN_SUCCESS) {
			bytes = MIN(chunk, ool->size - offset);
			error = copyin((const void *)(uintptr_t)(source + offset),
			    (void *)address, bytes);
			/* Explicitly clear page padding before publishing any alias. */
			if (error == 0 && bytes < chunk)
				bzero((void *)(address + bytes), chunk - bytes);
			(void)vm_map_unwire(kernel_map, address, address + chunk,
			    VM_MAP_WIRE_SYSTEM);
		} else
			error = ENOMEM;
		(void)vm_map_remove(kernel_map, address, address + chunk);
		if (error != 0)
			return (error);
	}
	return (0);
}

/* Bound both traversal cost and retention through anonymous shadow chains.
 * Unknown writable aliases remain ineligible. A frozen range may be shared;
 * otherwise every layer above the frozen range must have one reference only.
 * Traverse below frozen anchors too, to enforce whole-chain resource bounds. */
#define DOOR_OOL_COW_MAX_DEPTH 16
#define DOOR_OOL_COW_MAX_RETAINED (2ULL * DOOR_OOL_DATA_MAX)
struct door_ool_cow_chain {
	vm_object_t objects[DOOR_OOL_COW_MAX_DEPTH];
	vm_ooffset_t offsets[DOOR_OOL_COW_MAX_DEPTH];
	bool frozen[DOOR_OOL_COW_MAX_DEPTH];
	unsigned count;
};

static void
door_ool_cow_chain_unlock(struct door_ool_cow_chain *chain)
{
	while (chain->count != 0)
		VM_OBJECT_WUNLOCK(chain->objects[--chain->count]);
}

static bool
door_ool_cow_chain_lock(vm_object_t object, vm_ooffset_t offset,
	vm_size_t size, struct door_ool_cow_chain *chain)
{
	uint64_t retained = 0;
	bool frozen = false;
	unsigned i;

	chain->count = 0;
	while (object != NULL) {
		if (chain->count == DOOR_OOL_COW_MAX_DEPTH)
			goto fail;
		for (i = 0; i < chain->count; i++)
			if (chain->objects[i] == object)
				goto fail;
		/* Never wait while nesting VM object locks. A concurrent collapse,
		 * fault or pageout makes this probe fall back instead of inverting
		 * a VM lock order. The source map stays exclusively locked. */
		if (!VM_OBJECT_TRYWLOCK(object))
			goto fail;
		i = chain->count++;
		chain->objects[i] = object;
		chain->offsets[i] = offset;
		if ((object->flags & (OBJ_ANON | OBJ_UNMANAGED | OBJ_DEAD)) != OBJ_ANON ||
		    object->cred == NULL || object->size > atop(DOOR_OOL_DATA_MAX) ||
		    offset < 0 || (offset & PAGE_MASK) != 0 ||
		    (uint64_t)offset > ptoa(object->size) ||
		    size > ptoa(object->size) - (uint64_t)offset)
			goto fail;
		retained += ptoa(object->size);
		if (retained > DOOR_OOL_COW_MAX_RETAINED)
			goto fail;
		if (!frozen)
			frozen = door_ool_frozen_range(object, offset, size);
		chain->frozen[i] = frozen;
		if (!frozen && object->ref_count != 1)
			goto fail;
		if (object->backing_object == NULL)
			break;
		if (object->backing_object_offset < 0 ||
		    (uint64_t)object->backing_object_offset > INT64_MAX - (uint64_t)offset)
			goto fail;
		offset += object->backing_object_offset;
		object = object->backing_object;
	}
	return (true);
fail:
	door_ool_cow_chain_unlock(chain);
	return (false);
}

/* No entry clipping. The entire source entry is protected and charged for its
 * future VM shadow. Repeat the chain proof after write-PTE shootdown, and freeze
 * resident content in every previously mutable layer before retaining the top. */
static int
door_ool_capture_cow_locked(struct thread *td, struct door_ool_object *ool,
	uint64_t source, bool consume)
{
	vm_map_t map;
	vm_map_entry_t entry;
	vm_object_t object;
	struct door_ool_cow_chain chain;
	vm_page_t page;
	vm_ooffset_t offset;
	vm_size_t charge;
	vm_pindex_t index, end;
	bool reserved;
	unsigned layer;
	int error;

	if (ool->size == 0 || (source & PAGE_MASK) != 0 ||
	    (ool->size & PAGE_MASK) != 0)
		return (ENOTSUP);
	map = &td->td_proc->p_vmspace->vm_map;
	reserved = false;
	error = ENOTSUP;
	/* Caller holds the map write lock throughout capture and commit. */
	if (map->busy || !vm_map_lookup_entry(map, (vm_offset_t)source, &entry) ||
	    source + ool->size > entry->end || entry->wired_count != 0 ||
	    entry->end - entry->start > DOOR_OOL_DATA_MAX ||
	    entry->inheritance == VM_INHERIT_SHARE ||
	    (entry->protection & VM_PROT_READ) == 0 ||
	    (entry->eflags & (MAP_ENTRY_IS_SUB_MAP | MAP_ENTRY_IN_TRANSITION |
	    MAP_ENTRY_NOFAULT | MAP_ENTRY_GUARD | MAP_ENTRY_WRITECNT |
	    MAP_ENTRY_SPLIT_BOUNDARY_MASK)) != 0)
		goto unlock_map;
	object = entry->object.vm_object;
	if (object == NULL)
		goto unlock_map;
	if (entry->offset < 0 || (uint64_t)entry->offset >
	    INT64_MAX - (source - entry->start))
		goto unlock_map;
	offset = entry->offset + (vm_offset_t)source - entry->start;
	charge = entry->end - entry->start;
	if (!door_ool_cow_chain_lock(object, offset, ool->size, &chain))
		goto unlock_map;
	door_ool_cow_chain_unlock(&chain);
	/* Do not take PROC_LOCK (RACCT) beneath the VM object lock. */
	if (entry->cred == NULL) {
		if (!swap_reserve_by_cred(charge, td->td_ucred)) {
			error = ENOMEM;
			goto unlock_map;
		}
		reserved = true;
	}
	/* Complete the write-PTE shootdown BEFORE checking page pins. A write
	 * quick-hold that won the pmap lock is then visible in wire_count;
	 * subsequent write holds must fault and wait for our map lock. */
	pmap_protect(vm_map_pmap(map), entry->start, entry->end,
	    entry->protection & ~VM_PROT_WRITE);
	if (!door_ool_cow_chain_lock(object, offset, ool->size, &chain))
		goto release_charge;
	for (layer = 0; layer < chain.count; layer++) {
		if (chain.frozen[layer])
			continue;
		end = atop(chain.offsets[layer] + ool->size);
		for (index = atop(chain.offsets[layer]); index < end; index++) {
			page = vm_page_lookup(chain.objects[layer], index);
			if (page == NULL)
				continue;
			if (!vm_page_tryxbusy(page))
				goto unlock_object;
			if (vm_page_wired(page) || !vm_page_all_valid(page)) {
				vm_page_xunbusy(page);
				goto unlock_object;
			}
			/* Preserve nonzero pages previously cleaned by MADV_FREE. */
			vm_page_dirty(page);
			vm_page_xunbusy(page);
		}
	}
	vm_object_reference_locked(object);
	/* In particular, MADV_FREE must never discard snapshot contents. */
	for (layer = 0; layer < chain.count; layer++)
		vm_object_clear_flag(chain.objects[layer], OBJ_ONEMAPPING);
	entry->eflags |= MAP_ENTRY_COW | MAP_ENTRY_NEEDS_COPY;
	if (reserved) {
		entry->cred = crhold(td->td_ucred);
		reserved = false; /* VM entry/future shadow owns this reservation. */
	}
	ool->object = object;
	ool->offset = offset;
	error = 0;
unlock_object:
	door_ool_cow_chain_unlock(&chain);
	if (error == 0 && consume) {
		/* One readable, unwired, non-transition entry without split-boundary
		 * constraints was validated under this same map lock. vm_map_delete
		 * cannot wait/relookup an unrelated replacement in this case. It can
		 * clip only the selected page-aligned range; any clip failure happens
		 * before that single entry is removed. The snapshot pins its object. */
		if (vm_map_delete(map, (vm_offset_t)source,
			(vm_offset_t)source + ool->size) != 0)
			error = EINVAL;
	}
release_charge:
	if (reserved)
		swap_release_by_cred(charge, td->td_ucred);
unlock_map:
	return (error);
}

static int
door_ool_capture_cow_impl(struct thread *td, struct door_ool_object *ool,
    uint64_t source, bool consume)
{
    vm_map_t map = &td->td_proc->p_vmspace->vm_map;
    int error;

    vm_map_lock(map);
    error = door_ool_capture_cow_locked(td, ool, source, consume);
    vm_map_unlock(map);
    return (error);
}

static int
door_ool_capture_cow(struct thread *td, struct door_ool_object *ool, uint64_t source)
{
	return (door_ool_capture_cow_impl(td, ool, source, false));
}

static int
door_ool_validate_create(struct thread *td, const struct door_ioc_ool_create *arg)
{
	bool consume = (arg->dioc_flags & DOOR_OOL_CREATE_CONSUME) != 0;
	if (arg->dioc_version != DOOR_ABI_VERSION ||
	    (arg->dioc_flags & ~(DOOR_OOL_CREATE_REQUIRE_COW |
	    DOOR_OOL_CREATE_FORCE_COPY | DOOR_OOL_CREATE_CONSUME)) != 0 ||
		(arg->dioc_flags & (DOOR_OOL_CREATE_REQUIRE_COW | DOOR_OOL_CREATE_FORCE_COPY)) ==
		(DOOR_OOL_CREATE_REQUIRE_COW | DOOR_OOL_CREATE_FORCE_COPY) ||
		(consume && (arg->dioc_flags & DOOR_OOL_CREATE_FORCE_COPY) != 0))
		return (EINVAL);
	if (arg->dioc_size > DOOR_OOL_DATA_MAX)
		return (EMSGSIZE);
	if ((arg->dioc_size != 0 && arg->dioc_data_ptr == 0) ||
	    arg->dioc_data_ptr > UINTPTR_MAX - arg->dioc_size)
		return (EINVAL);
	if (consume && arg->dioc_size != 0 &&
		((arg->dioc_data_ptr & PAGE_MASK) != 0 || (arg->dioc_size & PAGE_MASK) != 0))
		return (EINVAL);
	if (consume && __predict_false((td->td_proc->p_flag & P_PPWAIT) != 0)) {
		bool child;
		PROC_LOCK(td->td_proc);
		child = (td->td_proc->p_flag & P_PPWAIT) != 0;
		PROC_UNLOCK(td->td_proc);
		if (child)
			return (EBUSY);
	}
	return (0);
}

int
door_ool_create_fd(struct thread *td, const struct door_ioc_ool_create *arg,
	int *result)
{
	struct door_ool_object *ool;
	struct file *fp;
	vm_size_t rounded;
	bool consume, reserved_fd = false;
	int fd, error;

	error = door_ool_validate_create(td, arg);
	if (error != 0)
		return (error);
	consume = (arg->dioc_flags & DOOR_OOL_CREATE_CONSUME) != 0;
	atomic_add_int(&door_ool_files, 1);
	error = falloc_noinstall(td, &fp);
	if (error != 0) {
		atomic_subtract_int(&door_ool_files, 1);
		return (error);
	}
	ool = malloc(sizeof(*ool), M_DOORFS, M_WAITOK | M_ZERO);
	ool->size = arg->dioc_size;
	ool->rounded = rounded = round_page(ool->size);
	if (consume) {
		/* Reserve an FD while the file still has badfileops. There must be no
		 * fallible installation or user copy after the source mapping is gone. */
		error = finstall(td, fp, &fd, O_CLOEXEC, NULL);
		if (error != 0)
			goto fail;
		reserved_fd = true;
		if (rounded != 0) {
			error = door_ool_capture_cow_impl(td, ool, arg->dioc_data_ptr, true);
			if (error != 0)
				goto fail;
		}
	} else if ((arg->dioc_flags & DOOR_OOL_CREATE_FORCE_COPY) == 0) {
		error = door_ool_capture_cow(td, ool, arg->dioc_data_ptr);
		if (error != 0 && (error != ENOTSUP ||
		    (arg->dioc_flags & DOOR_OOL_CREATE_REQUIRE_COW) != 0))
			goto fail;
	}
	if (rounded != 0 && ool->object == NULL) {
		if (!swap_reserve_by_cred(rounded, td->td_ucred)) {
			error = ENOMEM;
			goto fail;
		}
		/* FreeBSD 16 CURRENT (post d160447129fe): size is also charge. */
		ool->object = vm_object_allocate_anon(atop(rounded), NULL,
		    crhold(td->td_ucred));
		/* An FD and independent shared mappings own this object. It must
		 * never participate in single-mapping anonymous split optimizations. */
		VM_OBJECT_WLOCK(ool->object);
		vm_object_clear_flag(ool->object, OBJ_ONEMAPPING);
		VM_OBJECT_WUNLOCK(ool->object);
		error = door_ool_capture(ool, arg->dioc_data_ptr);
		if (error != 0)
			goto fail;
	}
	door_ool_frozen_register(ool);
	finit(fp, FREAD, DTYPE_DOOR, ool, &door_ool_fileops);
	error = reserved_fd ? 0 : finstall(td, fp, &fd, O_CLOEXEC, NULL);
	fdrop(fp, td); /* failure closes object; success leaves descriptor ref */
	if (error == 0)
		*result = fd;
	return (error);
fail:
	if (reserved_fd)
		fdclose(td, fp, fd);
	if (ool->object != NULL)
		vm_object_deallocate(ool->object);
	free(ool, M_DOORFS);
	fdrop(fp, td); /* not initialized; no object belongs to this file */
	atomic_subtract_int(&door_ool_files, 1);
	return (error);
}

/* Sender-side file table need not have a free slot: the accepted message owns
 * this private file reference directly. All failures precede source removal. */
int
door_ool_consume_file(struct thread *td, uint64_t source, uint64_t size,
	struct file **result)
{
	struct door_ioc_ool_create arg = { .dioc_version = DOOR_ABI_VERSION,
		.dioc_flags = DOOR_OOL_CREATE_CONSUME,
		.dioc_data_ptr = source, .dioc_size = size };
	struct door_ool_object *ool;
	struct file *fp;
	int error;

	error = door_ool_validate_create(td, &arg);
	if (error != 0)
		return (error);
	atomic_add_int(&door_ool_files, 1);
	error = falloc_noinstall(td, &fp);
	if (error != 0) {
		atomic_subtract_int(&door_ool_files, 1);
		return (error);
	}
	ool = malloc(sizeof(*ool), M_DOORFS, M_WAITOK | M_ZERO);
	ool->size = size;
	ool->rounded = round_page(ool->size);
	finit(fp, FREAD, DTYPE_DOOR, ool, &door_ool_fileops);
	if (size != 0) {
		error = door_ool_capture_cow_impl(td, ool, source, true);
		if (error != 0) {
			fdrop(fp, td);
			return (error);
		}
	}
	door_ool_frozen_register(ool);
	*result = fp;
	return (0);
}

/* All fallible preparation precedes the first delete. Each nonempty source
 * must be one entire entry; no clip, map-lock drop or system-wire wait is
 * possible in the delete phase. Limit total bytes as well as entry count. */
static int
door_ool_consumev_impl(struct thread *td, const struct door_ool_range *ranges,
    uint32_t count, uint64_t output, struct file **result)
{
    struct door_ool_object *objects[DOOR_OOL_CONSUMEV_MAX] = {0};
    struct file *files[DOOR_OOL_CONSUMEV_MAX] = {0};
    int descriptors[DOOR_OOL_CONSUMEV_MAX];
    vm_map_t map = &td->td_proc->p_vmspace->vm_map;
    vm_map_entry_t entry;
    uint64_t total = 0, output_size = result == NULL ? (uint64_t)count * sizeof(int32_t) : 0;
    int error = 0;

    if (count > DOOR_OOL_CONSUMEV_MAX)
        return (E2BIG);
    if (result == NULL && ((count != 0 && output == 0) || output > UINTPTR_MAX - output_size))
        return (EINVAL);
    if (__predict_false((td->td_proc->p_flag & P_PPWAIT) != 0)) {
        bool child;
        PROC_LOCK(td->td_proc);
        child = (td->td_proc->p_flag & P_PPWAIT) != 0;
        PROC_UNLOCK(td->td_proc);
        if (child)
            return (EBUSY);
    }
    for (uint32_t i = 0; i < count; i++) {
        struct door_ioc_ool_create arg = { .dioc_version = DOOR_ABI_VERSION,
            .dioc_flags = DOOR_OOL_CREATE_CONSUME,
            .dioc_data_ptr = ranges[i].dor_address, .dioc_size = ranges[i].dor_size };
        error = door_ool_validate_create(td, &arg);
        if (error != 0)
            return (error);
        if (ranges[i].dor_size > DOOR_OOL_DATA_MAX - total)
            return (EMSGSIZE);
        total += ranges[i].dor_size;
        if (ranges[i].dor_size == 0)
            continue;
        if (output_size != 0 && output < ranges[i].dor_address + ranges[i].dor_size &&
            ranges[i].dor_address < output + output_size)
            return (EINVAL);
        for (uint32_t j = 0; j < i; j++)
            if (ranges[j].dor_size != 0 &&
                ranges[i].dor_address < ranges[j].dor_address + ranges[j].dor_size &&
                ranges[j].dor_address < ranges[i].dor_address + ranges[i].dor_size)
                return (EINVAL);
    }
    for (uint32_t i = 0; i < count; i++)
        descriptors[i] = -1;
    for (uint32_t i = 0; i < count; i++) {
        /* Inert file reservations cannot leak a partially captured OOL. */
        atomic_add_int(&door_ool_files, 1);
        error = falloc_noinstall(td, &files[i]);
        if (error != 0) {
            atomic_subtract_int(&door_ool_files, 1);
            goto fail;
        }
        objects[i] = malloc(sizeof(*objects[i]), M_DOORFS, M_WAITOK | M_ZERO);
        objects[i]->size = ranges[i].dor_size;
        objects[i]->rounded = ranges[i].dor_size;
        if (result == NULL) {
            error = finstall(td, files[i], &descriptors[i], O_CLOEXEC, NULL);
            if (error != 0)
                goto fail;
        }
    }
    /* Output may fault or be read-only; no VM source has been changed yet.
     * Values on failure are provisional and must be ignored by the caller. */
    if (count != 0 && result == NULL) {
        error = copyout(descriptors, (void *)(uintptr_t)output, output_size);
        if (error != 0)
            goto fail;
    }
    if (count == 0)
        return (0);
    vm_map_lock(map);
    if (map->busy) {
        error = ENOTSUP;
        goto unlock;
    }
    for (uint32_t i = 0; i < count; i++) {
        if (ranges[i].dor_size == 0)
            continue;
        if (!vm_map_lookup_entry(map, (vm_offset_t)ranges[i].dor_address, &entry) ||
            entry->start != ranges[i].dor_address ||
            entry->end != ranges[i].dor_address + ranges[i].dor_size) {
            error = ENOTSUP;
            goto unlock;
        }
    }
    for (uint32_t i = 0; i < count; i++) {
        if (ranges[i].dor_size == 0)
            continue;
        error = door_ool_capture_cow_locked(td, objects[i], ranges[i].dor_address, false);
        if (error != 0)
            goto unlock;
        door_ool_frozen_register(objects[i]);
    }
    /* Commit. All sources were frozen under this same uninterrupted lock.
     * Full-entry deletes of unwired non-transition entries cannot fail.
     * An unexpected failure is a VM invariant violation, never a partial
     * successful consume reported as an ordinary application error. */
    for (uint32_t i = 0; i < count; i++) {
        if (ranges[i].dor_size == 0)
            continue;
        error = vm_map_delete(map, (vm_offset_t)ranges[i].dor_address,
            (vm_offset_t)(ranges[i].dor_address + ranges[i].dor_size));
        if (__predict_false(error != 0))
            panic("door OOL consumev: validated full-entry delete failed: %d", error);
    }
    vm_map_unlock(map);
    for (uint32_t i = 0; i < count; i++) {
        finit(files[i], FREAD, DTYPE_DOOR, objects[i], &door_ool_fileops);
        if (result == NULL)
            fdrop(files[i], td);
        else
            result[i] = files[i]; /* Transfer local reference to message. */
    }
    return (0);
unlock:
    vm_map_unlock(map);
fail:
    for (uint32_t i = 0; i < count; i++) {
        if (files[i] == NULL)
            continue;
        if (descriptors[i] >= 0)
            fdclose(td, files[i], descriptors[i]);
        if (objects[i] != NULL) {
            door_ool_frozen_remove(objects[i]);
            if (objects[i]->object != NULL)
                vm_object_deallocate(objects[i]->object);
            free(objects[i], M_DOORFS);
        }
        atomic_subtract_int(&door_ool_files, 1);
        fdrop(files[i], td);
    }
    return (error);
}

int
door_ool_consumev_fd(struct thread *td, const struct door_ool_range *ranges,
    uint32_t count, uint64_t output)
{
    return (door_ool_consumev_impl(td, ranges, count, output, NULL));
}

int
door_ool_consumev_files(struct thread *td, const struct door_ool_range *ranges,
    uint32_t count, struct file **result)
{
    if (count != 0 && result == NULL)
        return (EINVAL);
    return (door_ool_consumev_impl(td, ranges, count, 0, result));
}

bool
door_ool_is_file(const struct file *fp)
{
	return (fp->f_ops == &door_ool_fileops);
}

int
door_ool_receive_map(struct thread *td, struct file *fp,
    const struct filecaps *caps, struct door_receive_ool *result)
{
    struct door_ool_object *ool;
    vm_offset_t address;
    int error;

    if (!door_ool_is_file(fp))
        return (EINVAL);
    if (!cap_rights_is_set(&caps->fc_rights, CAP_MMAP_R))
        return (ENOTCAPABLE);
    ool = fp->f_data;
    result->dro_flags = DOOR_RECEIVE_OOL_IMMUTABLE;
    result->dro_size = ool->size;
    result->dro_length = ool->rounded;
    result->dro_address = 0;
    if (ool->rounded == 0)
        return (0);
    address = 0;
    error = door_ool_mmap(fp, &td->td_proc->p_vmspace->vm_map,
        &address, ool->rounded, VM_PROT_READ, VM_PROT_READ,
        MAP_SHARED, 0, td);
    if (error == 0)
        result->dro_address = address;
    return (error);
}

void
door_ool_receive_unmap(struct thread *td, const struct door_receive_ool *map)
{
    if (map->dro_length != 0)
        (void)vm_map_remove(&td->td_proc->p_vmspace->vm_map,
            (vm_offset_t)map->dro_address,
            (vm_offset_t)(map->dro_address + map->dro_length));
}

int
door_ool_info_fd(struct thread *td, int fd, struct door_ioc_ool_info *arg)
{
	static const cap_rights_t rights = CAP_RIGHTS_INITIALIZER(CAP_FSTAT);
	struct door_ool_object *ool;
	struct file *fp;
	int error;

	if (arg->dioi_version != DOOR_ABI_VERSION || arg->dioi_flags != 0 ||
	    arg->dioi_size != 0)
		return (EINVAL);
	error = fget(td, fd, &rights, &fp);
	if (error != 0)
		return (error);
	if (!door_ool_is_file(fp))
		error = EINVAL;
	else {
		ool = fp->f_data;
		arg->dioi_flags = DOOR_OOL_F_IMMUTABLE;
		arg->dioi_size = ool->size;
	}
	fdrop(fp, td);
	return (error);
}
