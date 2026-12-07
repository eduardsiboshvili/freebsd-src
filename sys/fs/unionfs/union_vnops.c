/*-
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Copyright (c) 1992, 1993, 1994, 1995 Jan-Simon Pendry.
 * Copyright (c) 1992, 1993, 1994, 1995
 *      The Regents of the University of California.
 * Copyright (c) 2005, 2006, 2012 Masanori Ozawa <ozawa@ongs.co.jp>, ONGS Inc.
 * Copyright (c) 2006, 2012 Daichi Goto <daichi@freebsd.org>
 * All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * Jan-Simon Pendry.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/conf.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mount.h>
#include <sys/mutex.h>
#include <sys/namei.h>
#include <sys/sysctl.h>
#include <sys/vnode.h>
#include <sys/kdb.h>
#include <sys/fcntl.h>
#include <sys/stat.h>
#include <sys/dirent.h>
#include <sys/proc.h>
#include <sys/poll.h>
#include <sys/bio.h>
#include <sys/buf.h>

#include <fs/unionfs/union.h>

#include <machine/atomic.h>

#include <vm/vm.h>
#include <vm/vm_extern.h>
#include <vm/vm_object.h>
#include <vm/vnode_pager.h>

#if 0
#define UNIONFS_INTERNAL_DEBUG(msg, args...)    printf(msg, ## args)
#define UNIONFS_IDBG_RENAME
#else
#define UNIONFS_INTERNAL_DEBUG(msg, args...)
#endif

#define KASSERT_UNIONFS_VNODE(vp) \
	VNASSERT(((vp)->v_op == &unionfs_vnodeops), vp, \
	    ("%s: non-unionfs vnode", __func__))

static bool
unionfs_lookup_isroot(struct componentname *cnp, struct vnode *dvp)
{
	struct nameidata *ndp;

	if (dvp == NULL)
		return (false);
	if ((dvp->v_vflag & VV_ROOT) != 0)
		return (true);
	ndp = vfs_lookup_nameidata(cnp);
	if (ndp == NULL)
		return (false);
	return (vfs_lookup_isroot(ndp, dvp));
}


/*
 * The generic namecache lookup locks a positive hit while its parent is
 * locked.  Always use unionfs_nodeget() so backing-name revalidation and
 * the nonblocking child acquisition follow the same path.  Resolve the backing
 * names and use the unionfs vnode cache instead.  Continue populating the
 * namecache for reverse lookups, including getcwd and fullpath consumers.
 */
static int
unionfs_lookup_vop(struct vop_lookup_args *ap)
{
	struct vnode *dvp;
	struct componentname *cnp;
	int error;

	*ap->a_vpp = NULL;
	dvp = ap->a_dvp;
	cnp = ap->a_cnp;
	if (dvp->v_type != VDIR)
		return (ENOTDIR);
	if ((cnp->cn_flags & ISLASTCN) != 0 &&
	    (dvp->v_mount->mnt_flag & MNT_RDONLY) != 0 &&
	    (cnp->cn_nameiop == DELETE || cnp->cn_nameiop == RENAME))
		return (EROFS);
	error = vn_dir_check_exec(dvp, cnp);
	if (error != 0)
		return (error);
	return (VOP_CACHEDLOOKUP(dvp, ap->a_vpp, cnp));
}

/* Publish the authoritative backing lookup, including recycled aliases. */
static void
unionfs_cache_enter(struct vnode *dvp, struct vnode *vp,
    struct componentname *cnp)
{
	ASSERT_VOP_ELOCKED(dvp, __func__);
	VNASSERT((VTOUNIONFS(dvp)->un_flag & UNIONFS_LOOKUP_IN_PROGRESS) != 0,
	    dvp, ("%s: lookup publication not serialized", __func__));
	/*
	 * An old alias may be doomed before its reverse entry is purged,
	 * or a backing name may have been replaced.  Only this serialized
	 * lookup publishes unionfs entries for the name.  Replace the old
	 * entry after resolving the backing name; never reuse it as a hit.
	 */
	cache_enter_time_flags(dvp, vp, cnp, NULL, NULL, VFS_CACHE_DROPOLD);
}

static int
unionfs_lookup(struct vop_cachedlookup_args *ap)
{
	struct unionfs_node *unp;
	struct vnode *dvp, *udvp, *ldvp, *uvp, *lvp, *vp, *parent;
	struct componentname *cnp, lcn;
	struct vattr va;
	int error, uerror, lerror, mode, parent_mode, leaf_mode;
	bool whiteout, same;
	uint64_t generation;

	dvp = ap->a_dvp;
	cnp = ap->a_cnp;
	*ap->a_vpp = NULL;
	if (dvp->v_type != VDIR)
		return (ENOTDIR);
	if ((cnp->cn_flags & ISLASTCN) != 0 &&
	    (dvp->v_mount->mnt_flag & MNT_RDONLY) != 0 &&
	    cnp->cn_nameiop != LOOKUP)
		return (EROFS);
	if (cnp->cn_namelen == 1 && cnp->cn_nameptr[0] == '.') {
		vref(dvp);
		*ap->a_vpp = dvp;
		return (0);
	}
	unp = VTOUNIONFS(dvp);
	if ((cnp->cn_flags & ISDOTDOT) != 0) {
		if (cnp->cn_nameiop != LOOKUP && unp->un_uppervp == NULL)
			return (EROFS);
		if (unionfs_lookup_isroot(cnp, unp->un_uppervp) ||
		    unionfs_lookup_isroot(cnp, unp->un_lowervp))
			return (ENOENT);
		if (unp->un_dvp == NULL)
			return (ENOENT);
		parent = unp->un_dvp;
		vref(parent);
		mode = VOP_ISLOCKED(dvp);
		parent_mode = cnp->cn_lkflags & LK_TYPE_MASK;
		VOP_UNLOCK(dvp);
		if (parent_mode != 0)
			vn_lock_pair(parent, false, parent_mode, dvp, false, mode);
		else
			vn_lock(dvp, mode | LK_RETRY);
		if (VN_IS_DOOMED(parent) || VN_IS_DOOMED(dvp)) {
			if (parent_mode != 0)
				VOP_UNLOCK(parent);
			vrele_defer(parent);
			return (ENOENT);
		}
		*ap->a_vpp = parent;
		return (0);
	}
	error = unionfs_set_in_progress_flag(dvp, UNIONFS_LOOKUP_IN_PROGRESS);
	if (error != 0)
		return (error);
	unp = VTOUNIONFS(dvp);
	udvp = unp->un_uppervp;
	ldvp = unp->un_lowervp;
	generation = unp->un_generation;
	uvp = lvp = vp = NULL;
	uerror = lerror = ENOENT;
	whiteout = false;

	if (ldvp != NULL && (cnp->cn_flags & DOWHITEOUT) == 0) {
		lcn = *cnp;
		lcn.cn_nameiop = LOOKUP;
		lcn.cn_lkflags = LK_EXCLUSIVE;
		unionfs_forward_vop_start(dvp, ldvp, &mode);
		lerror = VOP_LOOKUP(ldvp, &lvp, &lcn);
		same = lvp == ldvp;
		if (lvp != NULL && !same)
			VOP_UNLOCK(lvp);
		unionfs_forward_vop_finish(dvp, ldvp, mode);
		if (same) {
			vrele_defer(lvp);
			lvp = NULL;
			vref(dvp);
			*ap->a_vpp = dvp;
			error = 0;
			goto out;
		}
	}
	if (udvp != NULL) {
		leaf_mode = cnp->cn_lkflags;
		cnp->cn_lkflags = LK_EXCLUSIVE;
		unionfs_forward_vop_start(dvp, udvp, &mode);
		uerror = VOP_LOOKUP(udvp, &uvp, cnp);
		same = uvp == udvp;
		if (uvp != NULL && !same)
			VOP_UNLOCK(uvp);
		if ((uerror == ENOENT || uerror == EJUSTRETURN) &&
		    (cnp->cn_flags & ISWHITEOUT) != 0)
			whiteout = true;
		else if (VOP_GETATTR(udvp, &va, cnp->cn_cred) == 0 &&
		    (va.va_flags & OPAQUE) != 0)
			whiteout = true;
		unionfs_forward_vop_finish(dvp, udvp, mode);
		cnp->cn_lkflags = leaf_mode;
		if (same) {
			vrele_defer(uvp);
			uvp = NULL;
			vref(dvp);
			*ap->a_vpp = dvp;
			error = 0;
			goto out;
		}
	}
	if (VN_IS_DOOMED(dvp)) {
		error = ENOENT;
		goto out;
	}
	unp = VTOUNIONFS(dvp);
	if (unp->un_uppervp != udvp || unp->un_lowervp != ldvp ||
	    unp->un_generation != generation) {
		error = ERELOOKUP;
		goto out;
	}
	if (whiteout && lvp != NULL) {
		vrele_defer(lvp);
		lvp = NULL;
	}
	if (uvp == NULL && lvp == NULL) {
		error = udvp != NULL ? uerror : lerror;
		goto out;
	}
	if (uvp != NULL && lvp != NULL && uvp->v_type != lvp->v_type) {
		vrele_defer(lvp);
		lvp = NULL;
	}
	if (uvp == NULL && lvp != NULL && lvp->v_type == VDIR &&
	    udvp != NULL && (dvp->v_mount->mnt_flag & MNT_RDONLY) == 0) {
		error = unionfs_nodeget(dvp->v_mount, NULL, lvp, dvp, &vp,
		    cnp, true);
		if (error != 0)
			goto out;
		if ((cnp->cn_lkflags & LK_TYPE_MASK) != LK_EXCLUSIVE) {
			if ((cnp->cn_lkflags & LK_TYPE_MASK) != 0)
				VOP_UNLOCK(vp);
			vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
		}
		error = unionfs_mkshadowdir(dvp, vp, cnp, curthread);
		if (error == EEXIST)
			error = ERELOOKUP;
		if (error == 0 && (cnp->cn_lkflags & LK_SHARED) != 0)
			vn_lock(vp, LK_DOWNGRADE);
		else if (error == 0 && (cnp->cn_lkflags & LK_TYPE_MASK) == 0)
			VOP_UNLOCK(vp);
		if (error != 0) {
			vput(vp);
			vp = NULL;
			goto out;
		}
	} else {
		error = unionfs_nodeget(dvp->v_mount, uvp, lvp, dvp, &vp,
		    cnp, true);
		if (error != 0)
			goto out;
	}
	if (VN_IS_DOOMED(dvp) || VN_IS_DOOMED(vp)) {
		if ((cnp->cn_lkflags & LK_TYPE_MASK) != 0)
			VOP_UNLOCK(vp);
		vrele_defer(vp);
		error = ENOENT;
		goto out;
	}
	*ap->a_vpp = vp;
	error = 0;
	if ((cnp->cn_flags & MAKEENTRY) != 0)
		unionfs_cache_enter(dvp, vp, cnp);
out:
	if (uvp != NULL)
		vrele_defer(uvp);
	if (lvp != NULL)
		vrele_defer(lvp);
	if (error == ENOENT && (cnp->cn_flags & MAKEENTRY) != 0 &&
	    !VN_IS_DOOMED(dvp))
		unionfs_cache_enter(dvp, NULL, cnp);
	unionfs_clear_in_progress_flag(dvp, UNIONFS_LOOKUP_IN_PROGRESS);
	return (error);
}

static int
unionfs_create(struct vop_create_args *ap)
{
	struct unionfs_upper_op op;
	struct vnode *vp;
	int error;

	*ap->a_vpp = NULL;
	error = unionfs_upper_start(ap->a_dvp, NULL, ap->a_cnp, CREATE, &op);
	if (error != 0)
		return (error);
	vp = NULL;
	error = VOP_CREATE(op.parent, &vp, &op.cn, ap->a_vap);
	if (vp != NULL)
		VOP_UNLOCK(vp);
	unionfs_upper_finish(&op);
	if (error == 0 && VN_IS_DOOMED(ap->a_dvp))
		error = ENOENT;
	if (error == 0)
		error = unionfs_nodeget(ap->a_dvp->v_mount, vp, NULL,
		    ap->a_dvp, ap->a_vpp, ap->a_cnp, false);
	if (vp != NULL)
		vrele_defer(vp);
	return (error);
}

static int
unionfs_whiteout(struct vop_whiteout_args *ap)
{
	struct unionfs_upper_op op;
	struct vnode *udvp;
	int error;

	if (ap->a_flags == LOOKUP) {
		udvp = VTOUNIONFS(ap->a_dvp)->un_uppervp;
		if (udvp == NULL)
			return (EOPNOTSUPP);
		return (UNIONFS_FORWARD(ap->a_dvp, udvp,
		    VOP_WHITEOUT(udvp, ap->a_cnp, LOOKUP)));
	}
	if (ap->a_flags != CREATE && ap->a_flags != DELETE)
		return (EINVAL);
	error = unionfs_upper_start(ap->a_dvp, NULL, ap->a_cnp,
	    ap->a_flags, &op);
	if (error != 0)
		return (error);
	if (ap->a_flags == DELETE && (op.cn.cn_flags & ISWHITEOUT) == 0)
		error = ERELOOKUP;
	else
		error = VOP_WHITEOUT(op.parent, &op.cn, ap->a_flags);
	unionfs_upper_finish(&op);
	return (error);
}

static int
unionfs_mknod(struct vop_mknod_args *ap)
{
	struct unionfs_upper_op op;
	struct vnode *vp;
	int error;

	*ap->a_vpp = NULL;
	error = unionfs_upper_start(ap->a_dvp, NULL, ap->a_cnp, CREATE, &op);
	if (error != 0)
		return (error);
	vp = NULL;
	error = VOP_MKNOD(op.parent, &vp, &op.cn, ap->a_vap);
	if (vp != NULL)
		VOP_UNLOCK(vp);
	unionfs_upper_finish(&op);
	if (error == 0 && VN_IS_DOOMED(ap->a_dvp))
		error = ENOENT;
	if (error == 0)
		error = unionfs_nodeget(ap->a_dvp->v_mount, vp, NULL,
		    ap->a_dvp, ap->a_vpp, ap->a_cnp, false);
	if (vp != NULL)
		vrele_defer(vp);
	return (error);
}

enum unionfs_lkupgrade {
	UNIONFS_LKUPGRADE_SUCCESS, /* lock successfully upgraded */
	UNIONFS_LKUPGRADE_ALREADY, /* lock already held exclusive */
	UNIONFS_LKUPGRADE_DOOMED   /* lock was upgraded, but vnode reclaimed */
};

static inline enum unionfs_lkupgrade
unionfs_upgrade_lock(struct vnode *vp)
{
	ASSERT_VOP_LOCKED(vp, __func__);

	if (VOP_ISLOCKED(vp) == LK_EXCLUSIVE)
		return (UNIONFS_LKUPGRADE_ALREADY);

	if (vn_lock(vp, LK_UPGRADE) != 0) {
		vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
		if (VN_IS_DOOMED(vp))
			return (UNIONFS_LKUPGRADE_DOOMED);
	}
	return (UNIONFS_LKUPGRADE_SUCCESS);
}

static inline void
unionfs_downgrade_lock(struct vnode *vp, enum unionfs_lkupgrade status)
{
	if (status != UNIONFS_LKUPGRADE_ALREADY)
		vn_lock(vp, LK_DOWNGRADE | LK_RETRY);
}

/*
 * Temporarily exchange the private unionfs lock for its lower vnode lock.
 * Open/close/readdir serialize their status state and pin reclamation while
 * using this helper.  The returned lower vnode carries an extra reference.
 */
static struct vnode *
unionfs_lock_lvp(struct vnode *vp, int *lkflags)
{
	struct unionfs_node *unp;
	struct vnode *lvp;

	unp = VTOUNIONFS(vp);
	lvp = unp->un_lowervp;
	ASSERT_VOP_LOCKED(vp, __func__);
	vref(lvp);
	*lkflags = unionfs_lock_drop(vp);
	vn_lock(lvp, (*lkflags & LK_TYPE_MASK) | LK_RETRY | LK_CANRECURSE);
	if (VN_IS_DOOMED(lvp)) {
		vput(lvp);
		lvp = NULL;
		unionfs_lock_restore(vp, *lkflags);
	}
	return (lvp);
}

/*
 * Undo unionfs_lock_lvp(), restoring the private unionfs vnode lock.  This function reloads and returns the vnode
 * private data for the unionfs vnode, which will be NULL if the unionfs
 * vnode became doomed while its lock was dropped.  The caller must check
 * for this case.
 */
static struct unionfs_node *
unionfs_unlock_lvp(struct vnode *vp, struct vnode *lvp, int lkflags)
{
	ASSERT_VOP_LOCKED(lvp, __func__);
	ASSERT_VOP_UNLOCKED(vp, __func__);
	vput(lvp);
	unionfs_lock_restore(vp, lkflags);
	return (VTOUNIONFS(vp));
}

static int
unionfs_open_impl(struct vop_open_args *ap)
{
	struct unionfs_node *unp;
	vm_object_t object;
	struct unionfs_node_status *unsp;
	struct vnode   *vp;
	struct vnode   *uvp;
	struct vnode   *lvp;
	struct vnode   *targetvp;
	struct ucred   *cred;
	struct thread  *td;
	int		error;
	int		lkflags;
	enum unionfs_lkupgrade lkstatus;
	bool		lock_lvp, open_lvp;

	UNIONFS_INTERNAL_DEBUG("unionfs_open: enter\n");

	KASSERT_UNIONFS_VNODE(ap->a_vp);

	error = 0;
	vp = ap->a_vp;
	targetvp = NULL;
	cred = ap->a_cred;
	td = ap->a_td;
	open_lvp = lock_lvp = false;

	/*
	 * The executable loader path may call this function with vp locked
	 * shared.  If the vnode is reclaimed while upgrading, we can't safely
	 * use unp or do anything else unionfs- specific.
	 */
	lkstatus = unionfs_upgrade_lock(vp);
	if (lkstatus == UNIONFS_LKUPGRADE_DOOMED) {
		error = ENOENT;
		goto unionfs_open_cleanup;
	}

	unp = VTOUNIONFS(vp);
	uvp = unp->un_uppervp;
	lvp = unp->un_lowervp;
	/* Do not keep a status pointer across an operation that drops vp. */
	unsp = unionfs_find_node_status(unp, td);

	if (unsp != NULL &&
	    (unsp->uns_lower_opencnt > 0 || unsp->uns_upper_opencnt > 0)) {
		/* vnode is already opend. */
		if (unsp->uns_upper_opencnt > 0)
			targetvp = uvp;
		else
			targetvp = lvp;

		if (targetvp == lvp &&
		    (ap->a_mode & FWRITE) && lvp->v_type == VREG)
			targetvp = NULL;
	}
	if (targetvp == NULL) {
		if (uvp == NULL) {
			if ((ap->a_mode & FWRITE) && lvp->v_type == VREG) {
				error = unionfs_copyfile(vp,
				    !(ap->a_mode & O_TRUNC), cred, td);
				unp = VTOUNIONFS(vp);
				if (error != 0)
					goto unionfs_open_abort;
				if (unp == NULL) {
					error = ENOENT;
					goto unionfs_open_abort;
				}
				lvp = unp->un_lowervp;
				targetvp = uvp = unp->un_uppervp;
			} else
				targetvp = lvp;
		} else
			targetvp = uvp;
	}

	unsp = unionfs_find_node_status(unp, td);
	if (targetvp == uvp && uvp->v_type == VDIR && lvp != NULL &&
	    (unsp == NULL || unsp->uns_lower_opencnt <= 0))
		open_lvp = true;
	else if (targetvp == lvp && uvp != NULL)
		lock_lvp = true;

	if (lock_lvp) {
		unp = NULL;
		lvp = unionfs_lock_lvp(vp, &lkflags);
		if (lvp == NULL) {
			error = ENOENT;
			goto unionfs_open_abort;
		}
	} else
		unionfs_forward_vop_start(vp, targetvp, &lkflags);

	error = VOP_OPEN(targetvp, ap->a_mode, cred, td, ap->a_fp);
	object = targetvp->v_object;

	if (lock_lvp) {
		unp = unionfs_unlock_lvp(vp, lvp, lkflags);
		if (unp == NULL && error == 0)
			error = ENOENT;
	} else if (unionfs_forward_vop_finish(vp, targetvp, lkflags))
		error = error ? error : ENOENT;

	if (error != 0)
		goto unionfs_open_abort;

	unp = VTOUNIONFS(vp);
	if (targetvp == uvp) {
		if (open_lvp) {
			unp = NULL;
			lvp = unionfs_lock_lvp(vp, &lkflags);
			if (lvp == NULL) {
				error = ENOENT;
				goto unionfs_open_abort;
			}
			/* open lower for readdir */
			error = VOP_OPEN(lvp, FREAD, cred, td, NULL);
			unp = unionfs_unlock_lvp(vp, lvp, lkflags);
			if (unp == NULL) {
				error = error ? error : ENOENT;
				goto unionfs_open_abort;
			}
			if (error != 0) {
				unionfs_forward_vop_start(vp, uvp, &lkflags);
				VOP_CLOSE(uvp, ap->a_mode, cred, td);
				if (unionfs_forward_vop_finish(vp, uvp, lkflags))
					unp = NULL;
				goto unionfs_open_abort;
			}
			unionfs_get_node_status(unp, td, &unsp);
			unsp->uns_node_flag |= UNS_OPENL_4_READDIR;
			unsp->uns_lower_opencnt++;
		}
		unp = VTOUNIONFS(vp);
		unionfs_get_node_status(unp, td, &unsp);
		unsp->uns_upper_opencnt++;
	} else {
		unp = VTOUNIONFS(vp);
		unionfs_get_node_status(unp, td, &unsp);
		unsp->uns_lower_opencnt++;
		unsp->uns_lower_openmode = ap->a_mode;
	}
	vp->v_object = object;

unionfs_open_abort:

	if (error != 0) {
		/* A wait or forwarded VOP may have reclaimed either object. */
		unp = VTOUNIONFS(vp);
		if (unp != NULL) {
			unsp = unionfs_find_node_status(unp, td);
			if (unsp != NULL)
				unionfs_tryrem_node_status(unp, unsp);
		}
	}

unionfs_open_cleanup:
	unionfs_downgrade_lock(vp, lkstatus);

	UNIONFS_INTERNAL_DEBUG("unionfs_open: leave (%d)\n", error);

	return (error);
}

struct unionfs_open_mount {
	STAILQ_ENTRY(unionfs_open_mount) link;
	struct mount *mp;
};

struct unionfs_open_mounts {
	STAILQ_HEAD(, unionfs_open_mount) uppers;
	struct mount *root;
};

static void
unionfs_open_mounts_release(struct unionfs_open_mounts *mounts)
{
	struct unionfs_open_mount *entry;

	while ((entry = STAILQ_FIRST(&mounts->uppers)) != NULL) {
		STAILQ_REMOVE_HEAD(&mounts->uppers, link);
		vfs_unbusy(entry->mp);
		vfs_rel(entry->mp);
		free(entry, M_UNIONFSNODE);
	}
	vfs_rel(mounts->root);
}

/*
 * Upper VOP_OPEN implementations may publish the backing VM object after
 * we return.  Our forwarding and copy-up paths drop the shared vnode lock,
 * so a use reference on the unionfs vnode alone does not protect those
 * upper vnodes against forced unmount.  Busy the registered upper mounts
 * until the vnode lock has been restored.  Walk every level, since an open
 * may have arrived through several stacking filesystems.
 *
 * Never wait for an unmount while holding the caller's vnode lock.  The
 * pending-list protocol lets us take mount references without nesting
 * mount interlocks, and keeps each upper link alive while we drop the
 * lower mount interlock.  Each distinct upper is busied only once.
 */
static int
unionfs_open_mounts_collect(struct unionfs_open_mounts *mounts,
    struct mount *mp)
{
	struct mount_upper_node *upper;
	struct unionfs_open_mount *entry;
	struct mount *ump;
	int error;

	error = 0;
	MNT_ILOCK(mp);
	mp->mnt_upper_pending++;
	TAILQ_FOREACH(upper, &mp->mnt_uppers, mnt_upper_link) {
		ump = upper->mp;
		MNT_IUNLOCK(mp);
		if (ump == mounts->root)
			goto next;
		STAILQ_FOREACH(entry, &mounts->uppers, link) {
			if (entry->mp == ump)
				break;
		}
		if (entry != NULL)
			goto next;
		entry = malloc(sizeof(*entry), M_UNIONFSNODE, M_WAITOK);
		vfs_ref(ump);
		error = vfs_busy(ump, MBF_NOWAIT);
		if (error != 0) {
			vfs_rel(ump);
			free(entry, M_UNIONFSNODE);
		} else {
			entry->mp = ump;
			STAILQ_INSERT_TAIL(&mounts->uppers, entry, link);
		}
next:
		MNT_ILOCK(mp);
		if (error != 0)
			break;
	}
	mp->mnt_upper_pending--;
	if (mp->mnt_upper_pending == 0 &&
	    (mp->mnt_kern_flag & MNTK_UPPER_WAITER) != 0) {
		mp->mnt_kern_flag &= ~MNTK_UPPER_WAITER;
		wakeup(&mp->mnt_uppers);
	}
	MNT_IUNLOCK(mp);
	return (error);
}

static int
unionfs_open_mounts_acquire(struct vnode *vp,
    struct unionfs_open_mounts *mounts)
{
	struct unionfs_open_mount *entry;
	int error;

	STAILQ_INIT(&mounts->uppers);
	mounts->root = vp->v_mount;
	vfs_ref(mounts->root);
	error = unionfs_open_mounts_collect(mounts, mounts->root);
	if (error == 0) {
		/* Appending during traversal also visits newly found levels. */
		STAILQ_FOREACH(entry, &mounts->uppers, link) {
			error = unionfs_open_mounts_collect(mounts, entry->mp);
			if (error != 0)
				break;
		}
	}
	if (error != 0)
		unionfs_open_mounts_release(mounts);
	return (error);
}

static int
unionfs_open(struct vop_open_args *ap)
{
	struct unionfs_node *unp;
	struct vnode *basevp;
	enum unionfs_lkupgrade upgrade;
	struct vnode *vp;
	struct unionfs_open_mounts mounts;
	bool protect_uppers;
	int error;

	vp = ap->a_vp;
	if (vp->v_type == VFIFO) {
		ASSERT_VOP_ELOCKED(vp, __func__);
		unp = VTOUNIONFS(vp);
		if (unp == NULL)
			return (ENOENT);
		basevp = unp->un_uppervp != NULL ?
		    unp->un_uppervp : unp->un_lowervp;
		/* Native FIFO open drops its lock while waiting for a peer. */
		return (UNIONFS_FORWARD(vp, basevp,
		    VOP_OPEN(basevp, ap->a_mode, ap->a_cred, ap->a_td,
		    ap->a_fp)));
	}
	upgrade = unionfs_upgrade_lock(vp);
	if (upgrade == UNIONFS_LKUPGRADE_DOOMED) {
		unionfs_downgrade_lock(vp, upgrade);
		return (ENOENT);
	}
	protect_uppers = vp->v_type == VREG || vp->v_type == VDIR;
	if (protect_uppers) {
		error = unionfs_open_mounts_acquire(vp, &mounts);
		if (error != 0) {
			unionfs_downgrade_lock(vp, upgrade);
			return (error);
		}
	}
	error = unionfs_set_in_progress_flag(vp, UNIONFS_OPEN_IN_PROGRESS);
	if (error == 0) {
		error = unionfs_open_impl(ap);
		unionfs_clear_in_progress_flag(vp, UNIONFS_OPEN_IN_PROGRESS);
	}
	unionfs_downgrade_lock(vp, upgrade);
	if (protect_uppers) {
		ASSERT_VOP_LOCKED(vp, __func__);
		unionfs_open_mounts_release(&mounts);
	}
	return (error);
}

static int
unionfs_close_impl(struct vop_close_args *ap)
{
	struct unionfs_node *unp;
	vm_object_t object;
	struct unionfs_node_status *unsp;
	struct ucred   *cred;
	struct thread  *td;
	struct vnode   *vp;
	struct vnode   *uvp;
	struct vnode   *lvp;
	struct vnode   *ovp;
	int		error;
	int		lkflags;
	enum unionfs_lkupgrade lkstatus;
	bool		lock_lvp;

	UNIONFS_INTERNAL_DEBUG("unionfs_close: enter\n");

	KASSERT_UNIONFS_VNODE(ap->a_vp);

	vp = ap->a_vp;
	cred = ap->a_cred;
	td = ap->a_td;
	error = 0;
	lock_lvp = false;

	/*
	 * If the vnode is reclaimed while upgrading, we can't safely use unp
	 * or do anything else unionfs- specific.
	 */
	lkstatus = unionfs_upgrade_lock(vp);
	if (lkstatus == UNIONFS_LKUPGRADE_DOOMED)
		goto unionfs_close_cleanup;

	unp = VTOUNIONFS(vp);
	lvp = unp->un_lowervp;
	uvp = unp->un_uppervp;
	unsp = (td != NULL) ? unionfs_find_node_status(unp, td) : NULL;

	if (unsp == NULL ||
	    (unsp->uns_lower_opencnt <= 0 && unsp->uns_upper_opencnt <= 0)) {
#ifdef DIAGNOSTIC
		if (unsp != NULL)
			printf("unionfs_close: warning: open count is 0\n");
#endif
		if (uvp != NULL)
			ovp = uvp;
		else
			ovp = lvp;
	} else if (unsp->uns_upper_opencnt > 0)
		ovp = uvp;
	else
		ovp = lvp;

	if (ovp == lvp && uvp != NULL) {
		lock_lvp = true;
		unp = NULL;
		lvp = unionfs_lock_lvp(vp, &lkflags);
		if (lvp == NULL) {
			error = ENOENT;
			goto unionfs_close_abort;
		}
	} else
		unionfs_forward_vop_start(vp, ovp, &lkflags);

	error = VOP_CLOSE(ovp, ap->a_fflag, cred, td);
	object = ovp->v_object;

	if (lock_lvp) {
		unp = unionfs_unlock_lvp(vp, lvp, lkflags);
		if (unp == NULL && error == 0)
			error = ENOENT;
	} else if (unionfs_forward_vop_finish(vp, ovp, lkflags))
		error = error ? error : ENOENT;

	if (error != 0)
		goto unionfs_close_abort;

	unp = VTOUNIONFS(vp);
	unsp = td != NULL ? unionfs_find_node_status(unp, td) : NULL;
	vp->v_object = object;

	if (ovp == uvp) {
		if (unsp != NULL && ((--unsp->uns_upper_opencnt) == 0)) {
			if (unsp->uns_node_flag & UNS_OPENL_4_READDIR) {
				unp = NULL;
				lvp = unionfs_lock_lvp(vp, &lkflags);
				if (lvp == NULL) {
					error = ENOENT;
					goto unionfs_close_abort;
				}
				VOP_CLOSE(lvp, FREAD, cred, td);
				unp = unionfs_unlock_lvp(vp, lvp, lkflags);
				if (unp == NULL) {
					error = ENOENT;
					goto unionfs_close_abort;
				}
				unsp = unionfs_find_node_status(unp, td);
				unsp->uns_node_flag &= ~UNS_OPENL_4_READDIR;
				unsp->uns_lower_opencnt--;
			}
			if (unsp->uns_lower_opencnt > 0) {
				unionfs_forward_vop_start(vp, lvp, &lkflags);
				object = lvp->v_object;
				unionfs_forward_vop_finish(vp, lvp, lkflags);
				vp->v_object = object;
			}
		}
	} else if (unsp != NULL)
		unsp->uns_lower_opencnt--;

unionfs_close_abort:
	if (unp != NULL && unsp != NULL)
		unionfs_tryrem_node_status(unp, unsp);

unionfs_close_cleanup:
	unionfs_downgrade_lock(vp, lkstatus);

	UNIONFS_INTERNAL_DEBUG("unionfs_close: leave (%d)\n", error);

	return (error);
}

static int
unionfs_close(struct vop_close_args *ap)
{
	struct unionfs_node *unp;
	struct vnode *basevp;
	enum unionfs_lkupgrade upgrade;
	struct vnode *vp;
	int error;

	vp = ap->a_vp;
	if (vp->v_type == VFIFO) {
		ASSERT_VOP_ELOCKED(vp, __func__);
		unp = VTOUNIONFS(vp);
		if (unp == NULL)
			return (ENOENT);
		basevp = unp->un_uppervp != NULL ?
		    unp->un_uppervp : unp->un_lowervp;
		/* Close must wake peers even while another FIFO open waits. */
		return (UNIONFS_FORWARD(vp, basevp,
		    VOP_CLOSE(basevp, ap->a_fflag, ap->a_cred, ap->a_td)));
	}
	upgrade = unionfs_upgrade_lock(vp);
	if (upgrade == UNIONFS_LKUPGRADE_DOOMED) {
		unionfs_downgrade_lock(vp, upgrade);
		return (ENOENT);
	}
	error = unionfs_set_in_progress_flag(vp, UNIONFS_OPEN_IN_PROGRESS);
	if (error == 0) {
		error = unionfs_close_impl(ap);
		unionfs_clear_in_progress_flag(vp, UNIONFS_OPEN_IN_PROGRESS);
	}
	unionfs_downgrade_lock(vp, upgrade);
	return (error);
}

/*
 * Check the access mode toward shadow file/dir.
 */
static int
unionfs_check_corrected_access(accmode_t accmode, struct vattr *va,
    struct ucred *cred)
{
	uid_t		uid;	/* upper side vnode's uid */
	gid_t		gid;	/* upper side vnode's gid */
	u_short		vmode;	/* upper side vnode's mode */
	u_short		mask;

	mask = 0;
	uid = va->va_uid;
	gid = va->va_gid;
	vmode = va->va_mode;

	/* check owner */
	if (cred->cr_uid == uid) {
		if (accmode & VEXEC)
			mask |= S_IXUSR;
		if (accmode & VREAD)
			mask |= S_IRUSR;
		if (accmode & VWRITE)
			mask |= S_IWUSR;
		return ((vmode & mask) == mask ? 0 : EACCES);
	}

	/* check group */
	if (groupmember(gid, cred)) {
		if (accmode & VEXEC)
			mask |= S_IXGRP;
		if (accmode & VREAD)
			mask |= S_IRGRP;
		if (accmode & VWRITE)
			mask |= S_IWGRP;
		return ((vmode & mask) == mask ? 0 : EACCES);
	}

	/* check other */
	if (accmode & VEXEC)
		mask |= S_IXOTH;
	if (accmode & VREAD)
		mask |= S_IROTH;
	if (accmode & VWRITE)
		mask |= S_IWOTH;

	return ((vmode & mask) == mask ? 0 : EACCES);
}

static int
unionfs_access(struct vop_access_args *ap)
{
	struct unionfs_mount *ump, um;
	struct unionfs_node *unp;
	struct vnode   *uvp;
	struct vnode   *lvp;
	struct thread  *td;
	struct vattr	va;
	accmode_t	accmode;
	int		error;

	UNIONFS_INTERNAL_DEBUG("unionfs_access: enter\n");

	KASSERT_UNIONFS_VNODE(ap->a_vp);

	um = *MOUNTTOUNIONFSMOUNT(ap->a_vp->v_mount);
	ump = &um;
	unp = VTOUNIONFS(ap->a_vp);
	uvp = unp->un_uppervp;
	lvp = unp->un_lowervp;
	td = ap->a_td;
	accmode = ap->a_accmode;
	error = EACCES;

	if ((accmode & VWRITE) &&
	    (ap->a_vp->v_mount->mnt_flag & MNT_RDONLY)) {
		switch (ap->a_vp->v_type) {
		case VREG:
		case VDIR:
		case VLNK:
			return (EROFS);
		default:
			break;
		}
	}

	if (uvp != NULL) {
		error = UNIONFS_FORWARD(ap->a_vp, uvp, VOP_ACCESS(uvp, accmode, ap->a_cred, td));

		UNIONFS_INTERNAL_DEBUG("unionfs_access: leave (%d)\n", error);

		return (error);
	}

	if (lvp != NULL) {
		if (accmode & VWRITE) {
			if ((ump->um_uppermp->mnt_flag & MNT_RDONLY) != 0) {
				switch (ap->a_vp->v_type) {
				case VREG:
				case VDIR:
				case VLNK:
					return (EROFS);
				default:
					break;
				}
			} else if (ap->a_vp->v_type == VREG ||
			    ap->a_vp->v_type == VDIR) {
				/* check shadow file/dir */
				if (ump->um_copymode != UNIONFS_TRANSPARENT) {
					error = UNIONFS_FORWARD(ap->a_vp, lvp,
					    unionfs_create_uppervattr(ump, lvp, &va, ap->a_cred, td));
					if (error != 0)
						return (error);

					error = unionfs_check_corrected_access(
					    accmode, &va, ap->a_cred);
					if (error != 0)
						return (error);
				}
			}
			accmode &= ~(VWRITE | VAPPEND);
			accmode |= VREAD; /* will copy to upper */
		}
		error = UNIONFS_FORWARD(ap->a_vp, lvp, VOP_ACCESS(lvp, accmode, ap->a_cred, td));
	}

	UNIONFS_INTERNAL_DEBUG("unionfs_access: leave (%d)\n", error);

	return (error);
}

static int
unionfs_getattr(struct vop_getattr_args *ap)
{
	struct unionfs_node *unp;
	struct unionfs_mount *ump;
	struct vnode   *uvp;
	struct vnode   *lvp;
	struct thread  *td;
	struct vattr	va;
	int		error;

	UNIONFS_INTERNAL_DEBUG("unionfs_getattr: enter\n");

	KASSERT_UNIONFS_VNODE(ap->a_vp);

	unp = VTOUNIONFS(ap->a_vp);
	ump = MOUNTTOUNIONFSMOUNT(ap->a_vp->v_mount);
	uvp = unp->un_uppervp;
	lvp = unp->un_lowervp;
	td = curthread;

	if (uvp != NULL) {
		if ((error = UNIONFS_FORWARD(ap->a_vp, uvp, VOP_GETATTR(uvp, ap->a_vap, ap->a_cred))) == 0)
			ap->a_vap->va_fsid =
			    ap->a_vp->v_mount->mnt_stat.f_fsid.val[0];

		UNIONFS_INTERNAL_DEBUG(
		    "unionfs_getattr: leave mode=%o, uid=%d, gid=%d (%d)\n",
		    ap->a_vap->va_mode, ap->a_vap->va_uid,
		    ap->a_vap->va_gid, error);

		return (error);
	}

	error = UNIONFS_FORWARD(ap->a_vp, lvp, VOP_GETATTR(lvp, ap->a_vap, ap->a_cred));

	if (error == 0 && (ump->um_uppermp->mnt_flag & MNT_RDONLY) == 0) {
		/* correct the attr toward shadow file/dir. */
		if (ap->a_vp->v_type == VREG || ap->a_vp->v_type == VDIR) {
			unionfs_create_uppervattr_core(ump, ap->a_vap, &va, td);
			ap->a_vap->va_mode = va.va_mode;
			ap->a_vap->va_uid = va.va_uid;
			ap->a_vap->va_gid = va.va_gid;
		}
	}

	if (error == 0)
		ap->a_vap->va_fsid = ap->a_vp->v_mount->mnt_stat.f_fsid.val[0];

	UNIONFS_INTERNAL_DEBUG(
	    "unionfs_getattr: leave mode=%o, uid=%d, gid=%d (%d)\n",
	    ap->a_vap->va_mode, ap->a_vap->va_uid, ap->a_vap->va_gid, error);

	return (error);
}

static int
unionfs_setattr(struct vop_setattr_args *ap)
{
	struct unionfs_node *unp;
	struct vnode   *uvp;
	struct vnode   *lvp;
	struct thread  *td;
	struct vattr   *vap;
	int		error;

	UNIONFS_INTERNAL_DEBUG("unionfs_setattr: enter\n");

	KASSERT_UNIONFS_VNODE(ap->a_vp);

	error = EROFS;
	unp = VTOUNIONFS(ap->a_vp);
	uvp = unp->un_uppervp;
	lvp = unp->un_lowervp;
	td = curthread;
	vap = ap->a_vap;

	if ((ap->a_vp->v_mount->mnt_flag & MNT_RDONLY) &&
	    (vap->va_flags != VNOVAL || vap->va_size != VNOVAL ||
	     vap->va_uid != (uid_t)VNOVAL ||
	     vap->va_gid != (gid_t)VNOVAL || vap->va_atime.tv_sec != VNOVAL ||
	     vap->va_mtime.tv_sec != VNOVAL ||
	     vap->va_birthtime.tv_sec != VNOVAL ||
	     vap->va_mode != (mode_t)VNOVAL))
		return (EROFS);

	if (uvp == NULL && lvp->v_type == VREG) {
		error = unionfs_copyfile(ap->a_vp, (vap->va_size != 0),
		    ap->a_cred, td);
		if (error != 0)
			return (error);
		unp = VTOUNIONFS(ap->a_vp);
		uvp = unp->un_uppervp;
	}

	if (uvp != NULL) {
		int lkflags;
		unionfs_forward_vop_start(ap->a_vp, uvp, &lkflags);
		error = VOP_SETATTR(uvp, vap, ap->a_cred);
		unionfs_forward_vop_finish(ap->a_vp, uvp, lkflags);
	}

	UNIONFS_INTERNAL_DEBUG("unionfs_setattr: leave (%d)\n", error);

	return (error);
}

static int
unionfs_read(struct vop_read_args *ap)
{
	struct unionfs_node *unp;
	struct vnode   *tvp;
	int		error;

	/* UNIONFS_INTERNAL_DEBUG("unionfs_read: enter\n"); */

	KASSERT_UNIONFS_VNODE(ap->a_vp);

	unp = VTOUNIONFS(ap->a_vp);
	tvp = (unp->un_uppervp != NULL ? unp->un_uppervp : unp->un_lowervp);

	error = UNIONFS_FORWARD(ap->a_vp, tvp, VOP_READ(tvp, ap->a_uio, ap->a_ioflag, ap->a_cred));

	/* UNIONFS_INTERNAL_DEBUG("unionfs_read: leave (%d)\n", error); */

	return (error);
}

static int
unionfs_write(struct vop_write_args *ap)
{
	struct unionfs_node *unp;
	struct vnode   *tvp;
	int		error;
	int		lkflags;

	/* UNIONFS_INTERNAL_DEBUG("unionfs_write: enter\n"); */

	KASSERT_UNIONFS_VNODE(ap->a_vp);

	unp = VTOUNIONFS(ap->a_vp);
	tvp = (unp->un_uppervp != NULL ? unp->un_uppervp : unp->un_lowervp);

	unionfs_forward_vop_start(ap->a_vp, tvp, &lkflags);
	error = VOP_WRITE(tvp, ap->a_uio, ap->a_ioflag, ap->a_cred);
	unionfs_forward_vop_finish(ap->a_vp, tvp, lkflags);

	/* UNIONFS_INTERNAL_DEBUG("unionfs_write: leave (%d)\n", error); */

	return (error);
}

static int
unionfs_ioctl(struct vop_ioctl_args *ap)
{
	struct unionfs_node *unp;
	struct vnode   *ovp;
	int error;

	UNIONFS_INTERNAL_DEBUG("unionfs_ioctl: enter\n");

	KASSERT_UNIONFS_VNODE(ap->a_vp);

	vn_lock(ap->a_vp, LK_EXCLUSIVE | LK_RETRY);
	unp = VTOUNIONFS(ap->a_vp);
	if (unp == NULL) {
		VOP_UNLOCK(ap->a_vp);
		return (ENOENT);
	}
	/* Match read/write routing, including inherited descriptors. */
	ovp = unp->un_uppervp != NULL ? unp->un_uppervp : unp->un_lowervp;
	if (ovp != NULL)
		vref(ovp);
	VOP_UNLOCK(ap->a_vp);

	if (ovp == NULL)
		return (EBADF);

	error = VOP_IOCTL(ovp, ap->a_command, ap->a_data, ap->a_fflag,
	    ap->a_cred, ap->a_td);

	vrele_defer(ovp);
	UNIONFS_INTERNAL_DEBUG("unionfs_ioctl: leave (%d)\n", error);

	return (error);
}

static int
unionfs_poll(struct vop_poll_args *ap)
{
	struct unionfs_node *unp;
	struct vnode *ovp;
	int events;

	KASSERT_UNIONFS_VNODE(ap->a_vp);

	vn_lock(ap->a_vp, LK_EXCLUSIVE | LK_RETRY);
	unp = VTOUNIONFS(ap->a_vp);
	if (unp == NULL) {
		VOP_UNLOCK(ap->a_vp);
		return (POLLNVAL);
	}
	/* Match read/write routing, including inherited descriptors. */
	ovp = unp->un_uppervp != NULL ? unp->un_uppervp : unp->un_lowervp;
	if (ovp != NULL)
		vref(ovp);
	VOP_UNLOCK(ap->a_vp);

	if (ovp == NULL)
		return (POLLNVAL);

	events = VOP_POLL(ovp, ap->a_events, ap->a_cred, ap->a_td);
	vrele_defer(ovp);
	return (events);
}

static int
unionfs_fsync(struct vop_fsync_args *ap)
{
	struct unionfs_node *unp;
	struct vnode *ovp;

	KASSERT_UNIONFS_VNODE(ap->a_vp);
	ASSERT_VOP_LOCKED(ap->a_vp, __func__);

	unp = VTOUNIONFS(ap->a_vp);
	if (unp == NULL)
		return (ENOENT);
	/* fsync must follow the same current backing as read and write. */
	ovp = unp->un_uppervp != NULL ? unp->un_uppervp : unp->un_lowervp;
	if (ovp == NULL)
		return (EBADF);

	return (UNIONFS_FORWARD(ap->a_vp, ovp,
	    VOP_FSYNC(ovp, ap->a_waitfor, ap->a_td)));
}

static int
unionfs_remove(struct vop_remove_args *ap)
{
	struct unionfs_node *unp;
	struct unionfs_mount *ump;
	struct unionfs_upper_op op;
	int error;

	if ((ap->a_dvp->v_mount->mnt_flag & MNT_RDONLY) != 0)
		return (EROFS);
	unp = VTOUNIONFS(ap->a_vp);
	if (unp->un_uppervp == NULL)
		return (unionfs_mkwhiteout(ap->a_dvp, ap->a_vp, ap->a_cnp,
		    curthread, ap->a_cnp->cn_nameptr, ap->a_cnp->cn_namelen));
	ump = MOUNTTOUNIONFSMOUNT(ap->a_vp->v_mount);
	if (ump->um_whitemode == UNIONFS_WHITE_ALWAYS || unp->un_lowervp != NULL)
		ap->a_cnp->cn_flags |= DOWHITEOUT;
	error = unionfs_upper_start(ap->a_dvp, ap->a_vp, ap->a_cnp, DELETE, &op);
	if (error != 0)
		return (error);
	error = VOP_REMOVE(op.parent, op.found, &op.cn);
	unionfs_upper_finish(&op);
	return (error);
}

static int
unionfs_link(struct vop_link_args *ap)
{
	struct unionfs_node *unp;
	struct unionfs_upper_op op;
	int error;

	if ((ap->a_tdvp->v_mount->mnt_flag & MNT_RDONLY) != 0)
		return (EROFS);
	unp = VTOUNIONFS(ap->a_vp);
	if (unp->un_uppervp == NULL) {
		if (ap->a_vp->v_type != VREG)
			return (EOPNOTSUPP);
		VOP_UNLOCK(ap->a_tdvp);
		error = unionfs_copyfile(ap->a_vp, 1, ap->a_cnp->cn_cred, curthread);
		vn_lock_pair(ap->a_vp, true, LK_EXCLUSIVE,
		    ap->a_tdvp, false, LK_EXCLUSIVE);
		return (error != 0 ? error : ERELOOKUP);
	}
	error = unionfs_upper_start(ap->a_tdvp, ap->a_vp, ap->a_cnp, CREATE, &op);
	if (error != 0)
		return (error);
	error = VOP_LINK(op.parent, op.source, &op.cn);
	unionfs_upper_finish(&op);
	return (error);
}

static int
unionfs_rename(struct vop_rename_args *ap)
{
	struct vnode   *fdvp;
	struct vnode   *fvp;
	struct componentname *fcnp;
	struct vnode   *tdvp;
	struct vnode   *tvp;
	struct componentname *tcnp;
	struct thread  *td;

	/* rename target vnodes */
	struct vnode   *rfdvp;
	struct vnode   *rfvp;
	struct vnode   *rtdvp;
	struct vnode   *rtvp;

	struct unionfs_node *unp;
	struct vnode *found;
	struct nameidata nd;
	int		error;

	UNIONFS_INTERNAL_DEBUG("unionfs_rename: enter\n");

	error = 0;
	fdvp = ap->a_fdvp;
	fvp = ap->a_fvp;
	fcnp = ap->a_fcnp;
	tdvp = ap->a_tdvp;
	tvp = ap->a_tvp;
	tcnp = ap->a_tcnp;
	td = curthread;
	rfdvp = fdvp;
	rfvp = fvp;
	rtdvp = tdvp;
	rtvp = tvp;

	/* Backing mounts can be writable even when this unionfs is not. */
	if (((fdvp->v_mount->mnt_flag | tdvp->v_mount->mnt_flag) &
	    MNT_RDONLY) != 0) {
		error = EROFS;
		goto unionfs_rename_abort;
	}

	/* check for cross device rename */
	if (fvp->v_mount != tdvp->v_mount ||
	    (tvp != NULL && fvp->v_mount != tvp->v_mount)) {
		if (fvp->v_op != &unionfs_vnodeops)
			error = ENODEV;
		else
			error = EXDEV;
		goto unionfs_rename_abort;
	}

	if (ap->a_flags != 0) {
		error = EOPNOTSUPP;
		goto unionfs_rename_abort;
	}

	/* Renaming a file to itself has no effect. */
	if (fvp == tvp)
		goto unionfs_rename_abort;

	KASSERT_UNIONFS_VNODE(tdvp);
	if (tvp != NULL)
		KASSERT_UNIONFS_VNODE(tvp);
	if (fdvp != tdvp)
		VI_LOCK(fdvp);
	unp = VTOUNIONFS(fdvp);
	if (unp == NULL) {
		if (fdvp != tdvp)
			VI_UNLOCK(fdvp);
		error = ENOENT;
		goto unionfs_rename_abort;
	}
#ifdef UNIONFS_IDBG_RENAME
	UNIONFS_INTERNAL_DEBUG("fdvp=%p, ufdvp=%p, lfdvp=%p\n",
	    fdvp, unp->un_uppervp, unp->un_lowervp);
#endif
	if (unp->un_uppervp == NULL) {
		error = ENODEV;
	} else {
		rfdvp = unp->un_uppervp;
		vref(rfdvp);
	}
	if (fdvp != tdvp)
		VI_UNLOCK(fdvp);
	if (error != 0)
		goto unionfs_rename_abort;

	VI_LOCK(fvp);
	unp = VTOUNIONFS(fvp);
	if (unp == NULL) {
		VI_UNLOCK(fvp);
		error = ENOENT;
		goto unionfs_rename_abort;
	}

#ifdef UNIONFS_IDBG_RENAME
	UNIONFS_INTERNAL_DEBUG("fvp=%p, ufvp=%p, lfvp=%p\n",
	    fvp, unp->un_uppervp, unp->un_lowervp);
#endif
	/*
	 * If we only have a lower vnode, copy the source file to the upper
	 * FS so that the rename operation can be issued against the upper FS.
	 */
	if (unp->un_uppervp == NULL) {
		bool unlock_fdvp = false, relock_tdvp = false;
		VI_UNLOCK(fvp);
		if (tvp != NULL)
			VOP_UNLOCK(tvp);
		if (fvp->v_type == VREG) {
			/*
			 * For regular files, unionfs_copyfile() will expect
			 * fdvp's upper parent directory vnode to be unlocked
			 * and will temporarily lock it.  If fdvp == tdvp, we
			 * should unlock tdvp to avoid recursion on tdvp's
			 * lock.  If fdvp != tdvp, we should also unlock tdvp
			 * to avoid potential deadlock due to holding tdvp's
			 * lock while locking unrelated vnodes associated with
			 * fdvp/fvp.
			 */
			VOP_UNLOCK(tdvp);
			relock_tdvp = true;
		} else if (fvp->v_type == VLNK) {
			/*
			 * The symbolic link case is similar to the
			 * regular file case.
			 */
			VOP_UNLOCK(tdvp);
			relock_tdvp = true;
		} else if (fvp->v_type == VDIR && tdvp != fdvp) {
			/*
			 * For directories, unionfs_mkshadowdir() will expect
			 * fdvp's upper parent directory vnode to be locked
			 * and will temporarily unlock it.  If fdvp == tdvp,
			 * we can therefore leave tdvp locked.  If fdvp !=
			 * tdvp, we should exchange the lock on tdvp for a
			 * lock on fdvp.
			 */
			VOP_UNLOCK(tdvp);
			unlock_fdvp = true;
			relock_tdvp = true;
			vn_lock(fdvp, LK_EXCLUSIVE | LK_RETRY);
		}
		vn_lock(fvp, LK_EXCLUSIVE | LK_RETRY);
		unp = VTOUNIONFS(fvp);
		if (unp == NULL)
			error = ENOENT;
		else if (unp->un_uppervp == NULL) {
			switch (fvp->v_type) {
			case VREG:
				error = unionfs_copyfile(fvp, 1, fcnp->cn_cred, td);
				break;
			case VLNK:
				error = unionfs_copylink(fvp, fcnp->cn_cred, td);
				break;
			case VDIR:
				error = unionfs_mkshadowdir(fdvp, fvp, fcnp, td);
				break;
			default:
				error = ENODEV;
				break;
			}
		}
		VOP_UNLOCK(fvp);
		if (unlock_fdvp)
			VOP_UNLOCK(fdvp);
		if (relock_tdvp)
			vn_lock(tdvp, LK_EXCLUSIVE | LK_RETRY);
		if (tvp != NULL)
			vn_lock(tvp, LK_EXCLUSIVE | LK_RETRY);
		/*
		 * Since we've dropped tdvp's lock at some point in the copy
		 * sequence above, force the caller to re-drive the lookup
		 * in case the relationship between tdvp and tvp has changed.
		 */
		if (error == 0)
			error = ERELOOKUP;
		goto unionfs_rename_abort;
	}

	if (unp->un_lowervp != NULL)
		fcnp->cn_flags |= DOWHITEOUT;
	rfvp = unp->un_uppervp;
	vref(rfvp);

	VI_UNLOCK(fvp);

	unp = VTOUNIONFS(tdvp);

#ifdef UNIONFS_IDBG_RENAME
	UNIONFS_INTERNAL_DEBUG("tdvp=%p, utdvp=%p, ltdvp=%p\n",
	    tdvp, unp->un_uppervp, unp->un_lowervp);
#endif
	if (unp->un_uppervp == NULL) {
		error = ENODEV;
		goto unionfs_rename_abort;
	}
	rtdvp = unp->un_uppervp;
	vref(rtdvp);

	if (tvp != NULL) {
		unp = VTOUNIONFS(tvp);
		if (unp == NULL) {
			error = ENOENT;
			goto unionfs_rename_abort;
		}
#ifdef UNIONFS_IDBG_RENAME
		UNIONFS_INTERNAL_DEBUG("tvp=%p, utvp=%p, ltvp=%p\n",
		    tvp, unp->un_uppervp, unp->un_lowervp);
#endif
		if (unp->un_uppervp == NULL)
			rtvp = NULL;
		else {
			if (tvp->v_type == VDIR) {
				error = EINVAL;
				goto unionfs_rename_abort;
			}
			rtvp = unp->un_uppervp;
			vref(rtvp);
		}
	}

	if (rfvp == rtvp)
		goto unionfs_rename_abort;

	/* Revalidate the destination after releasing the public vnode locks. */
	unionfs_forward_pin(tdvp);
	if (tvp != NULL && tvp != tdvp) {
		unionfs_forward_pin(tvp);
		VOP_UNLOCK(tvp);
	}
	VOP_UNLOCK(tdvp);
	vn_lock(rtdvp, LK_EXCLUSIVE | LK_RETRY);
	found = NULL;
	NDPREINIT(&nd);
	error = unionfs_relookup(rtdvp, &found, tcnp, &nd.ni_cnd, td,
	    tcnp->cn_nameptr, tcnp->cn_namelen, RENAME);
	if (error == 0 && found != rtvp)
		error = ERELOOKUP;
	if (error == 0) {
		/*
		 * VFS already holds the final upper mount's rename lock,
		 * resolved through VOP_GETWRITEMOUNT().  Forward directly;
		 * do not acquire another rename lock for each unionfs layer.
		 * The native rename consumes its four backing references.
		 */
		if (rtvp != NULL)
			vrele_defer(rtvp);
		error = VOP_RENAME(rfdvp, rfvp, fcnp, rtdvp, found,
		    &nd.ni_cnd, ap->a_flags);
	} else {
		if (found != NULL) {
			if (found == rtdvp)
				vrele_defer(found);
			else
				vput(found);
		}
		vput(rtdvp);
		if (rtvp != NULL)
			vrele_defer(rtvp);
		vrele_defer(rfvp);
		vrele_defer(rfdvp);
	}
	if (tvp != NULL && tvp != tdvp) {
		vn_lock_pair(tdvp, false, LK_EXCLUSIVE, tvp, false, LK_EXCLUSIVE);
		unionfs_forward_unpin(tvp);
	} else
		vn_lock(tdvp, LK_EXCLUSIVE | LK_RETRY);
	unionfs_forward_unpin(tdvp);
	if (error == 0) {
		cache_purge(tdvp);
		if (fdvp != tdvp && fvp->v_type == VDIR)
			cache_purge(fdvp);
	}
	/* Backing references were consumed; the common exit drops union refs. */
	rfdvp = fdvp;
	rfvp = fvp;
	rtdvp = tdvp;
	rtvp = tvp;
	goto unionfs_rename_abort;

unionfs_rename_abort:
	vput(tdvp);
	if (tdvp != rtdvp)
		vrele_defer(rtdvp);
	if (tvp != NULL) {
		if (tdvp != tvp)
			vput(tvp);
		else
			vrele_defer(tvp);
	}
	if (tvp != rtvp && rtvp != NULL)
		vrele_defer(rtvp);
	if (fdvp != rfdvp)
		vrele_defer(rfdvp);
	if (fvp != rfvp)
		vrele_defer(rfvp);
	vrele_defer(fdvp);
	vrele_defer(fvp);

	UNIONFS_INTERNAL_DEBUG("unionfs_rename: leave (%d)\n", error);

	return (error);
}

static int
unionfs_mkdir(struct vop_mkdir_args *ap)
{
	struct unionfs_upper_op op;
	struct vnode *vp;
	struct vattr va;
	int error;

	*ap->a_vpp = NULL;
	error = unionfs_upper_start(ap->a_dvp, NULL, ap->a_cnp, CREATE, &op);
	if (error != 0)
		return (error);
	vp = NULL;
	if ((op.cn.cn_flags & ISWHITEOUT) == 0) {
		error = VOP_GETATTR(op.parent, &va, op.cn.cn_cred);
		if (error == 0 && (va.va_flags & OPAQUE) != 0)
			op.cn.cn_flags |= ISWHITEOUT;
	}
	if (error == 0)
		error = VOP_MKDIR(op.parent, &vp, &op.cn, ap->a_vap);
	if (vp != NULL)
		VOP_UNLOCK(vp);
	unionfs_upper_finish(&op);
	if (error == 0 && VN_IS_DOOMED(ap->a_dvp))
		error = ENOENT;
	if (error == 0)
		error = unionfs_nodeget(ap->a_dvp->v_mount, vp, NULL,
		    ap->a_dvp, ap->a_vpp, ap->a_cnp, false);
	if (vp != NULL)
		vrele_defer(vp);
	return (error);
}

static int
unionfs_rmdir(struct vop_rmdir_args *ap)
{
	struct unionfs_node *unp;
	struct unionfs_mount *ump;
	struct unionfs_upper_op op;
	int error;

	if ((ap->a_dvp->v_mount->mnt_flag & MNT_RDONLY) != 0)
		return (EROFS);
	unp = VTOUNIONFS(ap->a_vp);
	if (unp->un_uppervp == NULL)
		return (unionfs_mkwhiteout(ap->a_dvp, ap->a_vp, ap->a_cnp,
		    curthread, ap->a_cnp->cn_nameptr, ap->a_cnp->cn_namelen));
	if (unp->un_lowervp != NULL) {
		VOP_UNLOCK(ap->a_dvp);
		error = unionfs_check_rmdir(ap->a_vp, ap->a_cnp->cn_cred, curthread);
		vn_lock_pair(ap->a_vp, true, LK_EXCLUSIVE,
		    ap->a_dvp, false, LK_EXCLUSIVE);
		if (error != 0)
			return (error);
		if (VN_IS_DOOMED(ap->a_dvp) || VN_IS_DOOMED(ap->a_vp))
			return (ENOENT);
	}
	unp = VTOUNIONFS(ap->a_vp);
	ump = MOUNTTOUNIONFSMOUNT(ap->a_vp->v_mount);
	if (ump->um_whitemode == UNIONFS_WHITE_ALWAYS || unp->un_lowervp != NULL)
		ap->a_cnp->cn_flags |= DOWHITEOUT | IGNOREWHITEOUT;
	error = unionfs_upper_start(ap->a_dvp, ap->a_vp, ap->a_cnp, DELETE, &op);
	if (error != 0)
		return (error);
	op.cn.cn_flags |= ap->a_cnp->cn_flags & IGNOREWHITEOUT;
	error = VOP_RMDIR(op.parent, op.found, &op.cn);
	unionfs_upper_finish(&op);
	if (error == 0) {
		cache_purge(ap->a_dvp);
		cache_purge(ap->a_vp);
	}
	return (error);
}

static int
unionfs_symlink(struct vop_symlink_args *ap)
{
	struct unionfs_upper_op op;
	struct vnode *vp;
	int error;

	*ap->a_vpp = NULL;
	error = unionfs_upper_start(ap->a_dvp, NULL, ap->a_cnp, CREATE, &op);
	if (error != 0)
		return (error);
	vp = NULL;
	error = VOP_SYMLINK(op.parent, &vp, &op.cn, ap->a_vap, ap->a_target);
	if (vp != NULL)
		VOP_UNLOCK(vp);
	unionfs_upper_finish(&op);
	if (error == 0 && VN_IS_DOOMED(ap->a_dvp))
		error = ENOENT;
	if (error == 0)
		error = unionfs_nodeget(ap->a_dvp->v_mount, vp, NULL,
		    ap->a_dvp, ap->a_vpp, ap->a_cnp, false);
	if (vp != NULL)
		vrele_defer(vp);
	return (error);
}

static int
unionfs_readdir_impl(struct vop_readdir_args *ap)
{
	struct unionfs_node *unp;
	struct unionfs_node_status *unsp;
	struct uio     *uio;
	struct vnode   *vp;
	struct vnode   *uvp;
	struct vnode   *lvp;
	struct thread  *td;
	struct vattr    va;

	uint64_t	*cookies_bk;
	int		error;
	int		eofflag;
	int		lkflags;
	int		ncookies_bk;
	int		uio_offset_bk;
	enum unionfs_lkupgrade lkstatus;

	UNIONFS_INTERNAL_DEBUG("unionfs_readdir: enter\n");

	KASSERT_UNIONFS_VNODE(ap->a_vp);

	error = 0;
	eofflag = 0;
	uio_offset_bk = 0;
	uio = ap->a_uio;
	uvp = NULL;
	lvp = NULL;
	td = uio->uio_td;
	ncookies_bk = 0;
	cookies_bk = NULL;

	vp = ap->a_vp;
	if (vp->v_type != VDIR)
		return (ENOTDIR);

	/*
	 * If the vnode is reclaimed while upgrading, we can't safely use unp
	 * or do anything else unionfs- specific.
	 */
	lkstatus = unionfs_upgrade_lock(vp);
	if (lkstatus == UNIONFS_LKUPGRADE_DOOMED)
		error = EBADF;
	if (error == 0) {
		unp = VTOUNIONFS(vp);
		uvp = unp->un_uppervp;
		lvp = unp->un_lowervp;
		/* check the open count. unionfs needs open before readdir. */
		unionfs_get_node_status(unp, td, &unsp);
		if ((uvp != NULL && unsp->uns_upper_opencnt <= 0) ||
			(lvp != NULL && unsp->uns_lower_opencnt <= 0)) {
			unionfs_tryrem_node_status(unp, unsp);
			error = EBADF;
		}
	}
	unionfs_downgrade_lock(vp, lkstatus);
	if (error != 0)
		goto unionfs_readdir_exit;

	/* check opaque */
	if (uvp != NULL && lvp != NULL) {
		if ((error = UNIONFS_FORWARD(ap->a_vp, uvp, VOP_GETATTR(uvp, &va, ap->a_cred))) != 0)
			goto unionfs_readdir_exit;
		if (va.va_flags & OPAQUE)
			lvp = NULL;
	}

	/* upper only */
	if (uvp != NULL && lvp == NULL) {
		unionfs_forward_vop_start(vp, uvp, &lkflags);
		error = VOP_READDIR(uvp, uio, ap->a_cred, ap->a_eofflag,
		    ap->a_ncookies, ap->a_cookies);
		if (unionfs_forward_vop_finish(vp, uvp, lkflags))
			error = error ? error : ENOENT;
		else
			unsp->uns_readdir_status = 0;

		goto unionfs_readdir_exit;
	}

	/* lower only */
	if (uvp == NULL && lvp != NULL) {
		unionfs_forward_vop_start(vp, lvp, &lkflags);
		error = VOP_READDIR(lvp, uio, ap->a_cred, ap->a_eofflag,
		    ap->a_ncookies, ap->a_cookies);
		if (unionfs_forward_vop_finish(vp, lvp, lkflags))
			error = error ? error : ENOENT;
		else
			unsp->uns_readdir_status = 2;

		goto unionfs_readdir_exit;
	}

	/*
	 * readdir upper and lower
	 */
	KASSERT(uvp != NULL, ("unionfs_readdir: null upper vp"));
	KASSERT(lvp != NULL, ("unionfs_readdir: null lower vp"));

	if (uio->uio_offset == 0)
		unsp->uns_readdir_status = 0;

	if (unsp->uns_readdir_status == 0) {
		/* read upper */
		unionfs_forward_vop_start(vp, uvp, &lkflags);
		error = VOP_READDIR(uvp, uio, ap->a_cred, &eofflag,
				    ap->a_ncookies, ap->a_cookies);
		if (unionfs_forward_vop_finish(vp, uvp, lkflags) && error == 0)
			error = ENOENT;
		if (error != 0 || eofflag == 0)
			goto unionfs_readdir_exit;
		unsp->uns_readdir_status = 1;

		/*
		 * UFS(and other FS) needs size of uio_resid larger than
		 * DIRBLKSIZ.
		 * size of DIRBLKSIZ equals DEV_BSIZE.
		 * (see: ufs/ufs/ufs_vnops.c ufs_readdir func , ufs/ufs/dir.h)
		 */
		if (uio->uio_resid <= (uio->uio_resid & (DEV_BSIZE -1)))
			goto unionfs_readdir_exit;

		/*
		 * Backup cookies.
		 * It prepares to readdir in lower.
		 */
		if (ap->a_ncookies != NULL) {
			ncookies_bk = *(ap->a_ncookies);
			*(ap->a_ncookies) = 0;
		}
		if (ap->a_cookies != NULL) {
			cookies_bk = *(ap->a_cookies);
			*(ap->a_cookies) = NULL;
		}
	}

	/* initialize for readdir in lower */
	if (unsp->uns_readdir_status == 1) {
		unsp->uns_readdir_status = 2;
		/*
		 * Backup uio_offset. See the comment after the
		 * VOP_READDIR call on the lower layer.
		 */
		uio_offset_bk = uio->uio_offset;
		uio->uio_offset = 0;
	}

	lvp = unionfs_lock_lvp(vp, &lkflags);
	if (lvp == NULL) {
		error = ENOENT;
		goto unionfs_readdir_exit;
	}

	/* read lower */
	error = VOP_READDIR(lvp, uio, ap->a_cred, ap->a_eofflag,
			    ap->a_ncookies, ap->a_cookies);


	unp = unionfs_unlock_lvp(vp, lvp, lkflags);
	if (unp == NULL && error == 0)
		error = ENOENT;


	/*
	 * We can't return an uio_offset of 0: this would trigger an
	 * infinite loop, because the next call to unionfs_readdir would
	 * always restart with the upper layer (uio_offset == 0) and
	 * always return some data.
	 *
	 * This happens when the lower layer root directory is removed.
	 * (A root directory deleting of unionfs should not be permitted.
	 *  But current VFS can not do it.)
	 */
	if (uio->uio_offset == 0)
		uio->uio_offset = uio_offset_bk;

	if (cookies_bk != NULL) {
		/* merge cookies */
		int		size;
		uint64_t         *newcookies, *pos;

		size = *(ap->a_ncookies) + ncookies_bk;
		newcookies = (uint64_t *) malloc(size * sizeof(*newcookies),
		    M_TEMP, M_WAITOK);
		pos = newcookies;

		memcpy(pos, cookies_bk, ncookies_bk * sizeof(*newcookies));
		pos += ncookies_bk;
		memcpy(pos, *(ap->a_cookies),
		    *(ap->a_ncookies) * sizeof(*newcookies));
		free(cookies_bk, M_TEMP);
		free(*(ap->a_cookies), M_TEMP);
		*(ap->a_ncookies) = size;
		*(ap->a_cookies) = newcookies;
	}

unionfs_readdir_exit:
	if (error != 0 && ap->a_eofflag != NULL)
		*(ap->a_eofflag) = 1;

	UNIONFS_INTERNAL_DEBUG("unionfs_readdir: leave (%d)\n", error);

	return (error);
}

static int
unionfs_readdir(struct vop_readdir_args *ap)
{
	enum unionfs_lkupgrade upgrade;
	struct vnode *vp;
	int error;

	vp = ap->a_vp;
	upgrade = unionfs_upgrade_lock(vp);
	if (upgrade == UNIONFS_LKUPGRADE_DOOMED) {
		unionfs_downgrade_lock(vp, upgrade);
		return (ENOENT);
	}
	error = unionfs_set_in_progress_flag(vp, UNIONFS_OPEN_IN_PROGRESS);
	if (error == 0) {
		error = unionfs_readdir_impl(ap);
		unionfs_clear_in_progress_flag(vp, UNIONFS_OPEN_IN_PROGRESS);
	}
	unionfs_downgrade_lock(vp, upgrade);
	return (error);
}

static int
unionfs_readlink(struct vop_readlink_args *ap)
{
	struct unionfs_node *unp;
	struct vnode   *vp;
	int error;

	UNIONFS_INTERNAL_DEBUG("unionfs_readlink: enter\n");

	KASSERT_UNIONFS_VNODE(ap->a_vp);

	unp = VTOUNIONFS(ap->a_vp);
	vp = (unp->un_uppervp != NULL ? unp->un_uppervp : unp->un_lowervp);

	error = UNIONFS_FORWARD(ap->a_vp, vp,
	    VOP_READLINK(vp, ap->a_uio, ap->a_cred));

	UNIONFS_INTERNAL_DEBUG("unionfs_readlink: leave (%d)\n", error);

	return (error);
}

static int
unionfs_getwritemount(struct vop_getwritemount_args *ap)
{
	struct unionfs_node *unp;
	struct vnode   *uvp;
	struct vnode   *vp, *ovp;
	int		error;

	UNIONFS_INTERNAL_DEBUG("unionfs_getwritemount: enter\n");

	error = 0;
	vp = ap->a_vp;
	uvp = NULL;

	VI_LOCK(vp);
	unp = VTOUNIONFS(vp);
	if (unp != NULL)
		uvp = unp->un_uppervp;

	/*
	 * If our node has no upper vnode, check the parent directory.
	 * We may be initiating a write operation that will produce a
	 * new upper vnode through CoW.
	 */
	if (uvp == NULL && unp != NULL) {
		ovp = vp;
		vp = unp->un_dvp;
		/*
		 * Only the root vnode should have an empty parent, but it
		 * should not have an empty uppervp, so we shouldn't get here.
		 */
		VNASSERT(vp != NULL, ovp, ("%s: NULL parent vnode", __func__));
		VI_UNLOCK(ovp);
		VI_LOCK(vp);
		unp = VTOUNIONFS(vp);
		if (unp != NULL)
			uvp = unp->un_uppervp;
		if (uvp == NULL)
			error = EACCES;
	}

	if (uvp != NULL) {
		vholdnz(uvp);
		VI_UNLOCK(vp);
		error = VOP_GETWRITEMOUNT(uvp, ap->a_mpp);
		vdrop(uvp);
	} else {
		VI_UNLOCK(vp);
		*(ap->a_mpp) = NULL;
	}

	UNIONFS_INTERNAL_DEBUG("unionfs_getwritemount: leave (%d)\n", error);

	return (error);
}

static int
unionfs_getlowvnode(struct vop_getlowvnode_args *ap)
{
	struct unionfs_node *unp;
	struct vnode *vp, *basevp;

	vp = ap->a_vp;
	VI_LOCK(vp);
	unp = VTOUNIONFS(vp);
	if (unp == NULL) {
		VI_UNLOCK(vp);
		return (EBADF);
	}

	if (ap->a_flags & FWRITE) {
		basevp = unp->un_uppervp;
		/*
		 * If write access is being requested, we expect the unionfs
		 * vnode has already been opened for write access and thus any
		 * necessary copy-up has already been performed.  Return an
		 * error if that expectation is not met and an upper vnode has
		 * not been instantiated.  We could proactively do a copy-up
		 * here, but that would require additional locking as well as
		 * the addition of a 'cred' argument to VOP_GETLOWVNODE().
		 */
		if (basevp == NULL) {
			VI_UNLOCK(vp);
			return (EACCES);
		}
	} else {
		basevp = (unp->un_uppervp != NULL) ?
		    unp->un_uppervp : unp->un_lowervp;
	}

	VNASSERT(basevp != NULL, vp, ("%s: no upper/lower vnode", __func__));

	vholdnz(basevp);
	VI_UNLOCK(vp);
	VOP_GETLOWVNODE(basevp, ap->a_vplp, ap->a_flags);
	vdrop(basevp);
	return (0);
}

static int
unionfs_inactive(struct vop_inactive_args *ap)
{
	ap->a_vp->v_object = NULL;
	vrecycle(ap->a_vp);
	return (0);
}

static int
unionfs_reclaim(struct vop_reclaim_args *ap)
{
	/* UNIONFS_INTERNAL_DEBUG("unionfs_reclaim: enter\n"); */

	unionfs_noderem(ap->a_vp);

	/* UNIONFS_INTERNAL_DEBUG("unionfs_reclaim: leave\n"); */

	return (0);
}

static int
unionfs_print(struct vop_print_args *ap)
{
	struct unionfs_node *unp;
	/* struct unionfs_node_status *unsp; */

	unp = VTOUNIONFS(ap->a_vp);
	/* unionfs_get_node_status(unp, curthread, &unsp); */

	printf("unionfs_vp=%p, uppervp=%p, lowervp=%p\n",
	    ap->a_vp, unp->un_uppervp, unp->un_lowervp);
	/*
	printf("unionfs opencnt: uppervp=%d, lowervp=%d\n",
	    unsp->uns_upper_opencnt, unsp->uns_lower_opencnt);
	*/

	if (unp->un_uppervp != NULL)
		vn_printf(unp->un_uppervp, "unionfs: upper ");
	if (unp->un_lowervp != NULL)
		vn_printf(unp->un_lowervp, "unionfs: lower ");

	return (0);
}

/*
 * Regular files expose a backing VM object.  Locking only the union vnode
 * does not protect that object's vnode when exec enters the vnode pager.
 * Keep both regular-file backings locked until the last private unlock:
 * an already open lower descriptor can still select the lower object after
 * copy-up.  FIFOs also retain their native locks for non-sleeping writecount
 * propagation.  Sockets retain native locks before UNP callbacks, which
 * must not sleep while the caller holds socket mutexes.  Directories retain
 * private locks and forward individual VOPs.
 *
 * Backing locks are only tried with the private lock held.  On contention,
 * pin the backing reference, release the private lock, wait, and restart.
 * A recursive private acquisition does not acquire another backing lease.
 */
void
unionfs_backing_unlock(struct vnode *vp)
{
	struct unionfs_node *unp;
	struct vnode *lvp, *uvp;

	unp = VTOUNIONFS(vp);
	if ((vp->v_type != VREG && vp->v_type != VFIFO &&
	    vp->v_type != VSOCK) || unp == NULL)
		return;
	lvp = unp->un_lowervp;
	uvp = unp->un_uppervp;
	if (uvp != NULL && (lvp == NULL ||
	    uvp->v_vnlock != lvp->v_vnlock)) {
		ASSERT_VOP_ELOCKED(uvp, __func__);
		VOP_UNLOCK(uvp);
	}
	if (lvp != NULL) {
		ASSERT_VOP_ELOCKED(lvp, __func__);
		VOP_UNLOCK(lvp);
	}
}

static int
unionfs_lock(struct vop_lock1_args *ap)
{
	struct vop_lock1_args args;
	struct unionfs_node *unp;
	struct vnode *vp, *lvp, *uvp, *waitvp;
	int error, op;

	vp = ap->a_vp;
	VNASSERT(vp->v_vnlock == &vp->v_lock, vp,
	    ("%s: changed vnode lock", __func__));
	args = *ap;
	op = args.a_flags & LK_TYPE_MASK;
	for (;;) {
		error = vop_stdlock(&args);
		/* lockmgr consumes LK_INTERLOCK, including on failure. */
		args.a_flags &= ~LK_INTERLOCK;
		if (error != 0)
			return (error);
		VNASSERT((vp->v_lock.lock_object.lo_flags & LK_NOSHARE) != 0,
		    vp, ("%s: shared private lock enabled", __func__));
		/* unionfs never enables shared private locks. */
		if (op != LK_SHARED && op != LK_EXCLUSIVE)
			return (0);
		if (lockmgr_recursed(&vp->v_lock))
			return (0);
		unp = VTOUNIONFS(vp);
		if ((vp->v_type != VREG && vp->v_type != VFIFO &&
		    vp->v_type != VSOCK) || unp == NULL)
			return (0);
		lvp = unp->un_lowervp;
		uvp = unp->un_uppervp;
		waitvp = lvp;
		if (lvp != NULL) {
			error = VOP_LOCK(lvp,
			    LK_EXCLUSIVE | LK_NOWAIT | LK_CANRECURSE);
			if (error != 0)
				goto retry;
		}
		if (uvp != NULL && (lvp == NULL ||
		    uvp->v_vnlock != lvp->v_vnlock)) {
			waitvp = uvp;
			error = VOP_LOCK(uvp,
			    LK_EXCLUSIVE | LK_NOWAIT | LK_CANRECURSE);
			if (error != 0) {
				if (lvp != NULL)
					VOP_UNLOCK(lvp);
				goto retry;
			}
		}
		return (0);
retry:
		if ((args.a_flags & LK_NOWAIT) != 0) {
			lockmgr_unlock(&vp->v_lock);
			return (error);
		}
		vref(waitvp);
		lockmgr_unlock(&vp->v_lock);
		vn_lock(waitvp, LK_EXCLUSIVE | LK_RETRY | LK_CANRECURSE);
		VOP_UNLOCK(waitvp);
		vrele_defer(waitvp);
	}
}

static int
unionfs_unlock(struct vop_unlock_args *ap)
{
	struct vnode *vp;

	vp = ap->a_vp;
	if (!lockmgr_recursed(&vp->v_lock))
		unionfs_backing_unlock(vp);
	return (vop_stdunlock(ap));
}

static int
unionfs_pathconf(struct vop_pathconf_args *ap)
{
	struct unionfs_node *unp;
	struct vnode   *vp;

	KASSERT_UNIONFS_VNODE(ap->a_vp);

	unp = VTOUNIONFS(ap->a_vp);
	vp = (unp->un_uppervp != NULL ? unp->un_uppervp : unp->un_lowervp);

	return (UNIONFS_FORWARD(ap->a_vp, vp, VOP_PATHCONF(vp, ap->a_name, ap->a_retval)));
}

static int
unionfs_advlock(struct vop_advlock_args *ap)
{
	struct unionfs_node *unp;
	struct unionfs_node_status *unsp;
	struct vnode   *vp;
	struct vnode   *uvp;
	struct thread  *td;
	int error;
	bool serial;

	UNIONFS_INTERNAL_DEBUG("unionfs_advlock: enter\n");

	KASSERT_UNIONFS_VNODE(ap->a_vp);

	vp = ap->a_vp;
	td = curthread;

	serial = false;
	vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
	error = unionfs_set_in_progress_flag(vp, UNIONFS_OPEN_IN_PROGRESS);
	if (error != 0)
		goto unionfs_advlock_abort;
	serial = true;
	unp = VTOUNIONFS(ap->a_vp);
	uvp = unp->un_uppervp;

	if (uvp == NULL) {
		error = unionfs_copyfile(ap->a_vp, 1, td->td_ucred, td);
		if (error != 0)
			goto unionfs_advlock_abort;
		unp = VTOUNIONFS(vp);
		uvp = unp->un_uppervp;

		unionfs_get_node_status(unp, td, &unsp);
		if (unsp->uns_lower_opencnt > 0) {
			/* try reopen the vnode */
			error = UNIONFS_FORWARD(vp, uvp,
			    VOP_OPEN(uvp, unsp->uns_lower_openmode, td->td_ucred, td, NULL));
			if (error)
				goto unionfs_advlock_abort;
			unsp->uns_upper_opencnt++;
			UNIONFS_FORWARD(vp, unp->un_lowervp,
			    VOP_CLOSE(unp->un_lowervp, unsp->uns_lower_openmode,
			    td->td_ucred, td));
			unsp->uns_lower_opencnt--;
		} else
			unionfs_tryrem_node_status(unp, unsp);
	}

	vref(uvp);
	unionfs_clear_in_progress_flag(vp, UNIONFS_OPEN_IN_PROGRESS);
	VOP_UNLOCK(vp);

	error = VOP_ADVLOCK(uvp, ap->a_id, ap->a_op, ap->a_fl, ap->a_flags);

	vrele_defer(uvp);
	UNIONFS_INTERNAL_DEBUG("unionfs_advlock: leave (%d)\n", error);

	return error;

unionfs_advlock_abort:
	if (serial)
		unionfs_clear_in_progress_flag(vp, UNIONFS_OPEN_IN_PROGRESS);
	VOP_UNLOCK(vp);

	UNIONFS_INTERNAL_DEBUG("unionfs_advlock: leave (%d)\n", error);

	return error;
}

static int
unionfs_strategy(struct vop_strategy_args *ap)
{
	struct unionfs_node *unp;
	struct vnode *vp;
	int error;

	VI_LOCK(ap->a_vp);
	unp = VTOUNIONFS(ap->a_vp);
	if (unp == NULL) {
		VI_UNLOCK(ap->a_vp);
		return (EIO);
	}
	vp = unp->un_uppervp != NULL ? unp->un_uppervp : unp->un_lowervp;
	vholdnz(vp);
	VI_UNLOCK(ap->a_vp);
	error = VOP_STRATEGY(vp, ap->a_bp);
	vdrop(vp);
	return (error);
}

static int
unionfs_getacl(struct vop_getacl_args *ap)
{
	struct unionfs_node *unp;
	struct vnode   *vp;
	int		error;

	KASSERT_UNIONFS_VNODE(ap->a_vp);

	unp = VTOUNIONFS(ap->a_vp);
	vp = (unp->un_uppervp != NULL ? unp->un_uppervp : unp->un_lowervp);

	UNIONFS_INTERNAL_DEBUG("unionfs_getacl: enter\n");

	error = UNIONFS_FORWARD(ap->a_vp, vp, VOP_GETACL(vp, ap->a_type, ap->a_aclp, ap->a_cred, ap->a_td));

	UNIONFS_INTERNAL_DEBUG("unionfs_getacl: leave (%d)\n", error);

	return (error);
}

static int
unionfs_setacl(struct vop_setacl_args *ap)
{
	struct unionfs_node *unp;
	struct vnode   *uvp;
	struct vnode   *lvp;
	struct thread  *td;
	int		error;

	UNIONFS_INTERNAL_DEBUG("unionfs_setacl: enter\n");

	KASSERT_UNIONFS_VNODE(ap->a_vp);

	error = EROFS;
	unp = VTOUNIONFS(ap->a_vp);
	uvp = unp->un_uppervp;
	lvp = unp->un_lowervp;
	td = ap->a_td;

	if (ap->a_vp->v_mount->mnt_flag & MNT_RDONLY)
		return (EROFS);

	if (uvp == NULL && lvp->v_type == VREG) {
		if ((error = unionfs_copyfile(ap->a_vp, 1, ap->a_cred, td)) != 0)
			return (error);
		unp = VTOUNIONFS(ap->a_vp);
		uvp = unp->un_uppervp;
	}

	if (uvp != NULL) {
		int lkflags;
		unionfs_forward_vop_start(ap->a_vp, uvp, &lkflags);
		error = VOP_SETACL(uvp, ap->a_type, ap->a_aclp, ap->a_cred, td);
		unionfs_forward_vop_finish(ap->a_vp, uvp, lkflags);
	}

	UNIONFS_INTERNAL_DEBUG("unionfs_setacl: leave (%d)\n", error);

	return (error);
}

static int
unionfs_aclcheck(struct vop_aclcheck_args *ap)
{
	struct unionfs_node *unp;
	struct vnode   *vp;
	int		error;

	UNIONFS_INTERNAL_DEBUG("unionfs_aclcheck: enter\n");

	KASSERT_UNIONFS_VNODE(ap->a_vp);

	unp = VTOUNIONFS(ap->a_vp);
	vp = (unp->un_uppervp != NULL ? unp->un_uppervp : unp->un_lowervp);

	error = UNIONFS_FORWARD(ap->a_vp, vp, VOP_ACLCHECK(vp, ap->a_type, ap->a_aclp, ap->a_cred, ap->a_td));

	UNIONFS_INTERNAL_DEBUG("unionfs_aclcheck: leave (%d)\n", error);

	return (error);
}

/* The cache reads un_flag under the interlock without taking this lock. */
static void
unionfs_extattr_flags(struct vnode *vp, unsigned int set, unsigned int clear)
{
	struct unionfs_node *unp;

	ASSERT_VOP_ELOCKED(vp, __func__);
	VI_LOCK(vp);
	unp = VTOUNIONFS(vp);
	unp->un_flag = (unp->un_flag & ~clear) | set;
	VI_UNLOCK(vp);
}

static int
unionfs_openextattr_impl(struct vop_openextattr_args *ap)
{
	struct unionfs_node *unp;
	struct vnode   *vp;
	struct vnode   *tvp;
	int		error;

	KASSERT_UNIONFS_VNODE(ap->a_vp);

	vp = ap->a_vp;
	unp = VTOUNIONFS(vp);
	tvp = (unp->un_uppervp != NULL ? unp->un_uppervp : unp->un_lowervp);

	if ((tvp == unp->un_uppervp && (unp->un_flag & UNIONFS_OPENEXTU)) ||
	    (tvp == unp->un_lowervp && (unp->un_flag & UNIONFS_OPENEXTL)))
		return (EBUSY);

	error = UNIONFS_FORWARD(ap->a_vp, tvp, VOP_OPENEXTATTR(tvp, ap->a_cred, ap->a_td));

	if (error == 0) {
		unp = VTOUNIONFS(vp);
		if (unp != NULL) {
			if (tvp == unp->un_uppervp)
				unionfs_extattr_flags(ap->a_vp, UNIONFS_OPENEXTU, 0);
			else
				unionfs_extattr_flags(ap->a_vp, UNIONFS_OPENEXTL, 0);
		}
	}

	return (error);
}

static int
unionfs_openextattr(struct vop_openextattr_args *ap)
{
	enum unionfs_lkupgrade upgrade;
	struct vnode *vp;
	int error;

	vp = ap->a_vp;
	upgrade = unionfs_upgrade_lock(vp);
	if (upgrade == UNIONFS_LKUPGRADE_DOOMED) {
		unionfs_downgrade_lock(vp, upgrade);
		return (ENOENT);
	}
	error = unionfs_set_in_progress_flag(vp, UNIONFS_EXTATTR_IN_PROGRESS);
	if (error == 0) {
		error = unionfs_openextattr_impl(ap);
		unionfs_clear_in_progress_flag(vp, UNIONFS_EXTATTR_IN_PROGRESS);
	}
	unionfs_downgrade_lock(vp, upgrade);
	return (error);
}

static int
unionfs_closeextattr_impl(struct vop_closeextattr_args *ap)
{
	struct unionfs_node *unp;
	struct vnode   *vp;
	struct vnode   *tvp;
	int		error;

	KASSERT_UNIONFS_VNODE(ap->a_vp);

	vp = ap->a_vp;
	unp = VTOUNIONFS(vp);
	tvp = NULL;

	if (unp->un_flag & UNIONFS_OPENEXTU)
		tvp = unp->un_uppervp;
	else if (unp->un_flag & UNIONFS_OPENEXTL)
		tvp = unp->un_lowervp;

	if (tvp == NULL)
		return (EOPNOTSUPP);

	error = UNIONFS_FORWARD(ap->a_vp, tvp, VOP_CLOSEEXTATTR(tvp, ap->a_commit, ap->a_cred, ap->a_td));

	if (error == 0) {
		unp = VTOUNIONFS(vp);
		if (unp != NULL) {
			if (tvp == unp->un_uppervp)
				unionfs_extattr_flags(ap->a_vp, 0, UNIONFS_OPENEXTU);
			else
				unionfs_extattr_flags(ap->a_vp, 0, UNIONFS_OPENEXTL);
		}
	}

	return (error);
}

static int
unionfs_closeextattr(struct vop_closeextattr_args *ap)
{
	enum unionfs_lkupgrade upgrade;
	struct vnode *vp;
	int error;

	vp = ap->a_vp;
	upgrade = unionfs_upgrade_lock(vp);
	if (upgrade == UNIONFS_LKUPGRADE_DOOMED) {
		unionfs_downgrade_lock(vp, upgrade);
		return (ENOENT);
	}
	error = unionfs_set_in_progress_flag(vp, UNIONFS_EXTATTR_IN_PROGRESS);
	if (error == 0) {
		error = unionfs_closeextattr_impl(ap);
		unionfs_clear_in_progress_flag(vp, UNIONFS_EXTATTR_IN_PROGRESS);
	}
	unionfs_downgrade_lock(vp, upgrade);
	return (error);
}

static int
unionfs_getextattr_impl(struct vop_getextattr_args *ap)
{
	struct unionfs_node *unp;
	struct vnode   *vp;

	KASSERT_UNIONFS_VNODE(ap->a_vp);

	unp = VTOUNIONFS(ap->a_vp);
	vp = NULL;

	if (unp->un_flag & UNIONFS_OPENEXTU)
		vp = unp->un_uppervp;
	else if (unp->un_flag & UNIONFS_OPENEXTL)
		vp = unp->un_lowervp;

	if (vp == NULL)
		return (EOPNOTSUPP);

	return (UNIONFS_FORWARD(ap->a_vp, vp, VOP_GETEXTATTR(vp, ap->a_attrnamespace, ap->a_name,
	    ap->a_uio, ap->a_size, ap->a_cred, ap->a_td)));
}

static int
unionfs_getextattr(struct vop_getextattr_args *ap)
{
	enum unionfs_lkupgrade upgrade;
	struct vnode *vp;
	int error;

	vp = ap->a_vp;
	upgrade = unionfs_upgrade_lock(vp);
	if (upgrade == UNIONFS_LKUPGRADE_DOOMED) {
		unionfs_downgrade_lock(vp, upgrade);
		return (ENOENT);
	}
	error = unionfs_set_in_progress_flag(vp, UNIONFS_EXTATTR_IN_PROGRESS);
	if (error == 0) {
		error = unionfs_getextattr_impl(ap);
		unionfs_clear_in_progress_flag(vp, UNIONFS_EXTATTR_IN_PROGRESS);
	}
	unionfs_downgrade_lock(vp, upgrade);
	return (error);
}

static int
unionfs_setextattr_impl(struct vop_setextattr_args *ap)
{
	struct unionfs_node *unp;
	struct vnode   *uvp;
	struct vnode   *lvp;
	struct vnode   *ovp;
	struct ucred   *cred;
	struct thread  *td;
	int		error;

	KASSERT_UNIONFS_VNODE(ap->a_vp);

	error = EROFS;
	unp = VTOUNIONFS(ap->a_vp);
	uvp = unp->un_uppervp;
	lvp = unp->un_lowervp;
	ovp = NULL;
	cred = ap->a_cred;
	td = ap->a_td;

	UNIONFS_INTERNAL_DEBUG("unionfs_setextattr: enter (un_flag=%x)\n",
	    unp->un_flag);

	if (ap->a_vp->v_mount->mnt_flag & MNT_RDONLY)
		return (EROFS);

	if (unp->un_flag & UNIONFS_OPENEXTU)
		ovp = unp->un_uppervp;
	else if (unp->un_flag & UNIONFS_OPENEXTL)
		ovp = unp->un_lowervp;

	if (ovp == NULL)
		return (EOPNOTSUPP);

	if (ovp == lvp && lvp->v_type == VREG) {
		UNIONFS_FORWARD(ap->a_vp, lvp, VOP_CLOSEEXTATTR(lvp, 0, cred, td));
		if (uvp == NULL &&
		    (error = unionfs_copyfile(ap->a_vp, 1, cred, td)) != 0) {
unionfs_setextattr_reopen:
			unp = VTOUNIONFS(ap->a_vp);
			if (unp != NULL && (unp->un_flag & UNIONFS_OPENEXTL) &&
			    UNIONFS_FORWARD(ap->a_vp, lvp, VOP_OPENEXTATTR(lvp, cred, td))) {
#ifdef DIAGNOSTIC
				panic("unionfs: VOP_OPENEXTATTR failed");
#endif
				unionfs_extattr_flags(ap->a_vp, 0, UNIONFS_OPENEXTL);
			}
			goto unionfs_setextattr_abort;
		}
		unp = VTOUNIONFS(ap->a_vp);
		uvp = unp->un_uppervp;
		if ((error = UNIONFS_FORWARD(ap->a_vp, uvp, VOP_OPENEXTATTR(uvp, cred, td))) != 0)
			goto unionfs_setextattr_reopen;
		unionfs_extattr_flags(ap->a_vp, 0, UNIONFS_OPENEXTL);
		unionfs_extattr_flags(ap->a_vp, UNIONFS_OPENEXTU, 0);
		ovp = uvp;
	}

	if (ovp == uvp) {
		int lkflags;
		unionfs_forward_vop_start(ap->a_vp, ovp, &lkflags);
		error = VOP_SETEXTATTR(ovp, ap->a_attrnamespace, ap->a_name,
		    ap->a_uio, cred, td);
		unionfs_forward_vop_finish(ap->a_vp, ovp, lkflags);
	}

unionfs_setextattr_abort:
	UNIONFS_INTERNAL_DEBUG("unionfs_setextattr: leave (%d)\n", error);

	return (error);
}

static int
unionfs_setextattr(struct vop_setextattr_args *ap)
{
	enum unionfs_lkupgrade upgrade;
	struct vnode *vp;
	int error;

	vp = ap->a_vp;
	upgrade = unionfs_upgrade_lock(vp);
	if (upgrade == UNIONFS_LKUPGRADE_DOOMED) {
		unionfs_downgrade_lock(vp, upgrade);
		return (ENOENT);
	}
	error = unionfs_set_in_progress_flag(vp, UNIONFS_EXTATTR_IN_PROGRESS);
	if (error == 0) {
		error = unionfs_setextattr_impl(ap);
		unionfs_clear_in_progress_flag(vp, UNIONFS_EXTATTR_IN_PROGRESS);
	}
	unionfs_downgrade_lock(vp, upgrade);
	return (error);
}

static int
unionfs_listextattr_impl(struct vop_listextattr_args *ap)
{
	struct unionfs_node *unp;
	struct vnode *vp;

	KASSERT_UNIONFS_VNODE(ap->a_vp);

	unp = VTOUNIONFS(ap->a_vp);
	vp = NULL;

	if (unp->un_flag & UNIONFS_OPENEXTU)
		vp = unp->un_uppervp;
	else if (unp->un_flag & UNIONFS_OPENEXTL)
		vp = unp->un_lowervp;

	if (vp == NULL)
		return (EOPNOTSUPP);

	return (UNIONFS_FORWARD(ap->a_vp, vp, VOP_LISTEXTATTR(vp, ap->a_attrnamespace, ap->a_uio,
	    ap->a_size, ap->a_cred, ap->a_td)));
}

static int
unionfs_listextattr(struct vop_listextattr_args *ap)
{
	enum unionfs_lkupgrade upgrade;
	struct vnode *vp;
	int error;

	vp = ap->a_vp;
	upgrade = unionfs_upgrade_lock(vp);
	if (upgrade == UNIONFS_LKUPGRADE_DOOMED) {
		unionfs_downgrade_lock(vp, upgrade);
		return (ENOENT);
	}
	error = unionfs_set_in_progress_flag(vp, UNIONFS_EXTATTR_IN_PROGRESS);
	if (error == 0) {
		error = unionfs_listextattr_impl(ap);
		unionfs_clear_in_progress_flag(vp, UNIONFS_EXTATTR_IN_PROGRESS);
	}
	unionfs_downgrade_lock(vp, upgrade);
	return (error);
}

static int
unionfs_deleteextattr_impl(struct vop_deleteextattr_args *ap)
{
	struct unionfs_node *unp;
	struct vnode   *uvp;
	struct vnode   *lvp;
	struct vnode   *ovp;
	struct ucred   *cred;
	struct thread  *td;
	int		error;

	KASSERT_UNIONFS_VNODE(ap->a_vp);

	error = EROFS;
	unp = VTOUNIONFS(ap->a_vp);
	uvp = unp->un_uppervp;
	lvp = unp->un_lowervp;
	ovp = NULL;
	cred = ap->a_cred;
	td = ap->a_td;

	UNIONFS_INTERNAL_DEBUG("unionfs_deleteextattr: enter (un_flag=%x)\n",
	    unp->un_flag);

	if (ap->a_vp->v_mount->mnt_flag & MNT_RDONLY)
		return (EROFS);

	if (unp->un_flag & UNIONFS_OPENEXTU)
		ovp = unp->un_uppervp;
	else if (unp->un_flag & UNIONFS_OPENEXTL)
		ovp = unp->un_lowervp;

	if (ovp == NULL)
		return (EOPNOTSUPP);

	if (ovp == lvp && lvp->v_type == VREG) {
		UNIONFS_FORWARD(ap->a_vp, lvp, VOP_CLOSEEXTATTR(lvp, 0, cred, td));
		if (uvp == NULL &&
		    (error = unionfs_copyfile(ap->a_vp, 1, cred, td)) != 0) {
unionfs_deleteextattr_reopen:
			unp = VTOUNIONFS(ap->a_vp);
			if (unp != NULL && (unp->un_flag & UNIONFS_OPENEXTL) &&
			    UNIONFS_FORWARD(ap->a_vp, lvp, VOP_OPENEXTATTR(lvp, cred, td))) {
#ifdef DIAGNOSTIC
				panic("unionfs: VOP_OPENEXTATTR failed");
#endif
				unionfs_extattr_flags(ap->a_vp, 0, UNIONFS_OPENEXTL);
			}
			goto unionfs_deleteextattr_abort;
		}
		unp = VTOUNIONFS(ap->a_vp);
		uvp = unp->un_uppervp;
		if ((error = UNIONFS_FORWARD(ap->a_vp, uvp, VOP_OPENEXTATTR(uvp, cred, td))) != 0)
			goto unionfs_deleteextattr_reopen;
		unionfs_extattr_flags(ap->a_vp, 0, UNIONFS_OPENEXTL);
		unionfs_extattr_flags(ap->a_vp, UNIONFS_OPENEXTU, 0);
		ovp = uvp;
	}

	if (ovp == uvp)
		error = UNIONFS_FORWARD(ap->a_vp, ovp,
		    VOP_DELETEEXTATTR(ovp, ap->a_attrnamespace, ap->a_name,
		    ap->a_cred, ap->a_td));

unionfs_deleteextattr_abort:
	UNIONFS_INTERNAL_DEBUG("unionfs_deleteextattr: leave (%d)\n", error);

	return (error);
}

static int
unionfs_deleteextattr(struct vop_deleteextattr_args *ap)
{
	enum unionfs_lkupgrade upgrade;
	struct vnode *vp;
	int error;

	vp = ap->a_vp;
	upgrade = unionfs_upgrade_lock(vp);
	if (upgrade == UNIONFS_LKUPGRADE_DOOMED) {
		unionfs_downgrade_lock(vp, upgrade);
		return (ENOENT);
	}
	error = unionfs_set_in_progress_flag(vp, UNIONFS_EXTATTR_IN_PROGRESS);
	if (error == 0) {
		error = unionfs_deleteextattr_impl(ap);
		unionfs_clear_in_progress_flag(vp, UNIONFS_EXTATTR_IN_PROGRESS);
	}
	unionfs_downgrade_lock(vp, upgrade);
	return (error);
}

static int
unionfs_setlabel(struct vop_setlabel_args *ap)
{
	struct unionfs_node *unp;
	struct vnode   *uvp;
	struct vnode   *lvp;
	struct thread  *td;
	int		error;

	UNIONFS_INTERNAL_DEBUG("unionfs_setlabel: enter\n");

	KASSERT_UNIONFS_VNODE(ap->a_vp);

	error = EROFS;
	unp = VTOUNIONFS(ap->a_vp);
	uvp = unp->un_uppervp;
	lvp = unp->un_lowervp;
	td = ap->a_td;

	if (ap->a_vp->v_mount->mnt_flag & MNT_RDONLY)
		return (EROFS);

	if (uvp == NULL && lvp->v_type == VREG) {
		if ((error = unionfs_copyfile(ap->a_vp, 1, ap->a_cred, td)) != 0)
			return (error);
		unp = VTOUNIONFS(ap->a_vp);
		uvp = unp->un_uppervp;
	}

	if (uvp != NULL)
		error = UNIONFS_FORWARD(ap->a_vp, uvp,
		    VOP_SETLABEL(uvp, ap->a_label, ap->a_cred, td));

	UNIONFS_INTERNAL_DEBUG("unionfs_setlabel: leave (%d)\n", error);

	return (error);
}

static int
unionfs_vptofh(struct vop_vptofh_args *ap)
{
	return (EOPNOTSUPP);
}

static int
unionfs_add_writecount(struct vop_add_writecount_args *ap)
{
	struct vnode *tvp, *vp;
	struct unionfs_node *unp;
	int error, writerefs __diagused;

	vp = ap->a_vp;
	unp = VTOUNIONFS(vp);
	if (unp == NULL)
		return (vop_stdadd_writecount_nomsync(ap));
	tvp = unp->un_uppervp;
	/* A lower-only FIFO is opened in place; it is never copied up. */
	if (tvp == NULL && vp->v_type == VFIFO)
		tvp = unp->un_lowervp;
	KASSERT(tvp != NULL,
	    ("%s: adding write ref without a writable backing vnode", __func__));
	/*
	 * The public lock already owns the regular-file/FIFO backing locks.
	 * This path must not sleep: a stock upper nullfs holds its interlock.
	 */
	ASSERT_VOP_LOCKED(tvp, __func__);
	error = VOP_ADD_WRITECOUNT(tvp, ap->a_inc);
	if (error != 0)
		return (error);
	/*
	 * We need to track the write refs we've passed to the underlying
	 * vnodes so that we can undo them in case we are forcibly unmounted.
	 */
	writerefs = atomic_fetchadd_int(&vp->v_writecount, ap->a_inc);
	/* text refs are bypassed to lowervp */
	VNASSERT(writerefs >= 0, vp,
	    ("%s: invalid write count %d", __func__, writerefs));
	VNASSERT(writerefs + ap->a_inc >= 0, vp,
	    ("%s: invalid write count inc %d + %d", __func__,
	    writerefs, ap->a_inc));
	return (0);
}

static int
unionfs_vput_pair(struct vop_vput_pair_args *ap)
{
	/* Stable private locks need no backing-vnode lock handover. */
	return (vop_stdvput_pair(ap));
}

static int
unionfs_set_text(struct vop_set_text_args *ap)
{
	struct vnode *tvp;
	struct unionfs_node *unp;
	int error;

	/*
	 * We assume text refs are managed against lvp/uvp through the
	 * executable mapping backed by its VM object.  We therefore don't
	 * need to track leased text refs in the case of a forcible unmount.
	 */
	unp = VTOUNIONFS(ap->a_vp);
	ASSERT_VOP_LOCKED(ap->a_vp, __func__);
	tvp = unp->un_uppervp != NULL ? unp->un_uppervp : unp->un_lowervp;
	error = UNIONFS_FORWARD(ap->a_vp, tvp, VOP_SET_TEXT(tvp));
	return (error);
}

static int
unionfs_unset_text(struct vop_unset_text_args *ap)
{
	struct vnode *tvp;
	struct unionfs_node *unp;

	ASSERT_VOP_LOCKED(ap->a_vp, __func__);
	unp = VTOUNIONFS(ap->a_vp);
	tvp = unp->un_uppervp != NULL ? unp->un_uppervp : unp->un_lowervp;
	UNIONFS_FORWARD_VOID(ap->a_vp, tvp, VOP_UNSET_TEXT_CHECKED(tvp));
	return (0);
}

static int
unionfs_unp_bind(struct vop_unp_bind_args *ap)
{
	struct vnode *tvp;
	struct unionfs_node *unp;

	ASSERT_VOP_LOCKED(ap->a_vp, __func__);
	unp = VTOUNIONFS(ap->a_vp);
	tvp = unp->un_uppervp != NULL ? unp->un_uppervp : unp->un_lowervp;
	/* uipc_bindat() holds the PCB mutex: do not drop/reacquire locks. */
	ASSERT_VOP_ELOCKED(tvp, __func__);
	VOP_UNP_BIND(tvp, ap->a_unpcb);
	return (0);
}

static int
unionfs_unp_connect(struct vop_unp_connect_args *ap)
{
	struct vnode *tvp;
	struct unionfs_node *unp;

	ASSERT_VOP_LOCKED(ap->a_vp, __func__);
	unp = VTOUNIONFS(ap->a_vp);
	tvp = unp->un_uppervp != NULL ? unp->un_uppervp : unp->un_lowervp;
	/* The caller holds an unp vnode-pool mutex here. */
	ASSERT_VOP_LOCKED(tvp, __func__);
	VOP_UNP_CONNECT(tvp, ap->a_unpcb);
	return (0);
}

static int
unionfs_unp_detach(struct vop_unp_detach_args *ap)
{
	struct vnode *tvp;
	struct unionfs_node *unp;

	tvp = NULL;
	/*
	 * VOP_UNP_DETACH() is not guaranteed to be called with the unionfs
	 * vnode locked, so we take the interlock to prevent a concurrent
	 * unmount from freeing the unionfs private data.
	 */
	VI_LOCK(ap->a_vp);
	unp = VTOUNIONFS(ap->a_vp);
	if (unp != NULL) {
		tvp = unp->un_uppervp != NULL ?
		    unp->un_uppervp : unp->un_lowervp;
		/*
		 * Hold the target vnode to prevent a concurrent unionfs
		 * unmount from causing it to be recycled once the interlock
		 * is dropped.
		 */
		vholdnz(tvp);
	}
	VI_UNLOCK(ap->a_vp);
	if (tvp != NULL) {
		VOP_UNP_DETACH(tvp);
		vdrop(tvp);
	}
	return (0);
}

struct vop_vector unionfs_vnodeops = {
	.vop_default =		&default_vnodeops,

	.vop_access =		unionfs_access,
	.vop_aclcheck =		unionfs_aclcheck,
	.vop_advlock =		unionfs_advlock,
	.vop_bmap =		VOP_EOPNOTSUPP,
	.vop_cachedlookup =	unionfs_lookup,
	.vop_close =		unionfs_close,
	.vop_closeextattr =	unionfs_closeextattr,
	.vop_create =		unionfs_create,
	.vop_deleteextattr =	unionfs_deleteextattr,
	.vop_fsync =		unionfs_fsync,
	.vop_getacl =		unionfs_getacl,
	.vop_getattr =		unionfs_getattr,
	.vop_getextattr =	unionfs_getextattr,
	.vop_getwritemount =	unionfs_getwritemount,
	.vop_getlowvnode =	unionfs_getlowvnode,
	.vop_inactive =		unionfs_inactive,
	.vop_need_inactive =	vop_stdneed_inactive,
	.vop_islocked =		vop_stdislocked,
	.vop_ioctl =		unionfs_ioctl,
	.vop_link =		unionfs_link,
	.vop_listextattr =	unionfs_listextattr,
	.vop_lock1 =		unionfs_lock,
	.vop_lookup =		unionfs_lookup_vop,
	.vop_mkdir =		unionfs_mkdir,
	.vop_mknod =		unionfs_mknod,
	.vop_open =		unionfs_open,
	.vop_openextattr =	unionfs_openextattr,
	.vop_pathconf =		unionfs_pathconf,
	.vop_poll =		unionfs_poll,
	.vop_print =		unionfs_print,
	.vop_read =		unionfs_read,
	.vop_readdir =		unionfs_readdir,
	.vop_readlink =		unionfs_readlink,
	.vop_reclaim =		unionfs_reclaim,
	.vop_remove =		unionfs_remove,
	.vop_rename =		unionfs_rename,
	.vop_rmdir =		unionfs_rmdir,
	.vop_setacl =		unionfs_setacl,
	.vop_setattr =		unionfs_setattr,
	.vop_setextattr =	unionfs_setextattr,
	.vop_setlabel =		unionfs_setlabel,
	.vop_strategy =		unionfs_strategy,
	.vop_symlink =		unionfs_symlink,
	.vop_unlock =		unionfs_unlock,
	.vop_whiteout =		unionfs_whiteout,
	.vop_write =		unionfs_write,
	.vop_vptofh =		unionfs_vptofh,
	.vop_add_writecount =	unionfs_add_writecount,
	.vop_vput_pair =	unionfs_vput_pair,
	.vop_set_text =		unionfs_set_text,
	.vop_unset_text =	unionfs_unset_text,
	.vop_unp_bind =		unionfs_unp_bind,
	.vop_unp_connect =	unionfs_unp_connect,
	.vop_unp_detach =	unionfs_unp_detach,
	.vop_copy_file_range =	vop_stdcopy_file_range,
};
VFS_VOP_VECTOR_REGISTER(unionfs_vnodeops);
