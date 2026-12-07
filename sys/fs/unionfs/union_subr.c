/*-
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Copyright (c) 1994 Jan-Simon Pendry
 * Copyright (c) 1994
 *	The Regents of the University of California.  All rights reserved.
 * Copyright (c) 2005, 2006, 2012 Masanori Ozawa <ozawa@ongs.co.jp>, ONGS Inc.
 * Copyright (c) 2006, 2012 Daichi Goto <daichi@freebsd.org>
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
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/ktr.h>
#include <sys/lock.h>
#include <sys/mutex.h>
#include <sys/malloc.h>
#include <sys/mount.h>
#include <sys/namei.h>
#include <sys/proc.h>
#include <sys/vnode.h>
#include <sys/dirent.h>
#include <sys/fcntl.h>
#include <sys/filedesc.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/resourcevar.h>

#include <machine/atomic.h>

#include <security/mac/mac_framework.h>

#include <vm/uma.h>

#include <fs/unionfs/union.h>

#define NUNIONFSNODECACHE 16
#define UNIONFSHASHMASK (NUNIONFSNODECACHE - 1)

static MALLOC_DEFINE(M_UNIONFSHASH, "UNIONFS hash", "UNIONFS hash table");
MALLOC_DEFINE(M_UNIONFSNODE, "UNIONFS node", "UNIONFS vnode private part");
MALLOC_DEFINE(M_UNIONFSPATH, "UNIONFS path", "UNIONFS path private part");

unsigned int unionfs_ndeferred = 0;
SYSCTL_UINT(_vfs, OID_AUTO, unionfs_ndeferred, CTLFLAG_RD,
    &unionfs_ndeferred, 0, "unionfs parent references released with deferred inactive");


/*
 * Initialize
 */
int
unionfs_init(struct vfsconf *vfsp)
{
	UNIONFSDEBUG("unionfs_init\n");	/* printed during system boot */
	return (0);
}

/*
 * Uninitialize
 */
int
unionfs_uninit(struct vfsconf *vfsp)
{
	return (0);
}

static struct unionfs_node_hashhead *
unionfs_get_hashhead(struct vnode *dvp, struct vnode *lookup)
{
	struct unionfs_node *unp;

	unp = VTOUNIONFS(dvp);

	return (&(unp->un_hashtbl[vfs_hash_index(lookup) & UNIONFSHASHMASK]));
}

/*
 * Attempt to lookup a cached unionfs vnode by upper/lower vp
 * from dvp, with dvp's interlock held.
 */
static struct vnode *
unionfs_get_cached_vnode_locked(struct vnode *lookup, struct vnode *dvp,
    struct vnode *uppervp, const char *path, int pathlen)
{
	struct unionfs_node *unp;
	struct unionfs_node_hashhead *hd;
	struct vnode *vp;

	hd = unionfs_get_hashhead(dvp, lookup);

	LIST_FOREACH(unp, hd, un_hash) {
		if (unp->un_uppervp == lookup ||
		    unp->un_lowervp == lookup) {
			/* Upper hits must match the current upper lookup result. */
			if (unp->un_uppervp != NULL && unp->un_uppervp != uppervp)
				continue;
			/* Distinct hardlink names need independent copy-up paths. */
			if (lookup->v_type != VDIR &&
			    (path == NULL || unp->un_path == NULL ||
			    pathlen != unp->un_pathlen ||
			    bcmp(path, unp->un_path, pathlen) != 0))
				continue;
			vp = UNIONFSTOV(unp);
			VI_LOCK_FLAGS(vp, MTX_DUPOK);
			if (uppervp != NULL && unp->un_uppervp == NULL &&
			    (unp->un_flag & UNIONFS_COPY_IN_PROGRESS) == 0) {
				VI_UNLOCK(vp);
				continue;
			}
			vp->v_iflag &= ~VI_OWEINACT;
			/*
			 * Reuse an inactivating vnode.  The caller takes its private
			 * lock (or waits with the parent unlocked), so inactive can
			 * finish before use.  Creating another alias here can race
			 * the old vnode's still-published reverse namecache entry.
			 */
			if (VN_IS_DOOMED(vp)) {
				VI_UNLOCK(vp);
				vp = NULL;
			} else {
				vrefl(vp);
				VI_UNLOCK(vp);
			}
			return (vp);
		}
	}

	return (NULL);
}


/*
 * Get the cached vnode.
 */
static struct vnode *
unionfs_get_cached_vnode(struct vnode *uvp, struct vnode *lvp,
    struct vnode *dvp, const char *path, int pathlen)
{
	struct vnode *vp;

	vp = NULL;
	VI_LOCK(dvp);
	if (uvp != NULL)
		vp = unionfs_get_cached_vnode_locked(uvp, dvp, uvp, path,
		    pathlen);
	/* Copy-up may have created the upper without installing it yet. */
	if (vp == NULL && lvp != NULL)
		vp = unionfs_get_cached_vnode_locked(lvp, dvp, uvp, path,
		    pathlen);
	VI_UNLOCK(dvp);

	return (vp);
}

/*
 * Add the new vnode into cache.
 */
static struct vnode *
unionfs_ins_cached_vnode(struct unionfs_node *uncp,
    struct vnode *dvp)
{
	struct unionfs_node_hashhead *hd;
	struct vnode *vp;

	vp = NULL;
	if (UNIONFSTOV(uncp)->v_type != VDIR && uncp->un_path == NULL)
		return (NULL);
	VI_LOCK(dvp);
	if (uncp->un_uppervp != NULL) {
		ASSERT_VOP_ELOCKED(UNIONFSTOV(uncp), __func__);
		vp = unionfs_get_cached_vnode_locked(uncp->un_uppervp, dvp,
		    uncp->un_uppervp, uncp->un_path, uncp->un_pathlen);
	} else if (uncp->un_lowervp != NULL) {
		ASSERT_VOP_ELOCKED(UNIONFSTOV(uncp), __func__);
		vp = unionfs_get_cached_vnode_locked(uncp->un_lowervp, dvp,
		    NULL, uncp->un_path, uncp->un_pathlen);
	}
	if (vp == NULL) {
		hd = unionfs_get_hashhead(dvp, (uncp->un_uppervp != NULL ?
						uncp->un_uppervp : uncp->un_lowervp));
		LIST_INSERT_HEAD(hd, uncp, un_hash);
	}
	VI_UNLOCK(dvp);

	return (vp);
}

/*
 * Remove the vnode.
 */
static void
unionfs_rem_cached_vnode(struct unionfs_node *unp, struct vnode *dvp)
{
	KASSERT(unp != NULL, ("%s: null node", __func__));
	KASSERT(dvp != NULL,
		("%s: null parent vnode", __func__));

	VI_LOCK(dvp);
	if (unp->un_hash.le_prev != NULL) {
		LIST_REMOVE(unp, un_hash);
		unp->un_hash.le_next = NULL;
		unp->un_hash.le_prev = NULL;
	}
	VI_UNLOCK(dvp);
}

/*
 * Discard a partially constructed node and the references taken for it.
 * vp_locked says whether its private vnode lock is held.
 */
static void
unionfs_nodeget_cleanup(struct vnode *vp, struct unionfs_node *unp,
    bool vp_locked)
{

	/*
	 * Lock and reset the default vnode lock; vgone() expects a locked
	 * vnode, and we're going to reset the vnode ops.
	 */
	if (!vp_locked &&
	    lockmgr(&vp->v_lock, LK_EXCLUSIVE | LK_NOWAIT, NULL) != 0)
		panic("%s: private vnode lock busy", __func__);

	/*
	 * Clear out private data and reset the vnode ops to avoid use of
	 * unionfs vnode ops on a partially constructed vnode.
	 */
	if (vp_locked)
		unionfs_backing_unlock(vp);
	VI_LOCK(vp);
	vp->v_data = NULL;
	vp->v_vnlock = &vp->v_lock;
	vp->v_op = &dead_vnodeops;
	VI_UNLOCK(vp);
	vgone(vp);
	vput(vp);

	if (unp->un_dvp != NULL)
		vrele_defer(unp->un_dvp);
	if (unp->un_uppervp != NULL)
		vrele_defer(unp->un_uppervp);
	if (unp->un_lowervp != NULL)
		vrele_defer(unp->un_lowervp);
	if (unp->un_hashtbl != NULL)
		hashdestroy(unp->un_hashtbl, M_UNIONFSHASH, UNIONFSHASHMASK);
	free(unp->un_path, M_UNIONFSPATH);
	free(unp, M_UNIONFSNODE);
}

/*
 * A lookup must start again if acquiring the child required dropping its
 * parent lock.  Wait with the parent unlocked, then restore its lock.
 * Cached children carry a reference which must also be dropped here.
 */
static int
unionfs_nodeget_retry(struct vnode *dvp, struct vnode *vp, int lkflags,
    bool release)
{

	ASSERT_VOP_ELOCKED(dvp, __func__);
	VOP_UNLOCK(dvp);
	vn_lock(vp, (lkflags & LK_TYPE_MASK) | LK_RETRY);
	if (release)
		vput(vp);
	else
		VOP_UNLOCK(vp);
	vn_lock(dvp, LK_EXCLUSIVE | LK_RETRY);
	return (VN_IS_DOOMED(dvp) ? ENOENT : ERELOOKUP);
}

static int
unionfs_nodeget_cached_lock(struct vnode *vp, struct vnode *dvp, int lkflags,
    bool can_retry)
{
	int error;

	if (lkflags == 0)
		return (0);
	if (!can_retry) {
		vn_lock(vp, lkflags | LK_RETRY);
		return (0);
	}
	error = vn_lock(vp, lkflags | LK_NOWAIT);
	if (error == 0)
		return (0);
	return (unionfs_nodeget_retry(dvp, vp, lkflags, true));
}

/*
 * Make a new or get existing unionfs node.
 *
 * The referenced backing vnodes are unlocked.  The resulting unionfs
 * vnode keeps its own private lock; regular files, FIFOs and sockets also
 * lock their backings.  With dvp non-NULL, the private parent lock must be held.
 * Only lookup callers may set can_retry: an ERELOOKUP after a create
 * operation could expose a completed namespace change as a failure.
 * A lookup with a locked parent can return ERELOOKUP after contention.
 * The parent is locked and *vpp is NULL on that return.
 */
int
unionfs_nodeget(struct mount *mp, struct vnode *uppervp,
    struct vnode *lowervp, struct vnode *dvp, struct vnode **vpp,
    struct componentname *cnp, bool can_retry)
{
	char	       *path;
	struct unionfs_mount *ump;
	struct unionfs_node *unp;
	struct vnode   *vp, *cvp;
	u_long		hashmask;
	int		error;
	int		lkflags;
	__enum_uint8(vtype)	vt;

	error = 0;
	ump = MOUNTTOUNIONFSMOUNT(mp);
	lkflags = (cnp ? cnp->cn_lkflags : 0);
	path = (cnp ? cnp->cn_nameptr : NULL);
	*vpp = NULL;
	/* A cached lower-only alias can also match an upper being copied. */
	can_retry = can_retry && dvp != NULL && cnp != NULL;

	if (uppervp == NULL && lowervp == NULL)
		panic("%s: upper and lower are both null", __func__);

	vt = (uppervp != NULL ? uppervp->v_type : lowervp->v_type);

	/* Non-directory cache keys need the name even before the leaf. */
	if (cnp && vt == VDIR && !(cnp->cn_flags & ISLASTCN))
		path = NULL;

	/* check the cache */
	if (dvp != NULL) {
		vp = unionfs_get_cached_vnode(uppervp, lowervp, dvp,
		    path, cnp != NULL ? cnp->cn_namelen : 0);
		if (vp != NULL) {
			error = unionfs_nodeget_cached_lock(vp, dvp, lkflags,
			    can_retry);
			if (error == 0)
				*vpp = vp;
			return (error);
		}
	}

	unp = malloc(sizeof(struct unionfs_node),
	    M_UNIONFSNODE, M_WAITOK | M_ZERO);

	error = getnewvnode("unionfs", mp, &unionfs_vnodeops, &vp);
	if (error != 0) {
		free(unp, M_UNIONFSNODE);
		return (error);
	}
	if (dvp != NULL)
		vref(dvp);
	if (uppervp != NULL)
		vref(uppervp);
	if (lowervp != NULL)
		vref(lowervp);

	if (vt == VDIR) {
		unp->un_hashtbl = hashinit(NUNIONFSNODECACHE, M_UNIONFSHASH,
		    &hashmask);
		KASSERT(hashmask == UNIONFSHASHMASK,
		    ("unexpected unionfs hash mask 0x%lx", hashmask));
	}

	unp->un_vnode = vp;
	unp->un_uppervp = uppervp;
	unp->un_lowervp = lowervp;
	unp->un_dvp = dvp;

	if (path != NULL) {
		unp->un_path = malloc(cnp->cn_namelen + 1,
		    M_UNIONFSPATH, M_WAITOK | M_ZERO);
		bcopy(cnp->cn_nameptr, unp->un_path, cnp->cn_namelen);
		unp->un_path[cnp->cn_namelen] = '\0';
		unp->un_pathlen = cnp->cn_namelen;
	}
	vp->v_type = vt;
	vp->v_data = unp;

	/*
	 * TODO: This is an imperfect check, as there's no guarantee that
	 * the underlying filesystems will always return vnode pointers
	 * for the root inodes that match our cached values.  To reduce
	 * the likelihood of failure, for example in the case where either
	 * vnode has been forcibly doomed, we check both pointers and set
	 * VV_ROOT if either matches.
	 */
	if (ump->um_uppervp == uppervp || ump->um_lowervp == lowervp)
		vp->v_vflag |= VV_ROOT;
	KASSERT(dvp != NULL || (vp->v_vflag & VV_ROOT) != 0,
	    ("%s: NULL dvp for non-root vp %p", __func__, vp));


	/* A fresh vnode has an uncontended, permanent private lock. */
	vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
	error = insmntque1(vp, mp);
	if (error != 0) {
		unionfs_nodeget_cleanup(vp, unp, true);
		return (error);
	}
	/*
	 * lowervp and uppervp should only be doomed by a forced unmount of
	 * their respective filesystems, but that can only happen if the
	 * unionfs instance is first unmounted.  We also effectively hold the
	 * lock on the new unionfs vnode at this point.  Therefore, if a
	 * unionfs umount has not yet reached the point at which the above
	 * insmntque1() would fail, then its vflush() call will end up
	 * blocked on our vnode lock, effectively also preventing unmount
	 * of the underlying filesystems.
	 */
	VNASSERT(lowervp == NULL || !VN_IS_DOOMED(lowervp), vp,
	    ("%s: doomed lowervp %p", __func__, lowervp));
	VNASSERT(uppervp == NULL || !VN_IS_DOOMED(uppervp), vp,
	    ("%s: doomed uppervp %p", __func__, uppervp));

	vn_set_state(vp, VSTATE_CONSTRUCTED);

	cvp = NULL;
	if (dvp != NULL)
		cvp = unionfs_ins_cached_vnode(unp, dvp);
	if (cvp != NULL) {
		unionfs_nodeget_cleanup(vp, unp, true);
		error = unionfs_nodeget_cached_lock(cvp, dvp, lkflags,
		    can_retry);
		if (error == 0)
			*vpp = cvp;
		return (error);
	}
	*vpp = vp;

	if ((lkflags & LK_SHARED) != 0)
		vn_lock(vp, LK_DOWNGRADE);
	else if ((lkflags & LK_EXCLUSIVE) == 0)
		VOP_UNLOCK(vp);

	return (0);
}

/*
 * Clean up the unionfs node.
 */
void
unionfs_noderem(struct vnode *vp)
{
	struct unionfs_node *unp, *unp_t1, *unp_t2;
	struct unionfs_node_hashhead *hd;
	struct unionfs_node_status *unsp, *unsp_tmp;
	struct vnode   *lvp;
	struct vnode   *uvp;
	struct vnode   *dvp;
	struct vnode   *writevp;
	int		count;
	int		writerefs;

	ASSERT_VOP_ELOCKED(vp, __func__);
	VNASSERT(vp->v_vnlock == &vp->v_lock, vp,
	    ("%s: non-private unionfs lock", __func__));
	unp = VTOUNIONFS(vp);
	VNASSERT(unp != NULL, vp, ("%s: already reclaimed", __func__));
	while (unp->un_forward != 0 ||
	    (unp->un_flag & (UNIONFS_COPY_IN_PROGRESS |
	    UNIONFS_LOOKUP_IN_PROGRESS | UNIONFS_OPEN_IN_PROGRESS |
	    UNIONFS_EXTATTR_IN_PROGRESS)) != 0) {
		VI_LOCK(vp);
		VOP_UNLOCK(vp);
		msleep(vp, VI_MTX(vp), PVFS | PDROP, "uniondrain", 0);
		vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
		unp = VTOUNIONFS(vp);
	}
	lvp = unp->un_lowervp;
	uvp = unp->un_uppervp;
	dvp = unp->un_dvp;
	unionfs_backing_unlock(vp);
	/*
	 * Use the interlock to protect the clearing of v_data to
	 * prevent faults in unionfs_lock().
	 */
	VI_LOCK(vp);
	unp->un_lowervp = unp->un_uppervp = NULL;
	vp->v_vnlock = &(vp->v_lock);
	vp->v_data = NULL;
	vp->v_object = NULL;
	if (unp->un_hashtbl != NULL) {
		/*
		 * Clear out any cached child vnodes.  This should only
		 * be necessary during forced unmount, when the vnode may
		 * be reclaimed with a non-zero use count.  Otherwise the
		 * reference held by each child should prevent reclamation.
		 */
		for (count = 0; count <= UNIONFSHASHMASK; count++) {
			hd = unp->un_hashtbl + count;
			LIST_FOREACH_SAFE(unp_t1, hd, un_hash, unp_t2) {
				LIST_REMOVE(unp_t1, un_hash);
				unp_t1->un_hash.le_next = NULL;
				unp_t1->un_hash.le_prev = NULL;
			}
		}
	}
	VI_UNLOCK(vp);

	writerefs = atomic_load_int(&vp->v_writecount);
	VNASSERT(writerefs >= 0, vp,
	    ("%s: write count %d, unexpected text ref", __func__, writerefs));
	/*
	 * Undo write references leased to the backing vnode on forced reclaim.
	 * Regular files use upper; a lower-only FIFO stays on lower.
	 */
	if (writerefs > 0) {
		int mode;

		writevp = uvp;
		if (writevp == NULL && vp->v_type == VFIFO)
			writevp = lvp;
		VNASSERT(writevp != NULL, vp,
		    ("%s: write reference without backing vnode", __func__));
		unionfs_forward_vop_start(vp, writevp, &mode);
		VOP_ADD_WRITECOUNT(writevp, -writerefs);
		unionfs_forward_vop_finish(vp, writevp, mode);
	}
	if (uvp != NULL)
		vrele_defer(uvp);
	if (lvp != NULL)
		vrele_defer(lvp);

	if (dvp != NULL)
		unionfs_rem_cached_vnode(unp, dvp);

	if (unp->un_path != NULL) {
		free(unp->un_path, M_UNIONFSPATH);
		unp->un_path = NULL;
		unp->un_pathlen = 0;
	}

	if (unp->un_hashtbl != NULL) {
		hashdestroy(unp->un_hashtbl, M_UNIONFSHASH, UNIONFSHASHMASK);
	}

	LIST_FOREACH_SAFE(unsp, &(unp->un_unshead), uns_list, unsp_tmp) {
		LIST_REMOVE(unsp, uns_list);
		free(unsp, M_TEMP);
	}
	if (dvp != NULL) {
		vrele_defer(dvp);
		atomic_add_int(&unionfs_ndeferred, 1);
	}
	free(unp, M_UNIONFSNODE);
}

/*
 * Find the unionfs node status object for the vnode corresponding to unp,
 * for the process that owns td.  Return NULL if no such object exists.
 */
struct unionfs_node_status *
unionfs_find_node_status(struct unionfs_node *unp, struct thread *td)
{
	struct unionfs_node_status *unsp;
	pid_t pid;

	MPASS(td != NULL);
	pid = td->td_proc->p_pid;

	ASSERT_VOP_ELOCKED(UNIONFSTOV(unp), __func__);

	LIST_FOREACH(unsp, &(unp->un_unshead), uns_list) {
		if (unsp->uns_pid == pid) {
			return (unsp);
		}
	}

	return (NULL);
}

/*
 * Get the unionfs node status object for the vnode corresponding to unp,
 * for the process that owns td.  Allocate a new status object if one
 * does not already exist.
 */
void
unionfs_get_node_status(struct unionfs_node *unp, struct thread *td,
    struct unionfs_node_status **unspp)
{
	struct unionfs_node_status *unsp;
	pid_t pid;

	MPASS(td != NULL);
	pid = td->td_proc->p_pid;

	KASSERT(NULL != unspp, ("%s: NULL status", __func__));
	unsp = unionfs_find_node_status(unp, td);
	if (unsp == NULL) {
		/* create a new unionfs node status */
		unsp = malloc(sizeof(struct unionfs_node_status),
		    M_TEMP, M_WAITOK | M_ZERO);

		unsp->uns_pid = pid;
		LIST_INSERT_HEAD(&(unp->un_unshead), unsp, uns_list);
	}

	*unspp = unsp;
}

/*
 * Remove the unionfs node status, if you can.
 * You need exclusive lock this vnode.
 */
void
unionfs_tryrem_node_status(struct unionfs_node *unp,
    struct unionfs_node_status *unsp)
{
	KASSERT(NULL != unsp, ("%s: NULL status", __func__));
	ASSERT_VOP_ELOCKED(UNIONFSTOV(unp), __func__);

	if (0 < unsp->uns_lower_opencnt || 0 < unsp->uns_upper_opencnt)
		return;

	LIST_REMOVE(unsp, uns_list);
	free(unsp, M_TEMP);
}

/*
 * Create upper node attr.
 */
void
unionfs_create_uppervattr_core(struct unionfs_mount *ump, struct vattr *lva,
    struct vattr *uva, struct thread *td)
{
	VATTR_NULL(uva);
	uva->va_type = lva->va_type;
	uva->va_atime = lva->va_atime;
	uva->va_mtime = lva->va_mtime;
	uva->va_ctime = lva->va_ctime;

	switch (ump->um_copymode) {
	case UNIONFS_TRANSPARENT:
		uva->va_mode = lva->va_mode;
		uva->va_uid = lva->va_uid;
		uva->va_gid = lva->va_gid;
		break;
	case UNIONFS_MASQUERADE:
		if (ump->um_uid == lva->va_uid) {
			uva->va_mode = lva->va_mode & 077077;
			uva->va_mode |= (lva->va_type == VDIR ?
			    ump->um_udir : ump->um_ufile) & 0700;
			uva->va_uid = lva->va_uid;
			uva->va_gid = lva->va_gid;
		} else {
			uva->va_mode = (lva->va_type == VDIR ?
			    ump->um_udir : ump->um_ufile);
			uva->va_uid = ump->um_uid;
			uva->va_gid = ump->um_gid;
		}
		break;
	default:		/* UNIONFS_TRADITIONAL */
		uva->va_mode = 0777 & ~td->td_proc->p_pd->pd_cmask;
		uva->va_uid = ump->um_uid;
		uva->va_gid = ump->um_gid;
		break;
	}
}

/*
 * Create upper node attr.
 */
int
unionfs_create_uppervattr(struct unionfs_mount *ump, struct vnode *lvp,
    struct vattr *uva, struct ucred *cred, struct thread *td)
{
	struct vattr	lva;
	int		error;

	if ((error = VOP_GETATTR(lvp, &lva, cred)))
		return (error);

	unionfs_create_uppervattr_core(ump, &lva, uva, td);

	return (error);
}

/*
 * relookup
 *
 * dvp should be locked on entry and will be locked on return.
 *
 * If an error is returned, *vpp will be invalid, otherwise it will hold a
 * locked, referenced vnode. If *vpp == dvp then remember that only one
 * LK_EXCLUSIVE lock is held.
 */
int
unionfs_relookup(struct vnode *dvp, struct vnode **vpp,
    struct componentname *cnp, struct componentname *cn, struct thread *td,
    char *path, int pathlen, u_long nameiop)
{
	int error;

	cn->cn_namelen = pathlen;
	cn->cn_pnbuf = path;
	cn->cn_nameiop = nameiop;
	cn->cn_flags = (LOCKPARENT | LOCKLEAF | ISLASTCN);
	cn->cn_lkflags = LK_EXCLUSIVE;
	cn->cn_cred = cnp->cn_cred;
	cn->cn_nameptr = cn->cn_pnbuf;

	if (nameiop == DELETE) {
		cn->cn_flags |= (cnp->cn_flags & DOWHITEOUT);
	} else if (nameiop == CREATE) {
		cn->cn_flags |= NOCACHE;
	}

	vref(dvp);
	VOP_UNLOCK(dvp);

	/* No SAVESTART consumer: do not request an extra parent reference. */
	if ((error = vfs_relookup(dvp, vpp, cn, false))) {
		vn_lock(dvp, LK_EXCLUSIVE | LK_RETRY);
	} else
		vrele_defer(dvp);

	KASSERT(cn->cn_pnbuf == path, ("%s: cn_pnbuf changed", __func__));

	return (error);
}

/*
 * Update the unionfs_node.
 *
 * Transfer an unlocked upper vnode reference into a unionfs node.  The
 * private parent and child locks are held.  A regular child also holds
 * its lower backing lock; acquire the new upper lock before publication.
 * The public lock identity remains unchanged for all upper aliases.
 */
static void
unionfs_node_update(struct unionfs_node *unp, struct vnode *uvp,
    struct thread *td __unused)
{
	struct unionfs_node_hashhead *hd;
	struct vnode *vp, *dvp;

	vp = UNIONFSTOV(unp);
	dvp = unp->un_dvp;
	ASSERT_VOP_ELOCKED(vp, __func__);
	VNASSERT(vp->v_vnlock == &vp->v_lock, vp,
	    ("%s: changed vnode lock", __func__));
	VNASSERT(vp->v_writecount == 0, vp,
	    ("%s: non-zero writecount", __func__));
	if (vp->v_type == VREG && (unp->un_lowervp == NULL ||
	    uvp->v_vnlock != unp->un_lowervp->v_vnlock)) {
		while (VOP_LOCK(uvp, LK_EXCLUSIVE | LK_NOWAIT |
		    LK_CANRECURSE) != 0) {
			int mode;

			/* COPY_IN_PROGRESS prevents reclaim and another install. */
			mode = unionfs_lock_drop(vp);
			vn_lock(uvp, LK_EXCLUSIVE | LK_RETRY | LK_CANRECURSE);
			VOP_UNLOCK(uvp);
			unionfs_lock_restore(vp, mode);
		}
	}
	if (dvp != NULL)
		VI_LOCK(dvp);
	VI_LOCK_FLAGS(vp, MTX_DUPOK);
	unp->un_uppervp = uvp;
	VI_UNLOCK(vp);
	if (dvp != NULL) {
		VTOUNIONFS(dvp)->un_generation++;
		if (unp->un_hash.le_prev != NULL) {
			LIST_REMOVE(unp, un_hash);
			hd = unionfs_get_hashhead(dvp, uvp);
			LIST_INSERT_HEAD(hd, unp, un_hash);
		}
		VI_UNLOCK(dvp);
	}
}

/*
 * Mark a unionfs operation as being in progress, sleeping if the
 * same operation is already in progress.
 * This is useful, for example, during copy-up operations in which
 * we may drop the target vnode lock, but we want to avoid the
 * possibility of a concurrent copy-up on the same vnode triggering
 * a spurious failure.
 */
int
unionfs_set_in_progress_flag(struct vnode *vp, unsigned int flag)
{
	struct unionfs_node *unp;
	int error;

	error = 0;
	ASSERT_VOP_ELOCKED(vp, __func__);
	VI_LOCK(vp);
	unp = VTOUNIONFS(vp);
	if (unp == NULL) {
		VI_UNLOCK(vp);
		return (ENOENT);
	}
	/*
	 * A flag and its waiters must keep vp active while its lock is
	 * dropped.  An upper alias may otherwise release the last use
	 * reference and enter inactive/reclaim with its private lock held.
	 * Transfer this reference to the flag on success; release it on
	 * any failed or interrupted wait.
	 */
	vrefl(vp);
	while (error == 0 && (unp->un_flag & flag) != 0) {
		VOP_UNLOCK(vp);
		error = msleep(vp, VI_MTX(vp), PCATCH | PDROP, "unioncp", 0);
		vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
		VI_LOCK(vp);
		if (error == 0) {
			/*
			 * If we waited on a concurrent copy-up and that
			 * copy-up was successful, return a non-fatal
			 * indication that the desired operation is already
			 * complete.  If we waited on a concurrent lookup,
			 * return ERELOOKUP to indicate the VFS cache should
			 * be re-queried to avoid creating a duplicate unionfs
			 * vnode.
			 */
			unp = VTOUNIONFS(vp);
			if (unp == NULL)
				error = ENOENT;
			else if (flag == UNIONFS_COPY_IN_PROGRESS &&
			    unp->un_uppervp != NULL)
				error = EJUSTRETURN;
			else if (flag == UNIONFS_LOOKUP_IN_PROGRESS)
				error = ERELOOKUP;
		}
	}
	if (error == 0)
		unp->un_flag |= flag;
	VI_UNLOCK(vp);
	if (error != 0)
		vrele_defer(vp);

	return (error);
}

void
unionfs_clear_in_progress_flag(struct vnode *vp, unsigned int flag)
{
	struct unionfs_node *unp;
	bool release;

	ASSERT_VOP_ELOCKED(vp, __func__);
	unp = VTOUNIONFS(vp);
	release = false;
	VI_LOCK(vp);
	if (unp != NULL) {
		VNASSERT((unp->un_flag & flag) != 0, vp,
		    ("%s: copy not in progress", __func__));
		unp->un_flag &= ~flag;
		release = true;
	}
	wakeup(vp);
	VI_UNLOCK(vp);
	/* Never enter inactive recursively under an upper alias's lock. */
	if (release)
		vrele_defer(vp);
}


/*
 * Create a new shadow dir.
 *
 * dvp and vp are unionfs vnodes representing a parent directory and
 * child file, should be locked on entry, and will be locked on return.
 *
 * If no error returned, unp will be updated.
 */
int
unionfs_mkshadowdir(struct vnode *dvp, struct vnode *vp,
    struct componentname *cnp, struct thread *td)
{
	struct unionfs_node *unp;
	struct unionfs_mount um;
	struct vnode *lvp, *udvp, *uvp;
	struct nameidata nd;
	struct componentname rootcn;
	struct vattr lva, va;
	struct mount *writemp;
	struct ucred *cred;
	struct uidinfo *rootinfo;
	char *path;
	int error, len;

	ASSERT_VOP_ELOCKED(dvp, __func__);
	ASSERT_VOP_ELOCKED(vp, __func__);
	unp = VTOUNIONFS(vp);
	if (unp->un_uppervp != NULL)
		return (EEXIST);
	if ((unp->un_flag & UNIONFS_COPY_IN_PROGRESS) != 0)
		return (ERELOOKUP);
	error = unionfs_set_in_progress_flag(vp, UNIONFS_COPY_IN_PROGRESS);
	if (error != 0)
		return (error);
	um = *MOUNTTOUNIONFSMOUNT(vp->v_mount);
	lvp = unp->un_lowervp;
	udvp = VTOUNIONFS(dvp)->un_uppervp;
	if (udvp == NULL) {
		unionfs_clear_in_progress_flag(vp, UNIONFS_COPY_IN_PROGRESS);
		return (EROFS);
	}
	vref(lvp);
	vref(udvp);
	len = cnp->cn_namelen;
	path = malloc(len + 1, M_UNIONFSPATH, M_WAITOK);
	bcopy(cnp->cn_nameptr, path, len);
	path[len] = '\0';
	rootinfo = uifind(0);
	cred = crdup(cnp->cn_cred);
	change_euid(cred, rootinfo);
	change_ruid(cred, rootinfo);
	change_svuid(cred, 0);
	uifree(rootinfo);
	rootcn = *cnp;
	rootcn.cn_cred = cred;
	unionfs_forward_pin(dvp);
	VOP_UNLOCK(vp);
	VOP_UNLOCK(dvp);
	uvp = NULL;
	writemp = NULL;
	vn_lock(lvp, LK_EXCLUSIVE | LK_RETRY);
	error = VOP_GETATTR(lvp, &lva, cred);
	VOP_UNLOCK(lvp);
	if (error != 0)
		goto done;
	vn_lock(udvp, LK_EXCLUSIVE | LK_RETRY);
	NDPREINIT(&nd);
	error = unionfs_relookup(udvp, &uvp, &rootcn, &nd.ni_cnd, td,
	    path, len, CREATE);
	if (error != 0)
		goto unlock_parent;
	if (uvp != NULL) {
		if (uvp == udvp)
			vrele_defer(uvp);
		else
			vput(uvp);
		uvp = NULL;
		error = ERELOOKUP;
		goto unlock_parent;
	}
	error = vn_start_write(udvp, &writemp, V_WAIT | V_PCATCH);
	if (error != 0) {
		writemp = NULL;
		goto unlock_parent;
	}
	unionfs_create_uppervattr_core(&um, &lva, &va, td);
	nd.ni_cnd.cn_cred = cred;
	error = VOP_MKDIR(udvp, &uvp, &nd.ni_cnd, &va);
	if (error == 0) {
		va.va_type = VNON;
		VOP_SETATTR(uvp, &va, cred);
		VOP_UNLOCK(uvp);
	}
unlock_parent:
	VOP_UNLOCK(udvp);
done:
	if (writemp != NULL)
		vn_finished_write(writemp);
	vrele_defer(udvp);
	vrele_defer(lvp);
	crfree(cred);
	free(path, M_UNIONFSPATH);
	vn_lock_pair(dvp, false, LK_EXCLUSIVE, vp, false, LK_EXCLUSIVE);
	unionfs_forward_unpin(dvp);
	unp = VTOUNIONFS(vp);
	if (error == 0 && (VN_IS_DOOMED(dvp) || VN_IS_DOOMED(vp) ||
	    VN_IS_DOOMED(uvp)))
		error = ENOENT;
	if (error == 0 && unp->un_uppervp != NULL)
		error = ERELOOKUP;
	if (error == 0)
		unionfs_node_update(unp, uvp, td);
	else if (uvp != NULL)
		vrele_defer(uvp);
	unionfs_clear_in_progress_flag(vp, UNIONFS_COPY_IN_PROGRESS);
	return (error);
}

/*
 * The public unionfs lock is permanent.  A backing call owns temporary
 * references and runs with public locks released.  No backing VOP may
 * implicitly release or reacquire a lock shared with an upper alias.
 */
void
unionfs_forward_pin(struct vnode *vp)
{
	struct unionfs_node *unp;

	VI_LOCK(vp);
	unp = VTOUNIONFS(vp);
	if (unp != NULL) {
		/* Keep ordinary last-reference reclaim out of a forwarded VOP. */
		vrefl(vp);
		unp->un_forward++;
	}
	VI_UNLOCK(vp);
}

void
unionfs_forward_unpin(struct vnode *vp)
{
	struct unionfs_node *unp;
	bool release;

	release = false;
	VI_LOCK(vp);
	unp = VTOUNIONFS(vp);
	if (unp != NULL) {
		MPASS(unp->un_forward != 0);
		if (--unp->un_forward == 0)
			wakeup(vp);
		release = true;
	}
	VI_UNLOCK(vp);
	/* Drop the use reference now, deferring only inactive processing. */
	if (release)
		vrele_defer(vp);
}

#define UNIONFS_FORWARD_ONELOCK 0x1000000
#define UNIONFS_FORWARD_RECURSE 0xffff

/* Save and release the complete private recursion depth before forwarding. */
int
unionfs_lock_drop(struct vnode *vp)
{
	int mode, depth, i;

	ASSERT_VOP_ELOCKED(vp, __func__);
	depth = vp->v_lock.lk_recurse;
	KASSERT(depth <= UNIONFS_FORWARD_RECURSE,
	    ("%s: recursion overflow", __func__));
	mode = LK_EXCLUSIVE | depth;
	for (i = 0; i <= depth; i++)
		VOP_UNLOCK(vp);
	return (mode);
}

void
unionfs_lock_restore(struct vnode *vp, int mode)
{
	int i;

	vn_lock(vp, (mode & LK_TYPE_MASK) | LK_RETRY | LK_CANRECURSE);
	for (i = 0; i < (mode & UNIONFS_FORWARD_RECURSE); i++)
		vn_lock(vp, LK_EXCLUSIVE | LK_RETRY | LK_CANRECURSE);
}

void
unionfs_forward_vop_start_pair(struct vnode *vp1, struct vnode *base1,
    int *mode1, struct vnode *vp2, struct vnode *base2, int *mode2)
{
	int error;

	ASSERT_VOP_LOCKED(vp1, __func__);
	*mode1 = VOP_ISLOCKED(vp1);
	unionfs_forward_pin(vp1);
	vref(base1);
	if (vp2 != NULL) {
		ASSERT_VOP_LOCKED(vp2, __func__);
		*mode2 = VOP_ISLOCKED(vp2);
		if (vp2 != vp1)
			unionfs_forward_pin(vp2);
		vref(base2);
	}
	*mode1 = unionfs_lock_drop(vp1);
	if (vp2 != NULL && vp2 != vp1)
		*mode2 = unionfs_lock_drop(vp2);
	if (vp2 == NULL) {
		vn_lock(base1, (*mode1 & LK_TYPE_MASK) | LK_RETRY |
		    LK_CANRECURSE);
		return;
	}
	error = vn_lock_pair(base1, false, *mode1 & LK_TYPE_MASK,
	    base2, false, *mode2 & LK_TYPE_MASK);
	if (error == EDEADLK)
		*mode2 |= UNIONFS_FORWARD_ONELOCK;
}

bool
unionfs_forward_vop_finish_pair(struct vnode *vp1, struct vnode *base1,
    int mode1, struct vnode *vp2, struct vnode *base2, int mode2)
{
	bool one_lock;

	one_lock = (mode2 & UNIONFS_FORWARD_ONELOCK) != 0;
	mode2 &= ~UNIONFS_FORWARD_ONELOCK;
	/* No public vnode lock is held while releasing backing references. */
	VOP_UNLOCK(base1);
	if (base2 != NULL && !one_lock)
		VOP_UNLOCK(base2);
	vrele_defer(base1);
	if (base2 != NULL)
		vrele_defer(base2);
	if (vp2 == NULL || vp2 == vp1)
		unionfs_lock_restore(vp1, mode1);
	else {
		int i;

		vn_lock_pair(vp1, false, mode1 & LK_TYPE_MASK,
		    vp2, false, mode2 & LK_TYPE_MASK);
		for (i = 0; i < (mode1 & UNIONFS_FORWARD_RECURSE); i++)
			vn_lock(vp1, LK_EXCLUSIVE | LK_RETRY | LK_CANRECURSE);
		for (i = 0; i < (mode2 & UNIONFS_FORWARD_RECURSE); i++)
			vn_lock(vp2, LK_EXCLUSIVE | LK_RETRY | LK_CANRECURSE);
	}
	unionfs_forward_unpin(vp1);
	if (vp2 != NULL && vp2 != vp1)
		unionfs_forward_unpin(vp2);
	return (VTOUNIONFS(vp1) == NULL ||
	    (vp2 != NULL && VTOUNIONFS(vp2) == NULL));
}

/*
 * Create a new whiteout.
 *
 * dvp and vp are unionfs vnodes representing a parent directory and
 * child file, should be locked on entry, and will be locked on return.
 */
int
unionfs_mkwhiteout(struct vnode *dvp, struct vnode *vp,
    struct componentname *cnp, struct thread *td, char *name, int len)
{
	struct vnode *udvp, *wvp;
	struct nameidata nd;
	struct mount *writemp;
	char *path;
	int error;

	ASSERT_VOP_ELOCKED(dvp, __func__);
	ASSERT_VOP_ELOCKED(vp, __func__);
	if ((dvp->v_mount->mnt_flag & MNT_RDONLY) != 0)
		return (EROFS);
	udvp = VTOUNIONFS(dvp)->un_uppervp;
	if (udvp == NULL)
		return (EROFS);
	path = malloc(len + 1, M_UNIONFSPATH, M_WAITOK);
	bcopy(name, path, len);
	path[len] = '\0';
	vref(udvp);
	unionfs_forward_pin(dvp);
	unionfs_forward_pin(vp);
	VOP_UNLOCK(vp);
	VOP_UNLOCK(dvp);
	vn_lock(udvp, LK_EXCLUSIVE | LK_RETRY);
	wvp = NULL;
	NDPREINIT(&nd);
	error = unionfs_relookup(udvp, &wvp, cnp, &nd.ni_cnd, td,
	    path, len, CREATE);
	if (error != 0)
		goto out;
	if (wvp != NULL) {
		if (wvp == udvp)
			vrele_defer(wvp);
		else
			vput(wvp);
		error = ERELOOKUP;
		goto out;
	}
	if ((nd.ni_cnd.cn_flags & ISWHITEOUT) != 0)
		goto out;
	error = vn_start_write(udvp, &writemp, V_WAIT | V_PCATCH);
	if (error == 0) {
		error = VOP_WHITEOUT(udvp, &nd.ni_cnd, CREATE);
		vn_finished_write(writemp);
		if (error == EEXIST)
			error = ERELOOKUP;
	}
out:
	vput(udvp);
	free(path, M_UNIONFSPATH);
	vn_lock_pair(dvp, false, LK_EXCLUSIVE, vp, false, LK_EXCLUSIVE);
	unionfs_forward_unpin(vp);
	unionfs_forward_unpin(dvp);
	return (error);
}

/*
 * Remove only the entry created by this copy-up.  The caller owns references
 * to both unlocked vnodes and a write transaction on the upper mount.  A
 * replacement at the same name must never be removed during rollback.
 */
static int
unionfs_copyup_remove(struct vnode *dvp, struct vnode *created,
    char *path, int pathlen, struct ucred *cred)
{
	struct componentname cn;
	struct vnode *found;
	int error;

	ASSERT_VOP_UNLOCKED(dvp, __func__);
	ASSERT_VOP_UNLOCKED(created, __func__);
	bzero(&cn, sizeof(cn));
	cn.cn_nameiop = DELETE;
	cn.cn_flags = LOCKPARENT | LOCKLEAF | ISLASTCN | NOCACHE;
	cn.cn_lkflags = LK_EXCLUSIVE;
	cn.cn_cred = cred;
	cn.cn_nameptr = cn.cn_pnbuf = path;
	cn.cn_namelen = pathlen;
	found = NULL;
	vref(dvp);
	error = vfs_relookup(dvp, &found, &cn, false);
	if (error != 0)
		return (error == ENOENT ? 0 : error);
	if (found == created) {
#ifdef MAC
		error = mac_vnode_check_unlink(cred, dvp, found, &cn);
		if (error == 0)
#endif
			error = VOP_REMOVE(dvp, found, &cn);
	}
	if (found != NULL) {
		if (found != dvp)
			VOP_UNLOCK(found);
		vrele_defer(found);
	}
	vput(dvp);
	return (error);
}

/*
 * Create a new regular file on upper.
 *
 * vp is locked on entry and unlocked on every return path.
 * On error, *vpp is NULL.  On success, it holds a locked, referenced and
 * opened vnode with one write reference.  The caller also receives the
 * allocated name used for creation, for identity-checked rollback.
 *
 * unp is never updated.
 */
static int
unionfs_vn_create_on_upper(struct vnode **vpp, struct vnode *udvp,
    struct vnode *vp, struct vattr *uvap, struct thread *td,
    char **created_path, int *created_pathlen)
{
	struct unionfs_mount *ump, um;
	struct unionfs_node *unp;
	struct vnode   *uvp;
	struct vnode   *lvp;
	struct ucred   *cred;
	struct vattr	lva;
	struct nameidata nd;
	int		fmode;
	int		error, cleanup_error;
	char	       *path;
	int		pathlen;

	ASSERT_VOP_ELOCKED(vp, __func__);
	unp = VTOUNIONFS(vp);
	ump = MOUNTTOUNIONFSMOUNT(UNIONFSTOV(unp)->v_mount);
	*vpp = NULL;
	*created_path = NULL;
	*created_pathlen = 0;
	uvp = NULL;
	lvp = unp->un_lowervp;
	cred = td->td_ucred;
	fmode = FFLAGS(O_WRONLY | O_CREAT | O_TRUNC | O_EXCL);
	error = 0;

	/* Snapshot node-owned data before a lower VOP can drop its lock. */
	um = (struct unionfs_mount) {
		.um_copymode = ump->um_copymode,
		.um_uid = ump->um_uid,
		.um_gid = ump->um_gid,
		.um_udir = ump->um_udir,
		.um_ufile = ump->um_ufile,
	};
	if (unp->un_path == NULL)
		panic("%s: NULL un_path", __func__);
	pathlen = unp->un_pathlen;
	path = malloc(pathlen + 1, M_UNIONFSPATH, M_WAITOK);
	bcopy(unp->un_path, path, pathlen);
	path[pathlen] = '\0';

	error = UNIONFS_FORWARD(vp, lvp, VOP_GETATTR(lvp, &lva, cred));
	if (error != 0) {
		VOP_UNLOCK(vp);
		goto unionfs_vn_create_on_upper_out;
	}
	unionfs_create_uppervattr_core(&um, &lva, uvap, td);

	nd.ni_cnd.cn_namelen = pathlen;
	nd.ni_cnd.cn_pnbuf = path;
	nd.ni_cnd.cn_nameiop = CREATE;
	nd.ni_cnd.cn_flags = LOCKPARENT | LOCKLEAF | ISLASTCN;
	nd.ni_cnd.cn_lkflags = LK_EXCLUSIVE;
	nd.ni_cnd.cn_cred = cred;
	nd.ni_cnd.cn_nameptr = nd.ni_cnd.cn_pnbuf;
	NDPREINIT(&nd);

	vref(udvp);
	VOP_UNLOCK(vp);
	if ((error = vfs_relookup(udvp, &uvp, &nd.ni_cnd, false)) != 0) {
		/* vfs_relookup consumed the temporary parent reference on error. */
		goto unionfs_vn_create_on_upper_out;
	}

	if (uvp != NULL) {
		if (uvp == udvp)
			vrele_defer(uvp);
		else
			vput(uvp);
		error = EEXIST;
		goto unionfs_vn_create_on_upper_cleanup;
	}

	if ((error = VOP_CREATE(udvp, &uvp, &nd.ni_cnd, uvap)) != 0)
		goto unionfs_vn_create_on_upper_cleanup;

	if ((error = VOP_OPEN(uvp, fmode, cred, td, NULL)) != 0)
		goto unionfs_vn_create_on_upper_abort;
	error = VOP_ADD_WRITECOUNT(uvp, 1);
	CTR3(KTR_VFS, "%s: vp %p v_writecount increased to %d",
	    __func__, uvp, uvp->v_writecount);
	if (error == 0) {
		*vpp = uvp;
		*created_path = path;
		*created_pathlen = pathlen;
		path = NULL;
	} else {
		VOP_CLOSE(uvp, fmode, cred, td);
		goto unionfs_vn_create_on_upper_abort;
	}
	goto unionfs_vn_create_on_upper_cleanup;

unionfs_vn_create_on_upper_abort:
	VOP_UNLOCK(uvp);
	VOP_UNLOCK(udvp);
	cleanup_error = unionfs_copyup_remove(udvp, uvp, path, pathlen, cred);
	if (cleanup_error != 0)
		error = cleanup_error;
	vrele_defer(uvp);
	vrele_defer(udvp);
	goto unionfs_vn_create_on_upper_out;

unionfs_vn_create_on_upper_cleanup:
	vput(udvp);
unionfs_vn_create_on_upper_out:
	free(path, M_UNIONFSPATH);
	return (error);
}

/*
 * Copy contents of lvp to uvp.
 *
 * Both vnodes must be referenced, opened and unlocked on entry.  Acquire
 * only the vnode needed for each I/O, and return with both unlocked.
 */
static int
unionfs_copyfile_core(struct vnode *lvp, struct vnode *uvp,
    struct ucred *cred, struct thread *td)
{
	char           *buf;
	struct uio	uio;
	struct iovec	iov;
	off_t		offset;
	int		count;
	int		error;
	int		bufoffset;

	ASSERT_VOP_UNLOCKED(lvp, __func__);
	ASSERT_VOP_UNLOCKED(uvp, __func__);
	error = 0;
	memset(&uio, 0, sizeof(uio));

	uio.uio_td = td;
	uio.uio_segflg = UIO_SYSSPACE;
	uio.uio_offset = 0;

	buf = malloc(MAXBSIZE, M_TEMP, M_WAITOK);

	while (error == 0) {
		offset = uio.uio_offset;

		uio.uio_iov = &iov;
		uio.uio_iovcnt = 1;
		iov.iov_base = buf;
		iov.iov_len = MAXBSIZE;
		uio.uio_resid = iov.iov_len;
		uio.uio_rw = UIO_READ;

		error = vn_lock(lvp, LK_SHARED);
		if (error != 0)
			break;
		error = VOP_READ(lvp, &uio, 0, cred);
		VOP_UNLOCK(lvp);
		if (error != 0)
			break;
		if ((count = MAXBSIZE - uio.uio_resid) == 0)
			break;

		bufoffset = 0;
		while (bufoffset < count) {
			uio.uio_iov = &iov;
			uio.uio_iovcnt = 1;
			iov.iov_base = buf + bufoffset;
			iov.iov_len = count - bufoffset;
			uio.uio_offset = offset + bufoffset;
			uio.uio_resid = iov.iov_len;
			uio.uio_rw = UIO_WRITE;

			error = vn_lock(uvp, LK_EXCLUSIVE);
			if (error != 0)
				break;
			error = VOP_WRITE(uvp, &uio, 0, cred);
			VOP_UNLOCK(uvp);
			if (error != 0)
				break;
			if (uio.uio_resid == count - bufoffset) {
				error = EIO;
				break;
			}

			bufoffset += (count - bufoffset) - uio.uio_resid;
		}

		uio.uio_offset = offset + bufoffset;
	}

	free(buf, M_TEMP);

	return (error);
}

/*
 * Install a prepared upper vnode.  Both vnodes are unlocked on entry;
 * the caller owns the reference returned by upper creation.  On success
 * the unionfs node takes that reference.  On failure release it without
 * holding the unionfs vnode lock.  vp is exclusively locked on return.
 */
static int
unionfs_copyup_install(struct vnode *vp, struct vnode *uvp, struct thread *td)
{
	struct unionfs_node *unp;
	struct vnode *dvp;
	int error;

	vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
	unp = VTOUNIONFS(vp);
	dvp = unp != NULL ? unp->un_dvp : NULL;
	if (dvp != NULL) {
		vref(dvp);
		VOP_UNLOCK(vp);
		vn_lock_pair(dvp, false, LK_EXCLUSIVE, vp, false, LK_EXCLUSIVE);
	}
	unp = VTOUNIONFS(vp);
	if (unp == NULL || VN_IS_DOOMED(vp) || VN_IS_DOOMED(uvp) ||
	    (dvp != NULL && VN_IS_DOOMED(dvp)))
		error = ENOENT;
	else if (unp->un_uppervp != NULL)
		error = EEXIST;
	else {
		unionfs_node_update(unp, uvp, td);
		error = 0;
	}
	if (dvp != NULL) {
		VOP_UNLOCK(dvp);
		vrele_defer(dvp);
	}
	if (error != 0)
		vrele_defer(uvp);
	return (error);
}

/* Return a referenced upper parent, or an error, with vp still locked. */
static int
unionfs_copyup_parent(struct vnode *vp, struct vnode **vpp)
{
	struct unionfs_node *unp, *dunp;
	struct vnode *dvp;
	int error;

	ASSERT_VOP_ELOCKED(vp, __func__);
	*vpp = NULL;
	unp = VTOUNIONFS(vp);
	dvp = unp->un_dvp;
	if (dvp == NULL)
		return (EINVAL);
	VI_LOCK(dvp);
	dunp = VTOUNIONFS(dvp);
	if (dunp == NULL)
		error = ENOENT;
	else if (dunp->un_uppervp == NULL)
		error = EROFS;
	else {
		*vpp = dunp->un_uppervp;
		/* The parent owns an active reference until its interlock drops. */
		vrefact(*vpp);
		error = 0;
	}
	VI_UNLOCK(dvp);
	return (error);
}

/*
 * Copy file from lower to upper.
 *
 * If docopy is non-zero, copy the contents as well.
 *
 * vp is a unionfs vnode that should be locked on entry and will be
 * locked on return.
 *
 * If no error returned, unp will be updated.
 */
int
unionfs_copyfile(struct vnode *vp, int docopy, struct ucred *cred,
    struct thread *td)
{
	struct unionfs_node *unp;
	struct mount *mp;
	struct vnode *udvp, *lvp, *uvp;
	struct vattr uva;
	char *path;
	int error, cleanup_error, lkflags, pathlen;
	bool lower_open, writing;

	ASSERT_VOP_ELOCKED(vp, __func__);
	unp = VTOUNIONFS(vp);
	if ((vp->v_mount->mnt_flag & MNT_RDONLY) != 0)
		return (EROFS);
	if (unp->un_dvp == NULL)
		return (EINVAL);
	if (unp->un_uppervp != NULL)
		return (EEXIST);

	error = unionfs_set_in_progress_flag(vp, UNIONFS_COPY_IN_PROGRESS);
	if (error == EJUSTRETURN)
		return (0);
	if (error != 0)
		return (error);

	/* The flag wait may have dropped vp; retain the current lower. */
	unp = VTOUNIONFS(vp);
	lvp = unp->un_lowervp;
	vref(lvp);
	udvp = uvp = NULL;
	mp = NULL;
	path = NULL;
	pathlen = 0;
	lower_open = writing = false;
	error = unionfs_copyup_parent(vp, &udvp);
	if (error != 0)
		goto out_locked;
	if ((udvp->v_mount->mnt_flag & MNT_RDONLY) != 0) {
		error = EROFS;
		goto out_locked;
	}
	ASSERT_VOP_UNLOCKED(udvp, __func__);

	error = UNIONFS_FORWARD(vp, lvp, VOP_ACCESS(lvp, VREAD, cred, td));
	if (error != 0)
		goto out_locked;
	if (docopy != 0) {
		/*
		 * Resolve a backing open failure before creating the upper name.
		 * In a stack, the lower open can refuse an unmounting upper.
		 */
		unionfs_forward_vop_start(vp, lvp, &lkflags);
		error = VOP_OPEN(lvp, FREAD, cred, td, NULL);
		lower_open = error == 0;
		if (unionfs_forward_vop_finish(vp, lvp, lkflags) && error == 0)
			error = ENOENT;
		if (error != 0)
			goto out_locked;
	}
	if ((error = vn_start_write(udvp, &mp, V_WAIT | V_PCATCH)) != 0)
		goto out_locked;
	writing = true;
	/* Creation returns with vp unlocked on both success and failure. */
	error = unionfs_vn_create_on_upper(&uvp, udvp, vp, &uva, td,
	    &path, &pathlen);
	if (error != 0)
		goto out_unlocked;

	VOP_UNLOCK(uvp);
	if (docopy != 0) {
		if (lvp->v_vnlock == uvp->v_vnlock)
			error = EDEADLK;
		else
			error = unionfs_copyfile_core(lvp, uvp, cred, td);
	}

	/* Upper creation owns its open and write reference even after reclaim. */
	vn_lock(uvp, LK_EXCLUSIVE | LK_RETRY);
	VOP_CLOSE(uvp, FWRITE, cred, td);
	VOP_ADD_WRITECOUNT_CHECKED(uvp, -1);
	CTR3(KTR_VFS, "%s: vp %p v_writecount decreased to %d",
	    __func__, uvp, uvp->v_writecount);
	if (error == 0 && !VN_IS_DOOMED(uvp)) {
		/* Reset the attributes. Ignore errors, as before. */
		uva.va_type = VNON;
		VOP_SETATTR(uvp, &uva, cred);
	}
	if (error == 0 && VN_IS_DOOMED(uvp))
		error = ENOENT;
	VOP_UNLOCK(uvp);

	if (error == 0) {
		/* Keep an abort reference; install consumes its own even on error. */
		vref(uvp);
		error = unionfs_copyup_install(vp, uvp, td);
		VOP_UNLOCK(vp);
	}
	if (error != 0) {
		cleanup_error = unionfs_copyup_remove(udvp, uvp, path,
		    pathlen, td->td_ucred);
		if (cleanup_error != 0)
			error = cleanup_error;
	}
	vrele_defer(uvp);

out_unlocked:
	if (lower_open) {
		vn_lock(lvp, LK_EXCLUSIVE | LK_RETRY);
		VOP_CLOSE(lvp, FREAD, cred, td);
		VOP_UNLOCK(lvp);
	}
	if (writing)
		vn_finished_write(mp);
	if (udvp != NULL)
		vrele_defer(udvp);
	vrele_defer(lvp);
	free(path, M_UNIONFSPATH);
	vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
	unionfs_clear_in_progress_flag(vp, UNIONFS_COPY_IN_PROGRESS);
	return (error);

out_locked:
	VOP_UNLOCK(vp);
	goto out_unlocked;
}

/*
 * Create a new symbolic link on upper.
 *
 * vp is locked on entry and unlocked on every return path.
 * On error, *vpp is NULL.  On success, it holds a locked, referenced vnode.
 *
 * unp is never updated.
 */
static int
unionfs_vn_symlink_on_upper(struct vnode **vpp, struct vnode *udvp,
    struct vnode *vp, struct vattr *uvap, const char *target,
    struct thread *td)
{
	struct unionfs_mount *ump, um;
	struct unionfs_node *unp;
	struct vnode   *uvp;
	struct vnode   *lvp;
	struct ucred   *cred;
	struct vattr	lva;
	struct nameidata nd;
	int		error;
	char	       *path;
	int		pathlen;

	ASSERT_VOP_ELOCKED(vp, __func__);
	unp = VTOUNIONFS(vp);
	ump = MOUNTTOUNIONFSMOUNT(UNIONFSTOV(unp)->v_mount);
	*vpp = NULL;
	uvp = NULL;
	lvp = unp->un_lowervp;
	cred = td->td_ucred;
	error = 0;

	/* Snapshot node-owned data before a lower VOP can drop its lock. */
	um = (struct unionfs_mount) {
		.um_copymode = ump->um_copymode,
		.um_uid = ump->um_uid,
		.um_gid = ump->um_gid,
		.um_udir = ump->um_udir,
		.um_ufile = ump->um_ufile,
	};
	if (unp->un_path == NULL)
		panic("%s: NULL un_path", __func__);
	pathlen = unp->un_pathlen;
	path = malloc(pathlen + 1, M_UNIONFSPATH, M_WAITOK);
	bcopy(unp->un_path, path, pathlen);
	path[pathlen] = '\0';

	error = UNIONFS_FORWARD(vp, lvp, VOP_GETATTR(lvp, &lva, cred));
	if (error != 0) {
		VOP_UNLOCK(vp);
		goto unionfs_vn_symlink_on_upper_out;
	}
	unionfs_create_uppervattr_core(&um, &lva, uvap, td);

	nd.ni_cnd.cn_namelen = pathlen;
	nd.ni_cnd.cn_pnbuf = path;
	nd.ni_cnd.cn_nameiop = CREATE;
	nd.ni_cnd.cn_flags = LOCKPARENT | LOCKLEAF | ISLASTCN;
	nd.ni_cnd.cn_lkflags = LK_EXCLUSIVE;
	nd.ni_cnd.cn_cred = cred;
	nd.ni_cnd.cn_nameptr = nd.ni_cnd.cn_pnbuf;
	NDPREINIT(&nd);

	vref(udvp);
	VOP_UNLOCK(vp);
	if ((error = vfs_relookup(udvp, &uvp, &nd.ni_cnd, false)) != 0) {
		vrele_defer(udvp);
		goto unionfs_vn_symlink_on_upper_out;
	}

	if (uvp != NULL) {
		if (uvp == udvp)
			vrele_defer(uvp);
		else
			vput(uvp);
		error = EEXIST;
		goto unionfs_vn_symlink_on_upper_cleanup;
	}

	error = VOP_SYMLINK(udvp, &uvp, &nd.ni_cnd, uvap, target);
	if (error == 0)
		*vpp = uvp;

unionfs_vn_symlink_on_upper_cleanup:
	vput(udvp);
unionfs_vn_symlink_on_upper_out:
	free(path, M_UNIONFSPATH);
	return (error);
}

/*
 * Copy symbolic link from lower to upper.
 *
 * vp is a unionfs vnode that should be locked on entry and will be
 * locked on return.
 *
 * If no error returned, unp will be updated.
 */
int
unionfs_copylink(struct vnode *vp, struct ucred *cred,
    struct thread *td)
{
	struct unionfs_node *unp;
	struct mount   *mp;
	struct vnode   *udvp;
	struct vnode   *lvp;
	struct vnode   *uvp;
	struct vattr	uva;
	char	       *buf = NULL;
	struct uio	uio;
	struct iovec	iov;
	int		error;

	ASSERT_VOP_ELOCKED(vp, __func__);
	unp = VTOUNIONFS(vp);
	lvp = unp->un_lowervp;
	uvp = NULL;
	udvp = NULL;

	if ((UNIONFSTOV(unp)->v_mount->mnt_flag & MNT_RDONLY))
		return (EROFS);
	if (unp->un_dvp == NULL)
		return (EINVAL);
	if (unp->un_uppervp != NULL)
		return (EEXIST);

	error = unionfs_set_in_progress_flag(vp, UNIONFS_COPY_IN_PROGRESS);
	if (error == EJUSTRETURN)
		return (0);
	else if (error != 0)
		return (error);

	/* The wait above may have released vp; use its current node state. */
	unp = VTOUNIONFS(vp);
	lvp = unp->un_lowervp;
	error = unionfs_copyup_parent(vp, &udvp);
	if (error != 0)
		goto unionfs_copylink_cleanup;
	if ((udvp->v_mount->mnt_flag & MNT_RDONLY) != 0) {
		error = EROFS;
		goto unionfs_copylink_cleanup;
	}
	ASSERT_VOP_UNLOCKED(udvp, __func__);

	uio.uio_td = td;
	uio.uio_segflg = UIO_SYSSPACE;
	uio.uio_offset = 0;
	uio.uio_iov = &iov;
	uio.uio_iovcnt = 1;
	iov.iov_base = buf = malloc(MAXPATHLEN + 1, M_TEMP, M_WAITOK);
	uio.uio_resid = iov.iov_len = MAXPATHLEN;
	uio.uio_rw = UIO_READ;

	if ((error = UNIONFS_FORWARD(vp, lvp, VOP_READLINK(lvp, &uio, cred))) != 0)
		goto unionfs_copylink_cleanup;
	/* VOP_READLINK() may advance the iovec as well as uio_resid. */
	buf[MAXPATHLEN - uio.uio_resid] = '\0';
	if ((error = vn_start_write(udvp, &mp, V_WAIT | V_PCATCH)) != 0)
		goto unionfs_copylink_cleanup;
	/* Keep the lower vnode alive while upper creation drops vp's lock. */
	vref(lvp);
	error = unionfs_vn_symlink_on_upper(&uvp, udvp, vp, &uva, buf, td);
	if (error == 0) {
		/* Restore attributes before taking the unionfs vnode lock again. */
		uva.va_type = VNON;
		VOP_SETATTR(uvp, &uva, cred);
		if (VN_IS_DOOMED(uvp))
			error = ENOENT;
		VOP_UNLOCK(uvp);
	}
	vrele_defer(udvp);
	udvp = NULL;
	vrele_defer(lvp);
	vn_finished_write(mp);

	if (error != 0) {
		if (uvp != NULL)
			vrele_defer(uvp);
		vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
	} else
		error = unionfs_copyup_install(vp, uvp, td);

unionfs_copylink_cleanup:
	if (udvp != NULL) {
		VOP_UNLOCK(vp);
		vrele_defer(udvp);
		vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
	}
	if (buf != NULL)
		free(buf, M_TEMP);
	unionfs_clear_in_progress_flag(vp, UNIONFS_COPY_IN_PROGRESS);
	return (error);
}

/*
 * Determine if the unionfs view of a directory is empty such that
 * an rmdir operation can be permitted.
 *
 * We assume the VOP_RMDIR() against the upper layer vnode will take
 * care of this check for us where the upper FS is concerned, so here
 * we concentrate on the lower FS.  We need to check for the presence
 * of files other than "." and ".." in the lower FS directory and
 * then cross-check any files we find against the upper FS to see if
 * a whiteout is present (in which case we treat the lower file as
 * non-present).
 *
 * The logic here is based heavily on vn_dir_check_empty().
 *
 * Only the private unionfs vnode is locked on entry and on return.  Its
 * parent must be unlocked before calling; backing layers are locked separately.
 */
int
unionfs_check_rmdir(struct vnode *vp, struct ucred *cred, struct thread *td)
{
	struct vnode *uvp, *lvp, *tvp;
	struct componentname cn;
	struct vattr va;
	struct dirent *de;
	char *buffer, *name;
	size_t size, available;
	off_t offset;
	int error, eof, mode;
	bool lower_open;

	ASSERT_VOP_ELOCKED(vp, __func__);
	uvp = VTOUNIONFS(vp)->un_uppervp;
	lvp = VTOUNIONFS(vp)->un_lowervp;
	vref(uvp);
	vref(lvp);
	unionfs_forward_pin(vp);
	mode = VOP_ISLOCKED(vp);
	VOP_UNLOCK(vp);
	buffer = name = NULL;
	lower_open = false;
	vn_lock(uvp, LK_EXCLUSIVE | LK_RETRY);
	error = VOP_GETATTR(uvp, &va, cred);
	VOP_UNLOCK(uvp);
	if (error != 0 || (va.va_flags & OPAQUE) != 0)
		goto done;
	vn_lock(lvp, LK_EXCLUSIVE | LK_RETRY);
#ifdef MAC
	error = mac_vnode_check_open(cred, lvp, VEXEC | VREAD);
	if (error != 0)
		goto unlock_lower;
#endif
	error = VOP_ACCESS(lvp, VEXEC | VREAD, cred, td);
	if (error != 0)
		goto unlock_lower;
	error = VOP_OPEN(lvp, FREAD, cred, td, NULL);
	if (error != 0)
		goto unlock_lower;
	lower_open = true;
	error = VOP_GETATTR(lvp, &va, cred);
	if (error != 0)
		goto unlock_lower;
	size = max(max(DEV_BSIZE, GENERIC_MAXDIRSIZ), va.va_blocksize);
	buffer = malloc(size, M_TEMP, M_WAITOK);
	name = malloc(NAME_MAX + 1, M_UNIONFSPATH, M_WAITOK);
	available = 0;
	offset = 0;
	eof = 0;
	for (;;) {
		error = vn_dir_next_dirent(lvp, td, buffer, size, &de,
		    &available, &offset, &eof);
		if (error != 0 || available == 0)
			break;
		if (de->d_type == DT_WHT ||
		    (de->d_namlen == 1 && de->d_name[0] == '.') ||
		    (de->d_namlen == 2 && de->d_name[0] == '.' && de->d_name[1] == '.'))
			continue;
		if (de->d_namlen > NAME_MAX) {
			error = EIO;
			break;
		}
		bcopy(de->d_name, name, de->d_namlen);
		name[de->d_namlen] = '\0';
		bzero(&cn, sizeof(cn));
		cn.cn_nameptr = name;
		cn.cn_namelen = de->d_namlen;
		cn.cn_nameiop = LOOKUP;
		cn.cn_flags = LOCKPARENT | LOCKLEAF | RDONLY | ISLASTCN;
		cn.cn_lkflags = LK_EXCLUSIVE;
		cn.cn_cred = cred;
		VOP_UNLOCK(lvp);
		vn_lock(uvp, LK_EXCLUSIVE | LK_RETRY);
		tvp = NULL;
		error = VOP_LOOKUP(uvp, &tvp, &cn);
		if (tvp != NULL) {
			if (tvp == uvp)
				vrele_defer(tvp);
			else
				vput(tvp);
		}
		VOP_UNLOCK(uvp);
		vn_lock(lvp, LK_EXCLUSIVE | LK_RETRY);
		if (error != 0 && error != ENOENT && error != EJUSTRETURN)
			break;
		if ((cn.cn_flags & ISWHITEOUT) == 0) {
			error = ENOTEMPTY;
			break;
		}
		error = 0;
	}
unlock_lower:
	if (lower_open)
		VOP_CLOSE(lvp, FREAD, cred, td);
	VOP_UNLOCK(lvp);
done:
	if (name != NULL)
		free(name, M_UNIONFSPATH);
	if (buffer != NULL)
		free(buffer, M_TEMP);
	vrele_defer(lvp);
	vrele_defer(uvp);
	vn_lock(vp, mode | LK_RETRY);
	unionfs_forward_unpin(vp);
	return (error);
}

/* Private vnode locks are dropped before revalidating a backing name. */
void
unionfs_upper_finish(struct unionfs_upper_op *op)
{
	if (op->found != NULL) {
		if (op->found == op->parent)
			vrele_defer(op->found);
		else
			vput(op->found);
	}
	if (op->source_locked && !op->one_lock)
		VOP_UNLOCK(op->source);
	vput(op->parent);
	if (op->source != NULL)
		vrele_defer(op->source);
	free(op->path, M_UNIONFSPATH);
	if (op->vp != NULL && op->vp != op->dvp)
		vn_lock_pair(op->dvp, false, op->dmode, op->vp, false, op->mode);
	else
		vn_lock(op->dvp, op->dmode | LK_RETRY);
	if (op->vp != NULL && op->vp != op->dvp)
		unionfs_forward_unpin(op->vp);
	unionfs_forward_unpin(op->dvp);
}

int
unionfs_upper_start(struct vnode *dvp, struct vnode *vp,
    struct componentname *cnp, u_long operation, struct unionfs_upper_op *op)
{
	struct unionfs_node *unp;
	int error;

	bzero(op, sizeof(*op));
	/* Enforce the union mount policy before touching a writable upper. */
	if ((dvp->v_mount->mnt_flag & MNT_RDONLY) != 0)
		return (EROFS);
	op->dvp = dvp;
	op->vp = vp;
	op->dmode = VOP_ISLOCKED(dvp);
	op->parent = VTOUNIONFS(dvp)->un_uppervp;
	if (op->parent == NULL)
		return (EROFS);
	if (vp != NULL) {
		unp = VTOUNIONFS(vp);
		op->source = unp->un_uppervp;
		op->mode = VOP_ISLOCKED(vp);
		if (op->source != NULL)
			vref(op->source);
	}
	vref(op->parent);
	op->path = malloc(cnp->cn_namelen + 1, M_UNIONFSPATH, M_WAITOK);
	bcopy(cnp->cn_nameptr, op->path, cnp->cn_namelen);
	op->path[cnp->cn_namelen] = '\0';
	unionfs_forward_pin(dvp);
	if (vp != NULL && vp != dvp)
		unionfs_forward_pin(vp);
	if (vp != NULL && vp != dvp)
		VOP_UNLOCK(vp);
	VOP_UNLOCK(dvp);
	vn_lock(op->parent, LK_EXCLUSIVE | LK_RETRY);
retry:
	error = unionfs_relookup(op->parent, &op->found, cnp, &op->cn,
	    curthread, op->path, cnp->cn_namelen, operation);
	if (error != 0)
		goto fail;
	if ((operation == CREATE && op->found != NULL) ||
	    (operation != CREATE && op->found != op->source)) {
		error = ERELOOKUP;
		goto fail;
	}
	/* Do not invalidate lookup hints by dropping the parent afterward. */
	if (operation == CREATE && op->source != NULL) {
		if (op->parent->v_vnlock == op->source->v_vnlock) {
			op->one_lock = true;
			op->source_locked = true;
		} else if (vn_lock(op->source, LK_EXCLUSIVE | LK_NOWAIT) == 0)
			op->source_locked = true;
		else {
			VOP_UNLOCK(op->parent);
			vn_lock(op->source, LK_EXCLUSIVE | LK_RETRY);
			VOP_UNLOCK(op->source);
			vn_lock(op->parent, LK_EXCLUSIVE | LK_RETRY);
			goto retry;
		}
	}
	return (0);
fail:
	unionfs_upper_finish(op);
	return (error);
}
