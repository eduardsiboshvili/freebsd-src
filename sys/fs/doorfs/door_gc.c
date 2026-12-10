/*-
 * Copyright (c) 2026 Eduard Siboshvili
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/file.h>
#include <sys/lock.h>
#include <sys/mutex.h>
#include <sys/sx.h>
#include <sys/sysctl.h>
#include <sys/taskqueue.h>
#include <sys/door_gc.h>
#include <sys/door_impl.h>

/* Registered references are counted, not duplicated. Removal precedes their
 * actual fdrop. A provisional record is a root until native publication. */
struct door_gc_record {
    LIST_ENTRY(door_gc_record) link;
    struct file *owner_file;
    struct door *owner_door;
    volatile u_int *ready;
    uint32_t count;
    bool published;
    struct file *files[];
};
static LIST_HEAD(, door_gc_record) door_gc_records =
    LIST_HEAD_INITIALIZER(door_gc_records);
static struct mtx door_gc_lock;
MTX_SYSINIT(door_gc_registry, &door_gc_lock, "door GC registry", MTX_DEF);
static struct sx door_gc_serial;
SX_SYSINIT(door_gc_pass_lock, &door_gc_serial, "door GC pass");
static struct timeout_task door_gc_task;
static uint64_t door_gc_version;
static u_int door_gc_passes, door_gc_reclaimed, door_gc_aborted;
static bool door_gc_enabled, door_gc_scheduled;

#define DOOR_GC_NODES 4096U
#define DOOR_GC_EDGES 16384U
struct door_gc_node {
    struct file *file;
    struct door *door;
    struct file *token;
    uint64_t epoch;
    uint32_t native, scm;
    int head;
    bool root, marked, candidate;
};
struct door_gc_edge { uint32_t to; int next; };
struct door_gc_snapshot {
    struct door_gc_node nodes[DOOR_GC_NODES];
    struct door_gc_edge edges[DOOR_GC_EDGES];
    uint32_t queue[DOOR_GC_NODES];
    uint32_t count, edge_count, socket;
    uint64_t version, scm_version;
    bool failed;
};

static void door_gc_collect(void);
static void door_gc_worker(void *, int);

static void
door_gc_schedule_locked(void)
{
    if (door_gc_enabled && !door_gc_scheduled && !LIST_EMPTY(&door_gc_records)) {
        door_gc_scheduled = true;
        taskqueue_enqueue_timeout(taskqueue_thread, &door_gc_task, MAX(1, hz / 4));
    }
}

void
door_gc_changed(void)
{
    mtx_lock(&door_gc_lock);
    door_gc_version++;
    door_gc_schedule_locked();
    mtx_unlock(&door_gc_lock);
}

struct door_gc_record *
door_gc_record_create(struct file *owner_file, struct door *owner_door,
    struct file **files, uint32_t count, volatile u_int *ready,
    bool published, int flags)
{
    struct door_gc_record *record;

    KASSERT((owner_file == NULL) != (owner_door == NULL), ("GC record owner"));
    record = malloc(sizeof(*record) + count * sizeof(*files), M_DOORFS,
        flags | M_ZERO);
    if (record == NULL)
        return (NULL);
    record->owner_file = owner_file;
    record->owner_door = owner_door;
    record->ready = ready;
    record->published = published;
    record->count = count;
    if (owner_door != NULL)
        door_hold(owner_door);
    for (uint32_t i = 0; i < count; i++)
        record->files[i] = files[i];
    mtx_lock(&door_gc_lock);
    for (uint32_t i = 0; i < count; i++)
        if (files[i] != NULL)
            atomic_add_int(&files[i]->f_gc_native_refs, 1);
    LIST_INSERT_HEAD(&door_gc_records, record, link);
    door_gc_version++;
    door_gc_schedule_locked();
    mtx_unlock(&door_gc_lock);
    return (record);
}

void
door_gc_record_drop(struct door_gc_record *record)
{
    if (record == NULL)
        return;
    mtx_lock(&door_gc_lock);
    LIST_REMOVE(record, link);
    for (uint32_t i = 0; i < record->count; i++) {
        struct file *fp = record->files[i];
        if (fp == NULL)
            continue;
        KASSERT(atomic_load_int(&fp->f_gc_native_refs) != 0,
            ("native GC reference underflow"));
        atomic_subtract_int(&fp->f_gc_native_refs, 1);
    }
    door_gc_version++;
    mtx_unlock(&door_gc_lock);
    if (record->owner_door != NULL)
        door_drop(record->owner_door);
    free(record, M_DOORFS);
}

int
door_gc_bundle_prepare(struct door *door, struct door_call *call)
{
    struct door_fd_bundle *fds = &call->dc_request_fds;

    if (fds->df_count == 0 || fds->df_gc != NULL)
        return (0);
    fds->df_gc = door_gc_record_create(NULL, door, fds->df_files, fds->df_count,
        &call->dc_request_ready, call->dc_id_owner != NULL, M_NOWAIT);
    return (fds->df_gc == NULL ? ENOMEM : 0);
}

/* Replies stay provisional roots through capture/VM/MOVE preparation. Async
 * publication later makes the original completion their sole graph holder.
 * Sync replies remain rooted until the waiting client drops the bundle. */
int
door_gc_reply_prepare(struct door *holder, struct door_fd_bundle *fds)
{
    if (fds->df_count == 0 || fds->df_gc != NULL)
        return (0);
    fds->df_gc = door_gc_record_create(NULL, holder, fds->df_files,
        fds->df_count, NULL, false, M_NOWAIT);
    return (fds->df_gc == NULL ? ENOMEM : 0);
}

void
door_gc_bundle_publish(struct door_gc_record *record)
{
    if (record == NULL)
        return;
    mtx_lock(&door_gc_lock);
    if (!record->published) {
        record->published = true;
        door_gc_version++;
    }
    mtx_unlock(&door_gc_lock);
}

/* Private preallocated workspace: these helpers may run below socket locks.
 * They acquire no registry/endpoint locks, allocate nothing and drop no refs. */
static int
door_gc_add_file(struct door_gc_snapshot *s, struct file *fp)
{
    uint32_t i;

    for (i = 0; i < s->count; i++)
        if (s->nodes[i].file == fp)
            return ((int)i);
    if (s->count == DOOR_GC_NODES || !fhold(fp)) {
        s->failed = true;
        return (-1);
    }
    s->nodes[i].file = fp;
    s->nodes[i].head = -1;
    s->count++;
    return ((int)i);
}

static int
door_gc_add_door(struct door_gc_snapshot *s, struct door *door)
{
    uint32_t i;

    for (i = 0; i < s->count; i++)
        if (s->nodes[i].door == door)
            return ((int)i);
    if (s->count == DOOR_GC_NODES) {
        s->failed = true;
        return (-1);
    }
    door_hold(door);
    s->nodes[i].door = door;
    s->nodes[i].head = -1;
    s->count++;
    return ((int)i);
}

static void
door_gc_add_edge(struct door_gc_snapshot *s, int from, int to)
{
    struct door_gc_edge *edge;

    if (from < 0 || to < 0 || s->edge_count == DOOR_GC_EDGES) {
        s->failed = true;
        return;
    }
    edge = &s->edges[s->edge_count];
    edge->to = (uint32_t)to;
    edge->next = s->nodes[from].head;
    s->nodes[from].head = (int)s->edge_count++;
}

static void
door_gc_scm_visit(struct file *fp, void *arg)
{
    struct door_gc_snapshot *s = arg;
    int child;

    if (s->failed)
        return;
    child = door_gc_add_file(s, fp);
    if (child >= 0)
        s->nodes[child].scm++;
    door_gc_add_edge(s, (int)s->socket, child);
}

static void
door_gc_snapshot_records(struct door_gc_snapshot *s)
{
    struct door_gc_record *record;

    unp_gc_rights_lock();
    s->scm_version = unp_gc_rights_generation();
    unp_gc_rights_unlock();
    mtx_lock(&door_gc_lock);
    s->version = door_gc_version;
    LIST_FOREACH(record, &door_gc_records, link) {
        int owner = record->owner_file != NULL ?
            door_gc_add_file(s, record->owner_file) :
            door_gc_add_door(s, record->owner_door);
        bool root = !record->published || (record->ready != NULL &&
            atomic_load_acq_int(record->ready) == 0);
        for (uint32_t i = 0; i < record->count && !s->failed; i++) {
            if (record->files[i] == NULL)
                continue; /* New OOL slots contain no file references yet. */
            int child = door_gc_add_file(s, record->files[i]);
            if (child >= 0) {
                s->nodes[child].native++;
                if (root)
                    s->nodes[child].root = true;
            }
            door_gc_add_edge(s, owner, child);
        }
        if (s->failed)
            break;
    }
    mtx_unlock(&door_gc_lock);
}

static void
door_gc_snapshot_contents(struct door_gc_snapshot *s)
{
    for (uint32_t i = 0; i < s->count && !s->failed; i++) {
        struct door_gc_node *node = &s->nodes[i];
        if (node->file != NULL) {
            struct door *target = door_gc_file_target(node->file);
            if (target != NULL)
                door_gc_add_edge(s, (int)i, door_gc_add_door(s, target));
            if (node->file->f_type == DTYPE_SOCKET) {
                s->socket = i;
                unp_gc_rights_snapshot(node->file, door_gc_scm_visit, s);
            }
        } else {
            struct door *door = node->door;
            mtx_lock(&door->d_lock);
            struct door_receive_backup *backup = door->d_receive_backup;
            node->epoch = door->d_receive_epoch;
            if (door->d_completion_manual) {
                node->candidate = !door->d_revoked && !door->d_orphaning &&
                    !door->d_gc_completion_opaque && door->d_publications == 0 &&
                    door->d_client_count == 0 && door->d_file_count == 1 &&
                    door->d_gc_completion_file != NULL;
                node->token = door->d_gc_completion_file;
                if (node->token != NULL)
                    (void)door_gc_add_file(s, node->token);
                /* Owning process identity alone cannot read a completion.
                 * Its service file, namespace publications and unknown files
                 * are the authority roots. */
                if (!node->candidate)
                    node->root = true;
            } else {
                node->candidate = !door->d_revoked && !door->d_orphaning &&
                    !door->d_owner_linked && backup != NULL && backup->armed &&
                    backup->state == DOOR_RECEIVE_BACKUP_READY && backup->file != NULL;
                if (!node->candidate)
                    node->root = true;
                if (backup != NULL && backup->file != NULL) {
                    node->token = backup->file;
                    (void)door_gc_add_file(s, backup->file);
                }
            }
            mtx_unlock(&door->d_lock);
        }
    }
}

/* Caller freezes owner changes, registry changes and SCM accounting. Missing
 * incoming refs are roots, never evidence of garbage. Snapshot pins count once
 * per distinct file; other collectors/transient fget refs are also roots. */
static bool
door_gc_mark_roots(struct door_gc_snapshot *s)
{
    uint32_t head = 0, tail = 0;

    for (uint32_t i = 0; i < s->count; i++) {
        struct door_gc_node *node = &s->nodes[i];
        bool root = node->root;
        if (node->file != NULL) {
            uint64_t native = atomic_load_int(&node->file->f_gc_native_refs);
            uint64_t scm = atomic_load_int(&node->file->f_gc_scm_refs);
            uint64_t refs = refcount_load(&node->file->f_count);
            if (native < node->native || scm < node->scm || refs < native + scm + 1)
                return (false);
            root |= native != node->native || scm != node->scm ||
                refs != native + scm + 1;
        } else
            root |= door_gc_owner_root(node->door);
        node->marked = root;
        if (root)
            s->queue[tail++] = i;
    }
    while (head != tail) {
        struct door_gc_node *node = &s->nodes[s->queue[head++]];
        for (int j = node->head; j >= 0; j = s->edges[j].next) {
            uint32_t to = s->edges[j].to;
            if (!s->nodes[to].marked) {
                s->nodes[to].marked = true;
                s->queue[tail++] = to;
            }
        }
    }
    return (true);
}

static void
door_gc_collect(void)
{
    struct door_gc_snapshot *s;
    struct door *victim = NULL;
    bool stable = false;

    mtx_lock(&door_gc_lock);
    bool enabled = door_gc_enabled;
    mtx_unlock(&door_gc_lock);
    if (!enabled || !sx_try_xlock(&door_gc_serial))
        return;
    s = malloc(sizeof(*s), M_DOORFS, M_WAITOK | M_ZERO);
    atomic_add_int(&door_gc_passes, 1);
    door_gc_snapshot_records(s);
    door_gc_snapshot_contents(s);
    if (!s->failed) {
        for (uint32_t i = 0; i < s->count; i++) {
            struct door_gc_node *node = &s->nodes[i];
            if (node->door == NULL || !node->candidate ||
                !door_gc_victim_lock(node->door, node->epoch, node->token))
                continue;
            /* list -> endpoint -> registry -> UNIX link read lock */
            mtx_lock(&door_gc_lock);
            unp_gc_rights_lock();
            stable = door_gc_version == s->version &&
                unp_gc_rights_generation() == s->scm_version &&
                door_gc_mark_roots(s);
            if (stable && !node->marked) {
                victim = node->door;
                door_gc_version++;
            }
            /* Commit orphaning while all root/publication changes are still
             * excluded. No knotes, file closes or queue flushes under GC locks. */
            door_gc_victim_unlock(node->door, victim != NULL);
            unp_gc_rights_unlock();
            mtx_unlock(&door_gc_lock);
            if (!stable || victim != NULL)
                break;
        }
    }
    if (victim != NULL) {
        (void)door_revoke(victim);
        atomic_add_int(&door_gc_reclaimed, 1);
    } else if (s->failed || !stable)
        atomic_add_int(&door_gc_aborted, 1);
    for (uint32_t i = 0; i < s->count; i++) {
        if (s->nodes[i].file != NULL)
            fdrop(s->nodes[i].file, NULL);
        else
            door_drop(s->nodes[i].door);
    }
    free(s, M_DOORFS);
    sx_xunlock(&door_gc_serial);
}

static void
door_gc_worker(void *arg __unused, int pending __unused)
{
    mtx_lock(&door_gc_lock);
    door_gc_scheduled = false;
    bool enabled = door_gc_enabled;
    mtx_unlock(&door_gc_lock);
    if (enabled)
        door_gc_collect();
    mtx_lock(&door_gc_lock);
    door_gc_schedule_locked();
    mtx_unlock(&door_gc_lock);
}

void
door_gc_init(void)
{
    TIMEOUT_TASK_INIT(taskqueue_thread, &door_gc_task, 0, door_gc_worker, NULL);
    mtx_lock(&door_gc_lock);
    door_gc_enabled = true;
    mtx_unlock(&door_gc_lock);
}

bool
door_gc_busy(void)
{
    bool busy;
    mtx_lock(&door_gc_lock);
    busy = !LIST_EMPTY(&door_gc_records);
    mtx_unlock(&door_gc_lock);
    return (busy);
}

void
door_gc_fini(void)
{
    mtx_lock(&door_gc_lock);
    door_gc_enabled = false;
    mtx_unlock(&door_gc_lock);
    taskqueue_cancel_timeout(taskqueue_thread, &door_gc_task, NULL);
    taskqueue_drain_timeout(taskqueue_thread, &door_gc_task);
    sx_xlock(&door_gc_serial);
    sx_xunlock(&door_gc_serial);
}

static int
door_gc_sysctl(SYSCTL_HANDLER_ARGS)
{
    int value = 0, error;
    (void)arg1;
    (void)arg2;
    error = sysctl_handle_int(oidp, &value, 0, req);
    if (error != 0 || req->newptr == NULL)
        return (error);
    if (value != 1)
        return (EINVAL);
    door_gc_collect();
    return (0);
}
SYSCTL_DECL(_kern_doorfs);
SYSCTL_PROC(_kern_doorfs, OID_AUTO, gc_run, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE,
    NULL, 0, door_gc_sysctl, "I", "Request a conservative mixed SCM/native GC pass");
SYSCTL_UINT(_kern_doorfs, OID_AUTO, gc_passes, CTLFLAG_RD, &door_gc_passes, 0, "GC passes");
SYSCTL_UINT(_kern_doorfs, OID_AUTO, gc_reclaimed, CTLFLAG_RD, &door_gc_reclaimed, 0,
    "Unreachable receive escrows or native completions revoked");
SYSCTL_UINT(_kern_doorfs, OID_AUTO, gc_aborted, CTLFLAG_RD, &door_gc_aborted, 0,
    "Conservative GC passes without a stable candidate snapshot");
