/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef _SYS_DOOR_GC_H_
#define _SYS_DOOR_GC_H_
#include <sys/types.h>
#ifdef _KERNEL
struct file;
/* Read-side freeze covers the SCM counters and generation, not file f_count. */
void unp_gc_rights_lock(void);
void unp_gc_rights_unlock(void);
uint64_t unp_gc_rights_generation(void);
/* fp is held. Visitor must not sleep, drop files, or reenter socket operations. */
void unp_gc_rights_snapshot(struct file *, void (*)(struct file *, void *), void *);
#endif
#endif
