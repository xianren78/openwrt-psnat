/* SPDX-License-Identifier: GPL-2.0-only */
/* Userspace stand-ins for the kernel API, for tests that compile parts of
 * kernel/psnat.c themselves. They run in one thread. Taking a lock twice,
 * sleeping under a lock and unbalanced allocations fail.
 */
#ifndef PSNAT_KERNEL_SHIM_H
#define PSNAT_KERNEL_SHIM_H

#include <arpa/inet.h>
#include <assert.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SHIM_FN static inline __attribute__((unused))

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef uint32_t __u32;
typedef uint16_t __be16;
typedef uint32_t __be32;
typedef struct { int v; } atomic_t;
typedef struct { u64 v; } atomic64_t;
typedef struct { bool held; } spinlock_t;

#define HZ 250
#define U32_MAX UINT32_MAX
#define U64_MAX UINT64_MAX
#define PSNAT_CLAIM_REAP_INTERVAL (HZ / 2)
#define __force
#define likely(x) (x)
#define unlikely(x) (x)
#define READ_ONCE(x) (x)
#define smp_load_acquire(p) (*(p))
#define min(a, b) ((a) < (b) ? (a) : (b))
#define max(a, b) ((a) > (b) ? (a) : (b))
#define min_t(type, a, b) ((type)(a) < (type)(b) ? (type)(a) : (type)(b))
#define time_after_eq(a, b) ((long)((a) - (b)) >= 0)
#define time_before(a, b) ((long)((a) - (b)) < 0)
#define time_before32(a, b) ((int32_t)((u32)(a) - (u32)(b)) < 0)

#define atomic_read(a) ((a)->v)
#define atomic_set(a, n) ((void)((a)->v = (n)))
#define atomic_inc(a) ((void)(a)->v++)
#define atomic_dec(a) ((void)(a)->v--)
#define atomic_add(n, a) ((void)((a)->v += (n)))
#define atomic_sub(n, a) ((void)((a)->v -= (n)))
#define atomic_inc_return(a) (++(a)->v)
#define atomic_add_return(n, a) ((a)->v += (int)(n))
#define atomic64_inc(a) ((void)(a)->v++)

#define GFP_ATOMIC 0
#define GFP_NOWAIT 0
#define GFP_KERNEL 0
#define __GFP_NOWARN 0
#define kmalloc(size, flags) kmalloc_array(1, size, flags)
#define kzalloc(size, flags) kcalloc(1, size, flags)
#define kvzalloc(size, flags) calloc(1, size)

static unsigned long jiffies = 1000000;
static unsigned int live_allocs, locks_held;
static bool fail_alloc;

struct delayed_work { bool pending; };
#define delayed_work_pending(work) ((work)->pending)
#define schedule_delayed_work(work, delay) ((void)((work)->pending = (delay) > 0))
#define cond_resched() assert(!locks_held)

SHIM_FN void spin_lock_init(spinlock_t *lock)
{
	lock->held = false;
}

SHIM_FN void spin_lock_bh(spinlock_t *lock)
{
	assert(!lock->held);
	lock->held = true;
	locks_held++;
}

SHIM_FN void spin_unlock_bh(spinlock_t *lock)
{
	assert(lock->held);
	lock->held = false;
	locks_held--;
}

#define spin_lock(lock) spin_lock_bh(lock)
#define spin_unlock(lock) spin_unlock_bh(lock)

SHIM_FN void *kcalloc(size_t n, size_t size, int flags)
{
	(void)flags;
	if (fail_alloc)
		return NULL;
	live_allocs++;
	return calloc(n, size);
}

/* Not zeroed, so that a field which nobody has set shows. */
SHIM_FN void *kmalloc_array(size_t n, size_t size, int flags)
{
	void *p = kcalloc(n, size, flags);

	return p ? memset(p, 0x5a, n * size) : NULL;
}

SHIM_FN void kfree(void *p)
{
	if (!p)
		return;
	assert(live_allocs);
	live_allocs--;
	free(p);
}

SHIM_FN u32 get_random_u32(void)
{
	static u32 x = 2463534242u;

	x ^= x << 13;
	x ^= x >> 17;
	return x ^= x << 5;
}

#define get_random_u32_below(n) (get_random_u32() % (n))

SHIM_FN u64 ktime_get_ns(void)
{
	return (u64)jiffies * (1000000000 / HZ);
}

SHIM_FN u32 jhash(const void *key, size_t len, u32 seed)
{
	const u8 *p = key;

	while (len--)
		seed = (seed ^ *p++) * 16777619u;
	return seed ^ seed >> 15;
}

struct hlist_node { struct hlist_node *next, **pprev; };
struct hlist_head { struct hlist_node *first; };

#define HLIST_HEAD(name) struct hlist_head name = { NULL }
#define hlist_empty(head) (!(head)->first)
#define hlist_entry_safe(ptr, type, member) \
	((ptr) ? (type *)((char *)(ptr) - offsetof(type, member)) : NULL)
#define hlist_for_each_entry(pos, head, member) \
	for (pos = hlist_entry_safe((head)->first, __typeof__(*pos), member); pos; \
	     pos = hlist_entry_safe(pos->member.next, __typeof__(*pos), member))
#define hlist_for_each_entry_safe(pos, n, head, member) \
	for (pos = hlist_entry_safe((head)->first, __typeof__(*pos), member); \
	     pos && ((n = pos->member.next), 1); \
	     pos = hlist_entry_safe(n, __typeof__(*pos), member))

SHIM_FN void hlist_del(struct hlist_node *n)
{
	*n->pprev = n->next;
	if (n->next)
		n->next->pprev = n->pprev;
	n->next = NULL;
	n->pprev = NULL;
}

SHIM_FN void hlist_add_head(struct hlist_node *n, struct hlist_head *h)
{
	n->next = h->first;
	if (h->first)
		h->first->pprev = &n->next;
	h->first = n;
	n->pprev = &h->first;
}

struct list_head { struct list_head *next, *prev; };

#define LIST_HEAD(name) struct list_head name = { &(name), &(name) }
#define list_empty(head) ((head)->next == (head))
#define list_is_singular(head) (!list_empty(head) && (head)->next == (head)->prev)
#define list_entry(ptr, type, member) ((type *)((char *)(ptr) - offsetof(type, member)))
#define list_first_entry(head, type, member) list_entry((head)->next, type, member)
#define list_for_each_entry(pos, head, member) \
	for (pos = list_entry((head)->next, __typeof__(*pos), member); &pos->member != (head); \
	     pos = list_entry(pos->member.next, __typeof__(*pos), member))
#define list_for_each_entry_reverse(pos, head, member) \
	for (pos = list_entry((head)->prev, __typeof__(*pos), member); &pos->member != (head); \
	     pos = list_entry(pos->member.prev, __typeof__(*pos), member))
#define list_for_each_entry_safe(pos, n, head, member) \
	for (pos = list_entry((head)->next, __typeof__(*pos), member), \
	     n = list_entry(pos->member.next, __typeof__(*pos), member); &pos->member != (head); \
	     pos = n, n = list_entry(n->member.next, __typeof__(*n), member))

SHIM_FN void INIT_LIST_HEAD(struct list_head *h)
{
	h->next = h;
	h->prev = h;
}

SHIM_FN void list_add_tail(struct list_head *n, struct list_head *h)
{
	n->next = h;
	n->prev = h->prev;
	h->prev->next = n;
	h->prev = n;
}

SHIM_FN void list_move_tail(struct list_head *n, struct list_head *h)
{
	assert(n->prev->next == n && n->next->prev == n);
	n->next->prev = n->prev;
	n->prev->next = n->next;
	list_add_tail(n, h);
}

SHIM_FN void list_move(struct list_head *n, struct list_head *h)
{
	list_move_tail(n, h->next);
}

SHIM_FN void list_splice(struct list_head *list, struct list_head *h)
{
	if (list_empty(list))
		return;
	list->next->prev = h;
	list->prev->next = h->next;
	h->next->prev = list->prev;
	h->next = list->next;
}

#endif
