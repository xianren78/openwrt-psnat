// SPDX-License-Identifier: GPL-2.0-only
/* Userspace concurrency & lifecycle verification for the soft UDP EIM state
 * machine (Pass 1/Pass 2 selection, concurrent first-flow convergence, binding
 * lifetime, full table, migration, unconfirmed-grace anti-deadlock, and drain).
 */
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "psnat_uapi.h"
#include "selector.h"

enum {
	CLAIM_BUCKETS = 128,
	CLAIM_WAYS = 8,
	EIM_BUCKETS = 4096,
	EIM_BINDINGS = 65536,
	EIM_IDLE_TTL = 120,
	FLOW_GRACE = 2,
	FLOW_PRUNE = 4,
	WORKERS = 16,
};

struct mock_ct {
	atomic_int refcount;
	atomic_bool confirmed;
	atomic_bool dying;
	bool answered;
	uint64_t expires_at;	/* 0 = never */
};

static atomic_int live_ct_allocs = 0;

static struct mock_ct *ct_alloc(void)
{
	struct mock_ct *ct = calloc(1, sizeof(*ct));

	assert(ct != NULL);
	atomic_init(&ct->refcount, 1); /* held by skb */
	atomic_init(&ct->confirmed, false);
	atomic_init(&ct->dying, false);
	ct->expires_at = 0;
	atomic_fetch_add(&live_ct_allocs, 1);
	return ct;
}

static void ct_get(struct mock_ct *ct)
{
	int prev = atomic_fetch_add(&ct->refcount, 1);

	assert(prev >= 1);
}

static void ct_put(struct mock_ct *ct)
{
	if (!ct)
		return;
	int prev = atomic_fetch_sub(&ct->refcount, 1);

	assert(prev >= 1);
	if (prev == 1) {
		free(ct);
		atomic_fetch_sub(&live_ct_allocs, 1);
	}
}

struct claim_key {
	uint32_t remote_ip;
	uint32_t public_ip;
	uint16_t remote_port;
	uint16_t public_port;
	uint16_t zone_id;
	uint8_t proto;
	uint8_t pad;
};

struct claim_slot {
	struct claim_key key;
	struct mock_ct *ct;
};

struct claim_bucket {
	pthread_mutex_t lock;
	struct claim_slot slots[CLAIM_WAYS];
};

struct claim_table {
	uint32_t seed;
	atomic_int active;
	struct claim_bucket buckets[CLAIM_BUCKETS];
};

struct eim_key {
	uint32_t src_ip;
	uint32_t public_ip;
	uint16_t src_port;
	uint16_t zone_id;
	uint8_t proto;
	uint8_t pad[3];
};

struct flow {
	struct flow *next;
	struct mock_ct *ct;
	uint64_t born;
};

struct flows {
	struct flow *first;
	struct flow **end;
	unsigned int count;
};

struct eim_binding {
	struct eim_binding *next;
	struct flows flows;
	struct eim_key key;
	uint16_t public_port;
	uint64_t last_live;
};

struct eim_bucket {
	pthread_mutex_t lock;
	struct eim_binding *bindings;
};

struct eim_table {
	uint32_t seed;
	atomic_int active;
	atomic_int port_use[65536];
	atomic_uint_fast64_t evictions;
	struct eim_bucket buckets[EIM_BUCKETS];
};

static uint32_t hash_bytes(const void *buf, size_t len, uint32_t seed, uint32_t mask)
{
	const uint8_t *p = buf;
	uint32_t h = 2166136261u ^ seed;

	for (size_t i = 0; i < len; i++) {
		h ^= p[i];
		h *= 16777619u;
	}
	return h & mask;
}

static bool claim_stale(const struct claim_slot *slot)
{
	struct mock_ct *ct = slot->ct;

	return atomic_load(&ct->confirmed) || atomic_load(&ct->dying) ||
	       atomic_load(&ct->refcount) <= 1;
}

static void claim_table_init(struct claim_table *t, uint32_t seed)
{
	memset(t, 0, sizeof(*t));
	t->seed = seed;
	atomic_init(&t->active, 0);
	for (int i = 0; i < CLAIM_BUCKETS; i++)
		assert(pthread_mutex_init(&t->buckets[i].lock, NULL) == 0);
}

static unsigned int claim_sweep(struct claim_table *t, bool drain_all)
{
	unsigned int total = 0;

	for (int b = 0; b < CLAIM_BUCKETS; b++) {
		struct claim_bucket *bk = &t->buckets[b];
		struct mock_ct *to_put[CLAIM_WAYS];
		unsigned int n_put = 0;

		pthread_mutex_lock(&bk->lock);
		for (int i = 0; i < CLAIM_WAYS; i++) {
			struct claim_slot *slot = &bk->slots[i];

			if (!slot->ct)
				continue;
			if (drain_all || claim_stale(slot)) {
				to_put[n_put++] = slot->ct;
				slot->ct = NULL;
				atomic_fetch_sub(&t->active, 1);
			}
		}
		pthread_mutex_unlock(&bk->lock);
		for (unsigned int i = 0; i < n_put; i++)
			ct_put(to_put[i]);
		total += n_put;
	}
	return total;
}

static void claim_table_destroy(struct claim_table *t)
{
	claim_sweep(t, true);
	for (int b = 0; b < CLAIM_BUCKETS; b++)
		assert(pthread_mutex_destroy(&t->buckets[b].lock) == 0);
	assert(atomic_load(&t->active) == 0);
}

static int claim_acquire(struct claim_table *t, const struct claim_key *key,
			 struct mock_ct *ct)
{
	struct mock_ct *to_put[CLAIM_WAYS];
	struct claim_bucket *bk = &t->buckets[hash_bytes(key, sizeof(*key), t->seed, CLAIM_BUCKETS - 1)];
	unsigned int n_put = 0;
	int free_idx = -1;
	bool conflict = false;

	pthread_mutex_lock(&bk->lock);
	for (int i = 0; i < CLAIM_WAYS; i++) {
		struct claim_slot *slot = &bk->slots[i];

		if (!slot->ct) {
			if (free_idx < 0)
				free_idx = i;
			continue;
		}
		if (claim_stale(slot)) {
			to_put[n_put++] = slot->ct;
			slot->ct = NULL;
			atomic_fetch_sub(&t->active, 1);
			if (free_idx < 0)
				free_idx = i;
			continue;
		}
		if (memcmp(&slot->key, key, sizeof(*key)) == 0) {
			conflict = true;
			break;
		}
	}
	if (!conflict && free_idx >= 0) {
		ct_get(ct);
		bk->slots[free_idx].key = *key;
		bk->slots[free_idx].ct = ct;
		atomic_fetch_add(&t->active, 1);
	}
	pthread_mutex_unlock(&bk->lock);

	for (unsigned int i = 0; i < n_put; i++)
		ct_put(to_put[i]);
	return (conflict || free_idx < 0) ? -1 : 0;
}

static bool flow_dead(const struct flow *flow, uint64_t now)
{
	struct mock_ct *ct = flow->ct;

	if (atomic_load(&ct->dying) || atomic_load(&ct->refcount) <= 1)
		return true;
	if (now < flow->born + FLOW_GRACE)
		return false;
	if (!atomic_load(&ct->confirmed))
		return true;
	return ct->expires_at && now >= ct->expires_at;
}

static void flows_append(struct flows *flows, struct flow *flow)
{
	flow->next = NULL;
	*flows->end = flow;
	flows->end = &flow->next;
	flows->count++;
}

static void flow_add(struct flows *flows, struct mock_ct *ct, uint64_t now)
{
	struct flow *flow = malloc(sizeof(*flow));

	assert(flow != NULL);
	ct_get(ct);
	flow->ct = ct;
	flow->born = now;
	flows_append(flows, flow);
}

/* Check the first n flows. Live ones go to the end. */
static void flows_prune(struct flows *flows, unsigned int n, uint64_t now,
			struct flow **retired)
{
	for (n = n < flows->count ? n : flows->count; n; n--) {
		struct flow *flow = flows->first;

		flows->first = flow->next;
		if (!flows->first)
			flows->end = &flows->first;
		flows->count--;
		if (flow_dead(flow, now)) {
			flow->next = *retired;
			*retired = flow;
		} else {
			flows_append(flows, flow);
		}
	}
}

static void flows_put(struct flow *retired)
{
	while (retired) {
		struct flow *next = retired->next;

		ct_put(retired->ct);
		free(retired);
		retired = next;
	}
}

static struct eim_bucket *eim_bucket(struct eim_table *eim, const struct eim_key *key)
{
	return &eim->buckets[hash_bytes(key, sizeof(*key), eim->seed, EIM_BUCKETS - 1)];
}

static struct eim_binding **eim_find_locked(struct eim_bucket *bk, const struct eim_key *key)
{
	struct eim_binding **pos = &bk->bindings;

	while (*pos && memcmp(&(*pos)->key, key, sizeof(*key)))
		pos = &(*pos)->next;
	return pos;
}

static void eim_free_locked(struct eim_table *eim, struct eim_binding **pos,
			    struct flow **retired)
{
	struct eim_binding *binding = *pos;

	*binding->flows.end = *retired;
	*retired = binding->flows.first;
	*pos = binding->next;
	atomic_fetch_sub(&eim->port_use[binding->public_port], 1);
	atomic_fetch_sub(&eim->active, 1);
	free(binding);
}

static void eim_table_init(struct eim_table *eim, uint32_t seed)
{
	memset(eim, 0, sizeof(*eim));
	eim->seed = seed;
	atomic_init(&eim->active, 0);
	atomic_init(&eim->evictions, 0);
	for (int i = 0; i < EIM_BUCKETS; i++)
		assert(pthread_mutex_init(&eim->buckets[i].lock, NULL) == 0);
}

static void eim_sweep(struct eim_table *eim, uint64_t now, bool drain_all)
{
	for (int b = 0; b < EIM_BUCKETS; b++) {
		struct eim_bucket *bk = &eim->buckets[b];
		struct eim_binding **pos = &bk->bindings;
		struct flow *retired = NULL;

		pthread_mutex_lock(&bk->lock);
		while (*pos) {
			struct eim_binding *binding = *pos;

			if (drain_all) {
				eim_free_locked(eim, pos, &retired);
				continue;
			}
			/* The kernel does this in parts and drops the lock in between. */
			flows_prune(&binding->flows, binding->flows.count, now, &retired);
			if (binding->flows.count) {
				binding->last_live = now;
			} else if (now >= binding->last_live + EIM_IDLE_TTL) {
				eim_free_locked(eim, pos, &retired);
				continue;
			}
			pos = &binding->next;
		}
		pthread_mutex_unlock(&bk->lock);
		flows_put(retired);
	}
}

static void assert_eim_invariants(struct eim_table *eim)
{
	int port_sum = 0;

	for (int p = 0; p < 65536; p++) {
		int u = atomic_load(&eim->port_use[p]);

		assert(u >= 0);
		port_sum += u;
	}
	assert(port_sum == atomic_load(&eim->active));
}

static void eim_table_destroy(struct eim_table *eim)
{
	assert_eim_invariants(eim);
	eim_sweep(eim, 0, true);
	for (int b = 0; b < EIM_BUCKETS; b++)
		assert(pthread_mutex_destroy(&eim->buckets[b].lock) == 0);
	assert(atomic_load(&eim->active) == 0);
	for (int p = 0; p < 65536; p++)
		assert(atomic_load(&eim->port_use[p]) == 0);
}

static bool eim_lookup(struct eim_table *eim, const struct eim_key *key,
		       uint16_t *port_out)
{
	struct eim_bucket *bk = eim_bucket(eim, key);
	struct eim_binding *binding;

	pthread_mutex_lock(&bk->lock);
	binding = *eim_find_locked(bk, key);
	if (binding)
		*port_out = binding->public_port;
	pthread_mutex_unlock(&bk->lock);
	return binding != NULL;
}

static bool eim_make_room_locked(struct eim_table *eim, struct eim_bucket *bk,
				 struct flow **retired)
{
	struct eim_binding **idle = NULL, **unanswered = NULL;

	if (atomic_load(&eim->active) < EIM_BINDINGS)
		return true;
	for (struct eim_binding **pos = &bk->bindings; *pos; pos = &(*pos)->next) {
		struct flows *flows = &(*pos)->flows;

		if (!flows->count) {
			if (!idle || (*pos)->last_live < (*idle)->last_live)
				idle = pos;
		} else if (flows->count == 1 && !flows->first->ct->answered) {
			unanswered = pos;
		}
	}
	if (!idle)
		idle = unanswered;
	if (!idle)
		return false;
	eim_free_locked(eim, idle, retired);
	atomic_fetch_add(&eim->evictions, 1);
	return true;
}

static uint16_t eim_publish(struct eim_table *eim, const struct eim_key *key,
			    uint16_t port, struct mock_ct *ct, uint64_t now,
			    bool force_update, const uint8_t *allowed_bits,
			    bool *anchored)
{
	struct eim_bucket *bk = eim_bucket(eim, key);
	struct eim_binding **pos, *binding;
	struct flow *retired = NULL;
	uint16_t result = port;

	*anchored = false;
	pthread_mutex_lock(&bk->lock);
	pos = eim_find_locked(bk, key);
	binding = *pos;
	if (binding && binding->public_port != port) {
		if (allowed_bits && psnat_port_test(allowed_bits, binding->public_port)) {
			binding->last_live = now;
			result = binding->public_port;
			goto out;
		}
		if (!force_update)
			goto out;
		eim_free_locked(eim, pos, &retired);
		binding = NULL;
	}
	if (!binding) {
		if (!eim_make_room_locked(eim, bk, &retired))
			goto out;
		binding = calloc(1, sizeof(*binding));
		assert(binding != NULL);
		binding->flows.end = &binding->flows.first;
		binding->key = *key;
		binding->public_port = port;
		binding->next = bk->bindings;
		bk->bindings = binding;
		atomic_fetch_add(&eim->port_use[port], 1);
		atomic_fetch_add(&eim->active, 1);
	}
	binding->last_live = now;
	flows_prune(&binding->flows, FLOW_PRUNE, now, &retired);
	flow_add(&binding->flows, ct, now);
	*anchored = true;
out:
	pthread_mutex_unlock(&bk->lock);
	flows_put(retired);
	return result;
}

struct tuple_db {
	pthread_mutex_t lock;
	bool taken[8][65536];
};

enum eim_filter {
	EIM_ANY = 0,
	EIM_FREE_ONLY,
	EIM_USED_ONLY,
};

struct cand_ctx {
	struct claim_table *claims;
	struct eim_table *eim;
	struct tuple_db *db;
	struct mock_ct *ct;
	uint8_t dst_idx;
	enum eim_filter eim_filter;
	uint16_t skip_port1;
	uint16_t skip_port2;
	unsigned int probes_used;
	unsigned int probe_limit;
	unsigned int eim_skipped;
	bool budget_capped;
};

static bool db_taken(struct tuple_db *db, uint8_t dst_idx, uint16_t port)
{
	bool res;

	pthread_mutex_lock(&db->lock);
	res = db->taken[dst_idx][port];
	pthread_mutex_unlock(&db->lock);
	return res;
}

static int try_claim(unsigned short port, void *data)
{
	struct cand_ctx *c = data;

	if (port == c->skip_port1 || port == c->skip_port2)
		return 1;
	if (c->eim_filter != EIM_ANY && c->eim) {
		bool used = atomic_load(&c->eim->port_use[port]) > 0;

		if (c->eim_filter == EIM_FREE_ONLY && used) {
			c->eim_skipped++;
			return 1;
		}
		if (c->eim_filter == EIM_USED_ONLY && !used)
			return 1;
	}
	if (c->probe_limit && c->probes_used >= c->probe_limit) {
		c->budget_capped = true;
		return 1;
	}
	c->probes_used++;
	if (db_taken(c->db, c->dst_idx, port))
		return 1;
	struct claim_key k = {
		.remote_ip = 0xc6336401u + c->dst_idx,
		.public_ip = 0xc0000201u,
		.remote_port = (uint16_t)(9000 + c->dst_idx),
		.public_port = port,
		.proto = 17,
	};

	if (claim_acquire(c->claims, &k, c->ct))
		return 1;
	if (db_taken(c->db, c->dst_idx, port))
		return 1;
	return 0;
}

static struct eim_key make_eim_key(uint32_t src_ip, uint16_t src_port)
{
	struct eim_key k;

	memset(&k, 0, sizeof(k));
	k.src_ip = src_ip;
	k.public_ip = 0xc0000201u;
	k.src_port = src_port;
	k.proto = 17;
	return k;
}

static uint16_t simulate_flow(struct claim_table *claims, struct eim_table *eim,
			      struct tuple_db *db, const unsigned short *ports,
			      const unsigned short *order, unsigned int count,
			      const uint8_t *port_bits, atomic_uint *ticket,
			      uint32_t src_ip, uint16_t src_port, uint8_t dst_idx,
			      uint64_t now, struct mock_ct **ct_out, bool *was_hit)
{
	struct mock_ct *ct = ct_alloc();
	struct eim_key ek = make_eim_key(src_ip, src_port);
	struct cand_ctx ctx = {
		.claims = claims,
		.eim = eim,
		.db = db,
		.ct = ct,
		.dst_idx = dst_idx,
		.eim_filter = EIM_ANY,
		.probe_limit = count,
	};
	unsigned short port = 0;
	uint16_t cached = 0;
	enum psnat_result rc = PSNAT_BUDGET;
	bool hit = false, conflict = false, force_update = false, anchored = false;

	if (eim_lookup(eim, &ek, &cached)) {
		if (psnat_port_test(port_bits, cached)) {
			if (!try_claim(cached, &ctx)) {
				port = cached;
				rc = PSNAT_FOUND;
				hit = true;
			} else {
				ctx.skip_port1 = cached;
				conflict = true;
			}
		} else {
			force_update = true;
		}
	}

	if (rc != PSNAT_FOUND) {
		unsigned int start = atomic_fetch_add(ticket, 1) % count;

		ctx.eim_filter = EIM_FREE_ONLY;
		ctx.eim_skipped = 0;
		rc = psnat_select_order(ports, order, count, start, count, try_claim, &ctx, &port);
		if (rc != PSNAT_FOUND && ctx.eim_skipped) {
			if (ctx.probes_used >= ctx.probe_limit) {
				ctx.budget_capped = true;
			} else {
				ctx.eim_filter = EIM_USED_ONLY;
				rc = psnat_select_order(ports, order, count, start, count, try_claim, &ctx, &port);
			}
		}
		ctx.eim_filter = EIM_ANY;
	}
	assert(rc == PSNAT_FOUND);
	assert(ctx.probes_used <= count);

	if (!hit && !conflict) {
		uint16_t winner = eim_publish(eim, &ek, port, ct, now, force_update, port_bits, &anchored);

		if (winner != port) {
			ctx.eim_filter = EIM_ANY;
			ctx.probe_limit = 0;
			ctx.skip_port1 = 0;
			ctx.skip_port2 = 0;
			if (!try_claim(winner, &ctx)) {
				port = winner;
				hit = true;
			} else {
				conflict = true;
			}
		}
	}

	pthread_mutex_lock(&db->lock);
	assert(!db->taken[dst_idx][port]);
	db->taken[dst_idx][port] = true;
	atomic_store(&ct->confirmed, true);
	pthread_mutex_unlock(&db->lock);

	if (hit && !anchored)
		eim_publish(eim, &ek, port, ct, now, false, NULL, &anchored);

	*ct_out = ct;
	*was_hit = hit;
	return port;
}

static void test_pass1_pass2_migration_and_conflict(void)
{
	struct claim_table claims;
	struct eim_table eim;
	struct tuple_db db = { .lock = PTHREAD_MUTEX_INITIALIZER };
	unsigned short ports[2] = { 5000, 5002 }, order[2];
	uint8_t bits[PSNAT_BITMAP_BYTES] = { 0 };
	atomic_uint ticket = 0;
	struct mock_ct *c1, *c2, *c3, *c4, *c5, *c6;
	bool hit;

	claim_table_init(&claims, 1);
	eim_table_init(&eim, 2);
	assert(psnat_build_hybrid_order(order, 2, 16) == 2);
	psnat_port_set(bits, 5000);
	psnat_port_set(bits, 5002);

	/* Pass 1 gives client 1 and client 2 distinct EIM ports. */
	uint16_t p1 = simulate_flow(&claims, &eim, &db, ports, order, 2, bits, &ticket, 0x0a000002u, 30001, 0, 10, &c1, &hit);
	assert(!hit);
	uint16_t p2 = simulate_flow(&claims, &eim, &db, ports, order, 2, bits, &ticket, 0x0a000003u, 30002, 0, 10, &c2, &hit);
	assert(!hit && p2 != p1);

	/* Client 1 to another destination hits cached p1. */
	uint16_t p1b = simulate_flow(&claims, &eim, &db, ports, order, 2, bits, &ticket, 0x0a000002u, 30001, 1, 11, &c3, &hit);
	assert(hit && p1b == p1);

	/* Saturation: all ports owned by EIM; client 3 to dst 1 succeeds via Pass 2 sharing. */
	uint16_t p3 = simulate_flow(&claims, &eim, &db, ports, order, 2, bits, &ticket, 0x0a000004u, 30003, 1, 12, &c4, &hit);
	assert(!hit && p3 == p2);

	/* Conflict must not clobber existing key's sticky port when another client already recorded it. */
	struct eim_key k1 = make_eim_key(0x0a000002u, 30001);
	bool dummy_anc = false;
	assert(eim_publish(&eim, &k1, p2, c3, 13, false, bits, &dummy_anc) == p1);
	uint16_t chk = 0;
	assert(eim_lookup(&eim, &k1, &chk) && chk == p1);

	assert_eim_invariants(&eim);

	/* Replay the losing publish after two initial misses. The winner
	 * installed p1 under a different policy; this caller only allows p2.
	 * It must keep its claim without replacing or anchoring the winner.
	 */
	memset(bits, 0, sizeof(bits));
	psnat_port_set(bits, p2);
	assert(eim_publish(&eim, &k1, p2, c3, 13, false, bits, &dummy_anc) == p2);
	assert(!dummy_anc && eim_lookup(&eim, &k1, &chk) && chk == p1);

	/* An explicit migration after observing stale p1 can now replace it. */
	ports[0] = p2;
	order[0] = 0;
	uint16_t p1_mig = simulate_flow(&claims, &eim, &db, ports, order, 1, bits, &ticket, 0x0a000002u, 30001, 2, 14, &c5, &hit);
	assert(!hit && p1_mig == p2);
	uint16_t p1_mig2 = simulate_flow(&claims, &eim, &db, ports, order, 1, bits, &ticket, 0x0a000002u, 30001, 3, 15, &c6, &hit);
	assert(hit && p1_mig2 == p2);
	assert(atomic_load(&eim.port_use[p1]) == 0);

	ct_put(c1); ct_put(c2); ct_put(c3); ct_put(c4); ct_put(c5); ct_put(c6);
	claim_sweep(&claims, true);
	eim_table_destroy(&eim);
	claim_table_destroy(&claims);
	assert(atomic_load(&live_ct_allocs) == 0);
	puts("PASS: EIM Pass 1 preference, Pass 2 saturation sharing, conflict preservation, and migration");
}

static void test_unconfirmed_grace_and_confirmed_longevity(void)
{
	struct claim_table claims;
	struct eim_table eim;
	struct eim_key k = make_eim_key(0x0a000009u, 40001);
	struct claim_key ck = { .remote_ip = 0xc6336401u, .public_ip = 0xc0000201u, .remote_port = 9000, .public_port = 5000, .proto = 17 };

	claim_table_init(&claims, 3);
	eim_table_init(&eim, 4);

	/* Unconfirmed dropped packet: both claim and EIM hold a ref (refcount == 2 after skb drop). */
	struct mock_ct *ct_drop = ct_alloc();
	bool dummy_anc = false;
	assert(claim_acquire(&claims, &ck, ct_drop) == 0);
	eim_publish(&eim, &k, 5000, ct_drop, 100, false, NULL, &dummy_anc);
	ct_put(ct_drop); /* skb dropped before confirm -> refcount == 2 */
	assert(atomic_load(&live_ct_allocs) == 1);

	/* Before grace expires, neither table can reclaim ct_drop; after grace, EIM drops anchor -> claim reaps it. */
	eim_sweep(&eim, 101, false);
	claim_sweep(&claims, false);
	assert(atomic_load(&live_ct_allocs) == 1);
	eim_sweep(&eim, 100 + FLOW_GRACE, false);
	claim_sweep(&claims, false);
	assert(atomic_load(&live_ct_allocs) == 0);

	/* A confirmed flow keeps its binding far past IDLE_TTL, and IDLE_TTL starts
	 * when the flow ends, not when it began (RFC 4787 REQ-5).
	 */
	struct mock_ct *ct_long = ct_alloc();
	atomic_store(&ct_long->confirmed, true);
	eim_publish(&eim, &k, 5000, ct_long, 200, false, NULL, &dummy_anc);
	eim_sweep(&eim, 200 + EIM_IDLE_TTL * 10, false);
	uint16_t got = 0;
	assert(eim_lookup(&eim, &k, &got) && got == 5000);
	atomic_store(&ct_long->dying, true);
	ct_put(ct_long);
	eim_sweep(&eim, 200 + EIM_IDLE_TTL * 11 - 1, false);
	assert(atomic_load(&live_ct_allocs) == 0);
	assert(eim_lookup(&eim, &k, &got) && got == 5000);
	eim_sweep(&eim, 200 + EIM_IDLE_TTL * 11, false);
	assert(atomic_load(&eim.active) == 0);

	eim_table_destroy(&eim);
	claim_table_destroy(&claims);
	assert(atomic_load(&live_ct_allocs) == 0);
	puts("PASS: unconfirmed 2s grace avoids claim-vs-EIM deadlock; confirmed flow holds its binding past the idle TTL");
}

static struct mock_ct *confirmed_ct(uint64_t expires_at)
{
	struct mock_ct *ct = ct_alloc();

	atomic_store(&ct->confirmed, true);
	ct->expires_at = expires_at;
	return ct;
}

/* RFC 4787 REQ-1: the binding stays as long as any of its flows does. */
static void test_any_flow_holds_the_binding(void)
{
	enum { FLOWS = 3000 };
	static struct mock_ct *cts[FLOWS];
	const int lasting[] = { 0, 70, FLOWS / 2, FLOWS - 1 };
	struct eim_key k = make_eim_key(0x0a00000au, 41641);
	struct eim_table eim;
	uint64_t now = 1000;
	uint16_t got = 0;
	bool anc;

	eim_table_init(&eim, 5);

	/* A client probes many servers at once and goes on talking to one of them.
	 * The other flows expire, but conntrack takes its time to collect them.
	 */
	for (unsigned int l = 0; l < sizeof(lasting) / sizeof(lasting[0]); l++) {
		for (int i = 0; i < FLOWS; i++) {
			cts[i] = confirmed_ct(now + (i == lasting[l] ? 1000 : 60));
			eim_publish(&eim, &k, 5000, cts[i], now, false, NULL, &anc);
			assert(anc);
		}
		for (now += 60; now < cts[lasting[l]]->expires_at; now++)
			eim_sweep(&eim, now, false);
		assert(eim_lookup(&eim, &k, &got) && got == 5000);
		for (int i = 0; i < FLOWS; i++)
			assert(atomic_load(&cts[i]->refcount) == (i == lasting[l] ? 2 : 1));

		/* REQ-5: two more minutes, counted from the end of the last flow. */
		eim_sweep(&eim, now + EIM_IDLE_TTL - 2, false);
		assert(eim_lookup(&eim, &k, &got) && got == 5000);
		now += EIM_IDLE_TTL;
		eim_sweep(&eim, now, false);
		assert(!eim_lookup(&eim, &k, &got));
		for (int i = 0; i < FLOWS; i++)
			ct_put(cts[i]);
	}

	eim_table_destroy(&eim);
	assert(atomic_load(&live_ct_allocs) == 0);
	puts("PASS: any one of 3000 flows holds its EIM binding, which ends two minutes after it");
}

/* Ended flows still count towards nf_conntrack_max while a binding holds them.
 * New flows alone must keep their number down, as a flood can hold up the reaper.
 */
static void test_flood_does_not_pile_up(void)
{
	enum { RATE = 5000, LIFE = 60, LIVE = RATE * LIFE };
	struct mock_ct **cts = calloc(LIVE, sizeof(*cts));
	struct eim_key k = make_eim_key(0x0a00000bu, 41641);
	struct eim_table eim;
	bool anc;

	assert(cts != NULL);
	eim_table_init(&eim, 6);
	for (unsigned int i = 0; i < 4 * LIVE; i++) {
		struct mock_ct **slot = &cts[i % LIVE];

		if (*slot)
			ct_put(*slot);
		*slot = confirmed_ct(1000 + i / RATE + LIFE);
		eim_publish(&eim, &k, 5000, *slot, 1000 + i / RATE, false, NULL, &anc);
		assert(atomic_load(&live_ct_allocs) < LIVE + LIVE / 2);
	}
	eim_sweep(&eim, 1000 + 5 * LIFE, false);
	for (int i = 0; i < LIVE; i++)
		ct_put(cts[i]);
	assert(atomic_load(&live_ct_allocs) == 0);

	eim_table_destroy(&eim);
	free(cts);
	puts("PASS: a flood of new flows on one EIM binding does not pile up ended ones");
}

static void test_crowded_bucket_and_full_table(void)
{
	enum { CROWD = 32 };
	struct eim_key keys[CROWD], k;
	struct mock_ct *ct = confirmed_ct(0), *gone = confirmed_ct(1);
	struct mock_ct *silent = confirmed_ct(0);
	struct eim_table eim;
	uint16_t port = 0;
	bool anc;

	ct->answered = true;
	/* Endpoints that share a bucket do not push each other out. */
	eim_table_init(&eim, 0x55u);
	for (uint32_t ip = 0x0a010000u, found = 0; found < CROWD; ip++) {
		k = make_eim_key(ip, 40000);
		if (eim_bucket(&eim, &k) == &eim.buckets[0])
			keys[found++] = k;
	}
	for (int i = 0; i < CROWD; i++)
		eim_publish(&eim, &keys[i], (uint16_t)(20000 + i), ct, 100, false, NULL, &anc);
	for (int i = 0; i < CROWD; i++)
		assert(eim_lookup(&eim, &keys[i], &port) && port == 20000 + i);

	/* In a full table, a new endpoint replaces an idle one. */
	for (uint32_t i = 0; atomic_load(&eim.active) < EIM_BINDINGS; i++) {
		k = make_eim_key(0x0a020000u + i, 40000);
		eim_publish(&eim, &k, 30000, gone, 100, false, NULL, &anc);
	}
	eim_sweep(&eim, 101, false);
	assert(atomic_load(&eim.evictions) == 0);
	for (uint32_t i = 0; i < 1000; i++) {
		k = make_eim_key(0x0a030000u + i, 40000);
		eim_publish(&eim, &k, 30001, ct, 102, false, NULL, &anc);
	}
	assert(atomic_load(&eim.evictions) == 1000);
	assert(atomic_load(&eim.active) == EIM_BINDINGS);
	for (int i = 0; i < CROWD; i++)
		assert(eim_lookup(&eim, &keys[i], &port) && port == 20000 + i);
	eim_sweep(&eim, 101 + EIM_IDLE_TTL, false);
	assert(atomic_load(&eim.active) == CROWD + 1000);

	/* Without an idle one, it replaces one that nobody has answered. */
	for (uint32_t i = 0; atomic_load(&eim.active) < EIM_BINDINGS; i++) {
		k = make_eim_key(0x0a040000u + i, 40000);
		eim_publish(&eim, &k, 30000, silent, 300, false, NULL, &anc);
	}
	for (uint32_t i = 0; i < 1000; i++) {
		k = make_eim_key(0x0a050000u + i, 40000);
		eim_publish(&eim, &k, 30001, ct, 301, false, NULL, &anc);
	}
	assert(atomic_load(&eim.evictions) == 2000);
	for (int i = 0; i < CROWD; i++)
		assert(eim_lookup(&eim, &keys[i], &port) && port == 20000 + i);

	eim_table_destroy(&eim);
	ct_put(ct);
	ct_put(gone);
	ct_put(silent);
	assert(atomic_load(&live_ct_allocs) == 0);
	puts("PASS: a crowded bucket evicts nothing, a full table no answered EIM binding");
}

struct storm_arg {
	pthread_barrier_t *barrier;
	struct claim_table *claims;
	struct eim_table *eim;
	struct tuple_db *db;
	const unsigned short *ports;
	const unsigned short *order;
	const uint8_t *bits;
	atomic_uint *ticket;
	int tid;
	uint16_t mapped[4];
	struct mock_ct *cts[4];
};

static void *storm_worker(void *arg)
{
	struct storm_arg *w = arg;

	pthread_barrier_wait(w->barrier);
	for (uint8_t d = 0; d < 4; d++) {
		bool hit = false;

		w->mapped[d] = simulate_flow(w->claims, w->eim, w->db, w->ports,
					     w->order, 128, w->bits, w->ticket,
					     0x0a000100u + (uint32_t)w->tid,
					     (uint16_t)(41000 + w->tid), d,
					     500 + d, &w->cts[d], &hit);
		assert(d == 0 || (hit && w->mapped[d] == w->mapped[0]));
	}
	return NULL;
}

static void test_concurrent_eim_storm(void)
{
	struct claim_table claims;
	struct eim_table eim;
	struct tuple_db db = { .lock = PTHREAD_MUTEX_INITIALIZER };
	unsigned short ports[128], order[128];
	uint8_t bits[PSNAT_BITMAP_BYTES] = { 0 };
	struct storm_arg args[WORKERS] = { 0 };
	pthread_t threads[WORKERS];
	pthread_barrier_t barrier;
	atomic_uint ticket = 0;

	claim_table_init(&claims, 0x1111u);
	eim_table_init(&eim, 0x2222u);
	assert(psnat_build_hybrid_order(order, 128, 16) == 128);
	for (unsigned int i = 0; i < 128; i++) {
		ports[i] = (unsigned short)(21000 + i);
		psnat_port_set(bits, ports[i]);
	}

	assert(pthread_barrier_init(&barrier, NULL, WORKERS) == 0);
	for (int i = 0; i < WORKERS; i++) {
		args[i].barrier = &barrier;
		args[i].claims = &claims;
		args[i].eim = &eim;
		args[i].db = &db;
		args[i].ports = ports;
		args[i].order = order;
		args[i].bits = bits;
		args[i].ticket = &ticket;
		args[i].tid = i;
		assert(pthread_create(&threads[i], NULL, storm_worker, &args[i]) == 0);
	}
	for (int i = 0; i < WORKERS; i++)
		assert(pthread_join(threads[i], NULL) == 0);
	assert(pthread_barrier_destroy(&barrier) == 0);

	bool seen[65536] = { 0 };
	for (int i = 0; i < WORKERS; i++) {
		assert(!seen[args[i].mapped[0]]);
		seen[args[i].mapped[0]] = true;
		for (int d = 0; d < 4; d++) {
			atomic_store(&args[i].cts[d]->dying, true);
			ct_put(args[i].cts[d]);
		}
	}
	claim_sweep(&claims, false);
	eim_sweep(&eim, 503 + EIM_IDLE_TTL, false);
	assert(atomic_load(&claims.active) == 0);
	assert(atomic_load(&eim.active) == 0);
	eim_table_destroy(&eim);
	claim_table_destroy(&claims);
	assert(atomic_load(&live_ct_allocs) == 0);
	puts("PASS: 16-thread EIM storm preserves per-endpoint ports with zero leaks");
}

struct race_same_key_arg {
	pthread_barrier_t *barrier;
	struct claim_table *claims;
	struct eim_table *eim;
	struct tuple_db *db;
	const unsigned short *ports;
	const unsigned short *order;
	const uint8_t *bits;
	atomic_uint *ticket;
	uint8_t dst_idx;
	uint16_t port;
	struct mock_ct *ct;
};

static void *same_key_worker(void *arg)
{
	struct race_same_key_arg *a = arg;
	bool hit = false;

	pthread_barrier_wait(a->barrier);
	a->port = simulate_flow(a->claims, a->eim, a->db, a->ports, a->order, 64,
				a->bits, a->ticket, 0x0a000201u, 45000, a->dst_idx,
				600, &a->ct, &hit);
	return NULL;
}

static void test_concurrent_same_key_race(void)
{
	struct claim_table claims;
	struct eim_table eim;
	struct tuple_db db = { .lock = PTHREAD_MUTEX_INITIALIZER };
	unsigned short ports[64], order[64];
	uint8_t bits[PSNAT_BITMAP_BYTES] = { 0 };
	struct race_same_key_arg args[2] = { 0 };
	pthread_t threads[2];
	pthread_barrier_t barrier;
	atomic_uint ticket = 0;

	claim_table_init(&claims, 0x3333u);
	eim_table_init(&eim, 0x4444u);
	assert(psnat_build_hybrid_order(order, 64, 16) == 64);
	for (unsigned int i = 0; i < 64; i++) {
		ports[i] = (unsigned short)(22000 + i);
		psnat_port_set(bits, ports[i]);
	}

	assert(pthread_barrier_init(&barrier, NULL, 2) == 0);
	for (int i = 0; i < 2; i++) {
		args[i].barrier = &barrier;
		args[i].claims = &claims;
		args[i].eim = &eim;
		args[i].db = &db;
		args[i].ports = ports;
		args[i].order = order;
		args[i].bits = bits;
		args[i].ticket = &ticket;
		args[i].dst_idx = (uint8_t)i;
		assert(pthread_create(&threads[i], NULL, same_key_worker, &args[i]) == 0);
	}
	for (int i = 0; i < 2; i++)
		assert(pthread_join(threads[i], NULL) == 0);
	assert(pthread_barrier_destroy(&barrier) == 0);

	assert(args[0].port == args[1].port);
	assert(atomic_load(&eim.active) == 1);
	for (int i = 0; i < 2; i++) {
		atomic_store(&args[i].ct->dying, true);
		ct_put(args[i].ct);
	}
	claim_sweep(&claims, false);
	eim_sweep(&eim, 600 + EIM_IDLE_TTL, false);
	eim_table_destroy(&eim);
	claim_table_destroy(&claims);
	assert(atomic_load(&live_ct_allocs) == 0);
	puts("PASS: concurrent first-flow race on one key converges on one public port");
}

static void test_eim_budget_cap(void)
{
	struct claim_table claims;
	struct eim_table eim;
	struct tuple_db db = { .lock = PTHREAD_MUTEX_INITIALIZER };
	unsigned short ports[65], order[65], port = 0;
	uint8_t bits[PSNAT_BITMAP_BYTES] = { 0 };
	struct mock_ct *ct = ct_alloc();
	enum psnat_result rc;

	claim_table_init(&claims, 0x5555u);
	eim_table_init(&eim, 0x6666u);
	assert(psnat_build_hybrid_order(order, 65, 16) == 65);
	for (unsigned int i = 0; i < 65; i++) {
		ports[i] = (unsigned short)(23000 + i);
		psnat_port_set(bits, ports[i]);
		db.taken[0][ports[i]] = true;
		if (i < 30)
			atomic_store(&eim.port_use[ports[i]], 1);
	}

	/* Mixed EIM-free and EIM-used busy pool: Pass 1 + Pass 2 must share
	 * the explicit budget of 64 without duplicate probes.
	 */
	struct cand_ctx ctx = {
		.claims = &claims,
		.eim = &eim,
		.db = &db,
		.ct = ct,
		.dst_idx = 0,
		.eim_filter = EIM_FREE_ONLY,
		.probe_limit = 64,
	};
	rc = psnat_select_order(ports, order, 65, 0, 64, try_claim, &ctx, &port);
	assert(rc == PSNAT_BUDGET && ctx.eim_skipped > 0);
	ctx.eim_filter = EIM_USED_ONLY;
	rc = psnat_select_order(ports, order, 65, 0, 64, try_claim, &ctx, &port);
	assert(rc == PSNAT_BUDGET && ctx.probes_used == 64);

	/* Cached conflict consumes 1 probe from budget 1; remaining ports are not tried. */
	unsigned short order2[2];
	assert(psnat_build_hybrid_order(order2, 2, 16) == 2);
	db.taken[0][ports[1]] = false;
	memset(&ctx, 0, sizeof(ctx));
	ctx.claims = &claims;
	ctx.eim = &eim;
	ctx.db = &db;
	ctx.ct = ct;
	ctx.dst_idx = 0;
	ctx.probe_limit = 1;
	assert(try_claim(ports[0], &ctx) == 1);
	ctx.skip_port1 = ports[0];
	ctx.eim_filter = EIM_FREE_ONLY;
	rc = psnat_select_order(ports, order2, 2, 0, 1, try_claim, &ctx, &port);
	if (rc != PSNAT_FOUND && ctx.eim_skipped && ctx.probes_used >= ctx.probe_limit)
		ctx.budget_capped = true;
	if (rc != PSNAT_FOUND && ctx.budget_capped)
		rc = PSNAT_BUDGET;
	assert(rc == PSNAT_BUDGET && ctx.probes_used == 1);

	/* With budget 2 on a 2-port pool, skip_port1 lets the 2nd probe find ports[1]. */
	memset(&ctx, 0, sizeof(ctx));
	ctx.claims = &claims;
	ctx.eim = &eim;
	ctx.db = &db;
	ctx.ct = ct;
	ctx.dst_idx = 0;
	ctx.probe_limit = 2;
	assert(try_claim(ports[0], &ctx) == 1);
	ctx.skip_port1 = ports[0];
	ctx.eim_filter = EIM_FREE_ONLY;
	rc = psnat_select_order(ports, order2, 2, 0, 2, try_claim, &ctx, &port);
	if (rc != PSNAT_FOUND && ctx.eim_skipped) {
		ctx.eim_filter = EIM_USED_ONLY;
		rc = psnat_select_order(ports, order2, 2, 0, 2, try_claim, &ctx, &port);
	}
	assert(rc == PSNAT_FOUND && port == ports[1] && ctx.probes_used == 2);

	for (unsigned int i = 0; i < 30; i++)
		atomic_store(&eim.port_use[ports[i]], 0);
	ct_put(ct);
	claim_sweep(&claims, true);
	eim_table_destroy(&eim);
	claim_table_destroy(&claims);
	assert(atomic_load(&live_ct_allocs) == 0);
	puts("PASS: EIM Pass 1 + Pass 2 share explicit budget without exceeding or duplicating probes");
}

int main(void)
{
	test_pass1_pass2_migration_and_conflict();
	test_unconfirmed_grace_and_confirmed_longevity();
	test_any_flow_holds_the_binding();
	test_flood_does_not_pile_up();
	test_crowded_bucket_and_full_table();
	test_concurrent_eim_storm();
	test_concurrent_same_key_race();
	test_eim_budget_cap();
	return 0;
}
