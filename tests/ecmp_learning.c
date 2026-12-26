// SPDX-License-Identifier: GPL-2.0-only
/* Runs the ECMP learning code of kernel/psnat.c itself, which the Makefile
 * copies to ecmp_learning.h, with userspace stand-ins for the kernel API.
 */
#include "kernel_shim.h"

static bool psnat_port_test(const u8 *bits, u16 port)
{
	return bits[port / 8] & 1u << port % 8;
}

struct psnat_ecmp_table;
struct psnat_net {
	struct psnat_ecmp_table *ecmp;
	struct { atomic64_t ecmp_samples, ecmp_timeouts; } stats;
	bool reap_stop;
	struct delayed_work reaper;
};

struct ratelimit_state { int left; };
struct psnat_policy {
	const u8 *port_bits;
	bool auto_budget;
	u32 budget;
	struct ratelimit_state ecmp_limit;
};
struct psnat_candidate_ctx {
	u32 probes_used;
	u16 n_skip_ecmp;
	const u64 *skip_ecmp;
	const u8 *busy;		/* costs a probe */
	const u8 *bound;	/* has an EIM binding, costs none */
};

static bool __ratelimit(struct ratelimit_state *limit)
{
	return limit->left-- > 0;
}

static int psnat_try_claim_port(unsigned short port, void *data)
{
	struct psnat_candidate_ctx *ctx = data;

	if (ctx->bound && psnat_port_test(ctx->bound, port))
		return 1;
	ctx->probes_used++;
	return ctx->busy && psnat_port_test(ctx->busy, port);
}

#include "ecmp_learning.h"

static struct psnat_net net;
static u8 all_ports[8192];

static struct psnat_ecmp_dst_key dst_key(u32 ip)
{
	struct psnat_ecmp_dst_key key;

	memset(&key, 0, sizeof(key));
	key.remote_ip = ip;
	return key;
}

static struct psnat_ecmp_dst *dst_find(u32 ip)
{
	struct psnat_ecmp_dst_key key = dst_key(ip);
	struct psnat_ecmp_dst_bucket *bucket =
		&net.ecmp->dsts[psnat_ecmp_dst_hash(net.ecmp, &key)];

	struct psnat_ecmp_dst *dst;

	hlist_for_each_entry(dst, &bucket->dsts, node) {
		if (!memcmp(&dst->key, &key, sizeof(key)))
			break;
	}
	return dst;
}

static unsigned int learned(const struct psnat_ecmp_dst *dst)
{
	unsigned int n = 0;

	for (unsigned int i = 0; i < dst->n_ports; i++)
		n += dst->ports[i].port != 0;
	return n;
}

static void drain(void)
{
	psnat_ecmp_table_drain(&net);
	assert(atomic_read(&net.ecmp->dsts_active) == 0);
	assert(atomic_read(&net.ecmp->inflight_active) == 0);
	assert(atomic_read(&net.ecmp->udp_inflight_active) == 0);
	assert(atomic_read(&net.ecmp->extra_ports) == 0);
	assert(live_allocs == 0 && !locks_held);
}

static void test_port_list_grows_on_demand(void)
{
	struct psnat_ecmp_dst_key key = dst_key(1);
	const struct psnat_ecmp_dst *dst;
	bool fast = false;

	psnat_ecmp_record(&net, &key, 1000, 100000, false, true);
	dst = dst_find(1);
	assert(dst && dst->n_ports == PSNAT_ECMP_FIRST_PORTS && learned(dst) == 1);
	for (unsigned int i = 1; i < PSNAT_ECMP_TOP_PORTS + 100; i++) {
		psnat_ecmp_record(&net, &key, (u16)(1000 + i), 100000, false, true);
		assert(learned(dst) == (i < PSNAT_ECMP_TOP_PORTS ? i + 1 : PSNAT_ECMP_TOP_PORTS));
		assert(dst->n_ports <= PSNAT_ECMP_TOP_PORTS && dst->n_ports < 2 * (i + PSNAT_ECMP_FIRST_PORTS));
	}
	/* In a full list, a faster port replaces a slower one. */
	psnat_ecmp_record(&net, &key, 9000, 60000, false, true);
	for (unsigned int i = 0; i < dst->n_ports; i++)
		fast |= dst->ports[i].port == 9000;
	assert(fast && learned(dst) == PSNAT_ECMP_TOP_PORTS);
	drain();
	puts("PASS: the ECMP port list of a destination grows on demand up to its limit");
}

/* Ports come in the order of their round-trip time, after a few near-best ones. */
static void test_candidate_order(void)
{
	struct psnat_ecmp_dst_key key = dst_key(1);
	unsigned int first[PSNAT_ECMP_TIER_MAX] = { 0 }, picks = 0;

	/* Port 1000 + i takes 100 ms + i * 100 us. Learn them in a mixed order. */
	for (unsigned int i = 0; i < 400; i++)
		psnat_ecmp_record(&net, &key, (u16)(1000 + i * 171 % 400),
				  100000 + i * 171 % 400 * 100, false, false);
	dst_find(1)->baseline_rtt_us = 130000;
	for (int round = 0; round < 1000; round++) {
		struct psnat_ecmp_cands cands;
		bool tracked, explore;
		unsigned int n = psnat_ecmp_pick_candidates(&net, &key, all_ports, &cands,
							    &tracked, &explore);

		if (explore)
			continue;
		/* The faster half of 100 to 130 ms. */
		assert(n == 151);
		picks++;
		for (unsigned int i = 0; i < n; i++) {
			u16 port = psnat_ecmp_cand_next(&cands);

			if (i >= PSNAT_ECMP_TIER_MAX) {
				assert(port == 1000 + i);
				continue;
			}
			assert(port >= 1000 && port < 1000 + PSNAT_ECMP_TIER_MAX);
			if (i == 0)
				first[port - 1000]++;
		}
		kfree(cands.heap);
	}
	assert(picks > 700 && picks < 900);
	for (unsigned int i = 0; i < PSNAT_ECMP_TIER_MAX; i++)
		assert(first[i] > picks / 8);
	drain();
	puts("PASS: ECMP tries the fastest ports first and rotates among the best");
}

/* A port that no flow has confirmed for half an hour is forgotten, also when the
 * 32-bit time stamps wrap around.
 */
static void test_ports_expire(void)
{
	struct psnat_ecmp_dst_key key = dst_key(1);
	const unsigned long start = jiffies;
	struct psnat_ecmp_cands cands;
	bool tracked, explore;

	for (int wrap = 0; wrap < 2; wrap++) {
		if (wrap)
			jiffies = (1UL << 32) - PSNAT_ECMP_PORT_TTL / 2;
		for (u16 port = 1000; port < 1016; port++)
			psnat_ecmp_record(&net, &key, port, 100000, false, true);
		jiffies += PSNAT_ECMP_PORT_TTL - 1;
		for (u16 port = 1000; port < 1008; port++)
			psnat_ecmp_record(&net, &key, port, 100000, false, true);
		assert(learned(dst_find(1)) == 16);
		jiffies++;
		psnat_ecmp_pick_candidates(&net, &key, all_ports, &cands, &tracked, &explore);
		kfree(cands.heap);
		assert(tracked && learned(dst_find(1)) == 8);
		for (unsigned int i = 0; i < dst_find(1)->n_ports; i++)
			assert(dst_find(1)->ports[i].port < 1008);
		drain();
	}
	jiffies = start;
	puts("PASS: ECMP forgets ports that were not used for 30 minutes");
}

static bool offered(const struct psnat_ecmp_dst_key *key, const u8 *port_bits, u16 port)
{
	struct psnat_ecmp_cands cands;
	bool tracked, explore, found = false;
	unsigned int n, tries = 0;

	do {
		assert(tries++ < 100);
		n = psnat_ecmp_pick_candidates(&net, key, port_bits, &cands, &tracked, &explore);
	} while (explore);
	while (n--)
		found |= psnat_ecmp_cand_next(&cands) == port;
	kfree(cands.heap);
	return found;
}

static const struct psnat_ecmp_port *port_find(u32 ip, u16 port)
{
	const struct psnat_ecmp_dst *dst = dst_find(ip);

	for (unsigned int i = 0; i < dst->n_ports; i++) {
		if (dst->ports[i].port == port)
			return &dst->ports[i];
	}
	return NULL;
}

static void test_bad_ports(void)
{
	static u8 pool[8192];
	struct psnat_ecmp_dst_key key = dst_key(1);
	const u16 bad = 1003;

	for (u16 port = 1000; port < 1010; port++)
		psnat_ecmp_record(&net, &key, port, 100000, false, true);
	assert(offered(&key, all_ports, bad));

	/* Without a reply, a port rests for a minute, after the second time for two. */
	for (u32 fails = 1; fails <= 2; fails++) {
		psnat_ecmp_record(&net, &key, bad, 0, true, false);
		assert(port_find(1, bad)->fails == fails);
		jiffies += fails * PSNAT_ECMP_FAIL_COOLDOWN - 1;
		assert(!offered(&key, all_ports, bad) && offered(&key, all_ports, bad + 1));
		jiffies++;
		/* It comes after the good ones, so the baseline must leave room. */
		dst_find(1)->baseline_rtt_us = 200000;
		assert(offered(&key, all_ports, bad));
	}
	/* So does one with a reply that only came after a retransmission. */
	psnat_ecmp_record(&net, &key, bad, 100000, false, false);
	psnat_ecmp_record(&net, &key, bad, 100000, false, false);
	assert(port_find(1, bad)->fails == 0 && offered(&key, all_ports, bad));
	psnat_ecmp_record(&net, &key, bad, PSNAT_ECMP_RETRANS_US, false, false);
	assert(port_find(1, bad)->fails == 1 && !offered(&key, all_ports, bad));

	/* Slower than the baseline, or not a port of the pool. */
	psnat_ecmp_record(&net, &key, 2000, 300000, false, false);
	assert(port_find(1, 2000) && !offered(&key, all_ports, 2000));
	psnat_ecmp_record(&net, &key, 2001, 103000, false, false);
	assert(offered(&key, all_ports, 2001));
	dst_find(1)->baseline_rtt_us = 102000;
	assert(!offered(&key, all_ports, 2001) && offered(&key, all_ports, 1000));
	dst_find(1)->baseline_rtt_us = 200000;
	memset(pool, 0xff, sizeof(pool));
	pool[1004 / 8] &= (u8)~(1u << 1004 % 8);
	assert(!offered(&key, pool, 1004) && offered(&key, pool, 1005));

	/* An old measurement does not count any more. */
	psnat_ecmp_record(&net, &key, 1005, 200000, false, false);
	assert(port_find(1, 1005)->rtt_us == 150000);
	jiffies += PSNAT_ECMP_PORT_STALE_AGE;
	psnat_ecmp_record(&net, &key, 1005, 90000, false, false);
	assert(port_find(1, 1005)->rtt_us == 90000);

	/* A near server is not worth it, nor is one that never answered in time. */
	for (int i = 0; i < 100 && dst_find(1); i++)
		psnat_ecmp_record(&net, &key, 1000, 1000, false, true);
	assert(!dst_find(1));
	psnat_ecmp_record(&net, &key, 1000, PSNAT_ECMP_MIN_RTT_US - 1, false, true);
	psnat_ecmp_record(&net, &key, 1000, PSNAT_ECMP_RETRANS_US, false, true);
	psnat_ecmp_record(&net, &key, 1000, 0, true, true);
	assert(!dst_find(1));

	/* Losing an address only affects its destinations. */
	for (u32 ip = 1; ip <= 2; ip++) {
		key = dst_key(7);
		key.public_ip = ip;
		psnat_ecmp_record(&net, &key, 1000, 100000, false, true);
	}
	psnat_ecmp_flush_ip(&net, 1);
	assert(atomic_read(&net.ecmp->dsts_active) == 1);
	psnat_ecmp_record(&net, &key, 1001, 100000, false, true);
	assert(atomic_read(&net.ecmp->dsts_active) == 1);
	drain();
	puts("PASS: ECMP avoids bad, slow and foreign ports, and forgets near servers");
}

static u16 claim(struct psnat_policy *pol, const struct psnat_ecmp_dst_key *key,
		 struct psnat_candidate_ctx *ctx, const u8 *busy)
{
	struct psnat_ecmp_cands cands;
	bool tracked, explore;
	unsigned int n, tries = 0;
	u16 port;

	do {
		assert(tries++ < 100);
		n = psnat_ecmp_pick_candidates(&net, key, pol->port_bits, &cands, &tracked, &explore);
	} while (explore);
	port = psnat_ecmp_claim_candidate(pol, &cands, n, ctx);
	/* Every port that cost a probe and was busy is listed once. */
	assert(ctx->n_skip_ecmp == ctx->probes_used - !!port);
	for (unsigned int i = 0; i < ctx->n_skip_ecmp; i++) {
		assert(psnat_port_test(busy, (u16)ctx->skip_ecmp[i]));
		for (unsigned int j = 0; j < i; j++)
			assert(ctx->skip_ecmp[i] != ctx->skip_ecmp[j]);
	}
	kfree(cands.heap);
	return port;
}

static void test_busy_candidates(void)
{
	static u8 busy[8192], bound[8192];
	struct psnat_ecmp_dst_key key = dst_key(1);
	struct psnat_policy pol = { .port_bits = all_ports, .auto_budget = true,
				    .budget = 1024, .ecmp_limit = { .left = 1 } };
	struct psnat_candidate_ctx ctx = { .busy = busy };

	for (u16 i = 0; i < PSNAT_ECMP_TOP_PORTS; i++)
		psnat_ecmp_record(&net, &key, (u16)(1000 + i), 100000 + i, false, false);
	dst_find(1)->baseline_rtt_us = 200000;
	assert(claim(&pol, &key, &ctx, busy) && ctx.probes_used == 1);

	/* Only the slowest one is free. */
	for (u16 port = 1000; port < 1000 + PSNAT_ECMP_TOP_PORTS - 1; port++)
		busy[port / 8] |= (u8)(1u << port % 8);
	ctx = (struct psnat_candidate_ctx){ .busy = busy };
	assert(claim(&pol, &key, &ctx, busy) == 1000 + PSNAT_ECMP_TOP_PORTS - 1);
	assert(ctx.probes_used == PSNAT_ECMP_TOP_PORTS && !pol.ecmp_limit.left);

	/* In a flood, only the first probes are allowed. */
	ctx = (struct psnat_candidate_ctx){ .busy = busy };
	assert(!claim(&pol, &key, &ctx, busy) && ctx.probes_used == PSNAT_ECMP_FAST_PROBES);

	/* Ports with a binding cost no probe. */
	for (u16 port = 1000; port < 1000 + 450; port++)
		bound[port / 8] |= (u8)(1u << port % 8);
	pol.ecmp_limit.left = 0;
	ctx = (struct psnat_candidate_ctx){ .busy = busy, .bound = bound };
	assert(claim(&pol, &key, &ctx, busy) == 1000 + PSNAT_ECMP_TOP_PORTS - 1);
	assert(ctx.probes_used == PSNAT_ECMP_TOP_PORTS - 450);

	/* Half of an explicit budget is left for the ordinary search. */
	pol.auto_budget = false;
	for (u32 budget = 1; budget <= 100; budget++) {
		pol.budget = budget;
		ctx = (struct psnat_candidate_ctx){ .busy = busy };
		assert(!claim(&pol, &key, &ctx, busy));
		assert(ctx.probes_used == (budget > 1 ? budget / 2 : 1));
	}
	drain();
	puts("PASS: ECMP tries busy candidates within its limits and lists them");
}

/* However many ports are learned, the memory stays bounded. */
static void test_port_limit(void)
{
	struct psnat_ecmp_dst_key key;
	unsigned int extra;

	for (u32 ip = 1; ip <= 2000; ip++) {
		key = dst_key(ip);
		for (unsigned int i = 0; i < PSNAT_ECMP_TOP_PORTS; i++)
			psnat_ecmp_record(&net, &key, (u16)(1000 + i), 100000, false, true);
	}
	extra = (unsigned int)atomic_read(&net.ecmp->extra_ports);
	assert(extra <= PSNAT_ECMP_EXTRA_PORTS_MAX && extra > PSNAT_ECMP_EXTRA_PORTS_MAX / 2);
	assert(learned(dst_find(1)) == PSNAT_ECMP_TOP_PORTS);
	/* Later destinations still learn some ports, and better ones replace worse. */
	assert(learned(dst_find(300)) == PSNAT_ECMP_TOP_PORTS);
	assert(learned(dst_find(700)) >= 32 && learned(dst_find(1000)) >= 8);
	for (u16 port = 5000; port < 5000 + PSNAT_ECMP_TOP_PORTS; port++)
		psnat_ecmp_record(&net, &key, port, 60000, false, true);
	for (unsigned int i = 0; i < dst_find(2000)->n_ports; i++)
		assert(dst_find(2000)->ports[i].port >= 5000);

	/* A flow now and then does not hold the room of ports that have expired. */
	jiffies += PSNAT_ECMP_PORT_TTL;
	for (u32 ip = 1; ip <= 2000; ip++) {
		key = dst_key(ip);
		psnat_ecmp_record(&net, &key, 1000, 100000, false, true);
		assert(learned(dst_find(ip)) == 1);
	}
	assert(atomic_read(&net.ecmp->extra_ports) == 0);
	for (unsigned int i = 0; i < 100; i++)
		psnat_ecmp_record(&net, &key, (u16)(1000 + i), 100000, false, true);
	jiffies += PSNAT_ECMP_PORT_TTL / 2;
	for (unsigned int i = 0; i < 20; i++)
		psnat_ecmp_record(&net, &key, (u16)(1000 + i), 100000, false, true);
	assert(dst_find(2000)->n_ports == 128);
	jiffies += PSNAT_ECMP_PORT_TTL / 2;
	psnat_ecmp_record(&net, &key, 1000, 100000, false, true);
	assert(learned(dst_find(2000)) == 20 && dst_find(2000)->n_ports == 64);
	drain();
	puts("PASS: the limit for all destinations leaves room for new ones");
}

static void test_no_memory(void)
{
	struct psnat_ecmp_dst_key key = dst_key(1);
	struct psnat_ecmp_cands cands;
	bool tracked, explore;

	fail_alloc = true;
	psnat_ecmp_record(&net, &key, 1000, 100000, false, true);
	assert(!dst_find(1) && atomic_read(&net.ecmp->dsts_active) == 0);

	fail_alloc = false;
	psnat_ecmp_record(&net, &key, 1000, 100000, false, true);
	fail_alloc = true;
	for (u16 port = 1000; port < 1100; port++)
		psnat_ecmp_record(&net, &key, port, 100000, false, true);
	assert(learned(dst_find(1)) == PSNAT_ECMP_FIRST_PORTS);
	assert(!psnat_ecmp_pick_candidates(&net, &key, all_ports, &cands, &tracked, &explore));
	assert(tracked && explore && !cands.heap);

	fail_alloc = false;
	for (u16 port = 1000; port < 1016; port++)
		psnat_ecmp_record(&net, &key, port, 100000, false, true);
	fail_alloc = true;
	psnat_ecmp_record(&net, &key, 2000, 200000, false, true);
	assert(learned(dst_find(1)) == 16);
	assert(!psnat_ecmp_pick_candidates(&net, &key, all_ports, &cands, &tracked, &explore));
	assert(tracked && explore && !cands.heap);
	fail_alloc = false;
	drain();
	puts("PASS: without memory, ECMP explores and keeps what it has learned");
}

/* A learned port is busy while the flow that measured it lives. */
static void test_many_long_lived_flows(void)
{
	enum { FLOWS = 300, LIFE = 300 * HZ, NEW_FLOWS = 20000 };
	static unsigned long busy[65536];
	struct psnat_ecmp_dst_key key = dst_key(1);
	unsigned int hits = 0, fallbacks = 0;

	for (int i = 0; i < NEW_FLOWS; i++) {
		struct psnat_ecmp_cands cands;
		bool tracked, explore, hit = false;
		unsigned int n;
		u16 port = 0;

		jiffies += LIFE / FLOWS;
		n = psnat_ecmp_pick_candidates(&net, &key, all_ports, &cands, &tracked, &explore);
		assert(n <= PSNAT_ECMP_TOP_PORTS && !n == !cands.heap);
		for (unsigned int c = 0; c < n && !hit; c++) {
			port = psnat_ecmp_cand_next(&cands);
			hit = time_after_eq(jiffies, busy[port]);
		}
		kfree(cands.heap);
		while (!hit && (!port || time_before(jiffies, busy[port])))
			port = (u16)(1024 + get_random_u32() % 64512);
		busy[port] = jiffies + LIFE / 2 + get_random_u32() % LIFE;
		/* Every fourth port is on the fast path. */
		psnat_ecmp_record(&net, &key, port,
				  (port % 4 ? 140000 : 130000) + get_random_u32() % 2000, false, !hit);
		if (i >= NEW_FLOWS / 2) {
			hits += hit;
			fallbacks += n && !hit;
		}
	}
	assert(hits > NEW_FLOWS / 2 * 7 / 10);
	assert(fallbacks < NEW_FLOWS / 2 / 100);
	drain();
	puts("PASS: 300 long-lived flows to one destination leave a preferred port free");
}

static void test_many_destinations(void)
{
	enum { TRACKED = 20000 };
	struct psnat_ecmp_dst_key key = dst_key(1);
	unsigned int old = 0, recent = 0;
	int gen;

	for (u16 port = 1000; port < 1000 + PSNAT_ECMP_MIN_PORTS; port++)
		psnat_ecmp_record(&net, &key, port, 100000, false, true);
	for (u32 ip = 2; ip <= TRACKED; ip++) {
		key = dst_key(ip);
		psnat_ecmp_record(&net, &key, 1000, 100000, false, true);
	}
	for (u32 ip = 1; ip <= TRACKED; ip++)
		assert(dst_find(ip));

	/* A flood of others replaces those without enough measurements first, and of
	 * these the ones that were not used for the longest time.
	 */
	jiffies++;
	key = dst_key(2);
	psnat_ecmp_record(&net, &key, 1000, 100000, false, true);
	for (u32 ip = 500000; ip < 500000 + PSNAT_ECMP_DST_MAX - TRACKED + 2000; ip++) {
		key = dst_key(ip);
		psnat_ecmp_record(&net, &key, 1000, 100000, false, true);
	}
	assert(dst_find(2));
	for (u32 ip = 3; ip <= TRACKED; ip++)
		old += !dst_find(ip);
	for (u32 ip = 500000; ip < 500000 + PSNAT_ECMP_DST_MAX - TRACKED + 2000; ip++)
		recent += !dst_find(ip);
	assert(old > 1500 && recent < 100);
	for (u32 ip = 1000000; ip < 1000000 + 4 * PSNAT_ECMP_DST_MAX; ip++) {
		key = dst_key(ip);
		psnat_ecmp_record(&net, &key, 1000, 100000, false, true);
	}
	assert(atomic_read(&net.ecmp->dsts_active) <=
	       PSNAT_ECMP_DST_MAX + PSNAT_ECMP_DST_BUCKETS);
	assert(dst_find(1) && dst_find(1)->warmed);

	jiffies += PSNAT_ECMP_DST_IDLE_TTL;
	gen = atomic_read(&net.ecmp->gen);
	psnat_ecmp_sweep(&net, net.ecmp);
	assert(atomic_read(&net.ecmp->gen) != gen);
	assert(atomic_read(&net.ecmp->dsts_active) == 0 && live_allocs == 0);
	puts("PASS: ECMP tracks 20,000 destinations, and a flood does not replace a used one");
}

static struct psnat_ecmp_inflight_key flow_key(u32 ip, u16 port, u32 public_ip)
{
	struct psnat_ecmp_inflight_key key;

	memset(&key, 0, sizeof(key));
	key.remote_ip = ip;
	key.public_ip = public_ip;
	key.public_port = port;
	key.proto = port & 1 ? IPPROTO_UDP : 6;
	return key;
}

static void test_flows_being_timed(void)
{
	enum { PENDING = 10000 };
	struct psnat_ecmp_inflight_key key;
	bool explored;
	u64 t;

	/* Every reply finds its flow, however many wait. */
	for (u32 i = 0; i < PENDING; i++) {
		key = flow_key(i, (u16)i, 1);
		psnat_ecmp_inflight_put(&net, &key, i + 1, i & 2);
	}
	assert(net.reaper.pending && atomic_read(&net.ecmp->inflight_active) == PENDING);
	assert(atomic_read(&net.ecmp->udp_inflight_active) == PENDING / 2);
	for (u32 i = 0; i < PENDING; i++) {
		key = flow_key(i, (u16)i, 1);
		assert(!psnat_ecmp_inflight_pop(net.ecmp, &key, i + 2, &t, &explored));
		assert(psnat_ecmp_inflight_pop(net.ecmp, &key, i & 1 ? 0 : i + 1, &t, &explored));
		assert(explored == !!(i & 2) && t == ktime_get_ns());
		assert(!psnat_ecmp_inflight_pop(net.ecmp, &key, 0, &t, &explored));
	}
	assert(live_allocs == 0);

	/* The same tuple again, a lost address, and no memory. */
	key = flow_key(1, 1, 1);
	psnat_ecmp_inflight_put(&net, &key, 1, false);
	psnat_ecmp_inflight_put(&net, &key, 2, false);
	assert(live_allocs == 1);
	key = flow_key(1, 1, 2);
	psnat_ecmp_inflight_put(&net, &key, 3, false);
	psnat_ecmp_flush_ip(&net, 1);
	assert(live_allocs == 1 && atomic_read(&net.ecmp->inflight_active) == 1);
	assert(psnat_ecmp_inflight_pop(net.ecmp, &key, 3, &t, &explored));
	fail_alloc = true;
	psnat_ecmp_inflight_put(&net, &key, 3, false);
	fail_alloc = false;
	assert(live_allocs == 0 && atomic_read(&net.ecmp->inflight_active) == 0);

	/* Flows without a reply time out once. Newer ones stay. */
	for (u32 i = 0; i < 1000; i++) {
		key = flow_key(i, (u16)i, 1);
		psnat_ecmp_inflight_put(&net, &key, 1, false);
	}
	jiffies += PSNAT_ECMP_INFLIGHT_TIMEOUT - 1;
	key = flow_key(5000, 1, 1);
	psnat_ecmp_inflight_put(&net, &key, 1, false);
	psnat_ecmp_sweep(&net, net.ecmp);
	assert(net.stats.ecmp_timeouts.v == 0);
	jiffies++;
	psnat_ecmp_sweep(&net, net.ecmp);
	assert(net.stats.ecmp_timeouts.v == 1000 && live_allocs == 1);

	/* A flood stays within the limit and replaces the oldest ones. */
	for (u32 i = 0; i < 4 * PSNAT_ECMP_INFLIGHT_MAX; i++) {
		key = flow_key(10000 + i, 1, 1);
		psnat_ecmp_inflight_put(&net, &key, 1, false);
	}
	for (u32 i = 4 * PSNAT_ECMP_INFLIGHT_MAX - 1000; i < 4 * PSNAT_ECMP_INFLIGHT_MAX - 1; i++) {
		key = flow_key(10000 + i, 1, 1);
		assert(psnat_ecmp_inflight_pop(net.ecmp, &key, 1, &t, &explored));
	}
	key = flow_key(10000 + 4 * PSNAT_ECMP_INFLIGHT_MAX - 1, 1, 1);
	assert(atomic_read(&net.ecmp->inflight_active) <=
	       PSNAT_ECMP_INFLIGHT_MAX + PSNAT_ECMP_INFLIGHT_BUCKETS);
	assert(psnat_ecmp_inflight_pop(net.ecmp, &key, 1, &t, &explored));
	drain();
	puts("PASS: ECMP times 10,000 flows at once and counts each timeout once");
}

static void test_random_operations(void)
{
	for (int i = 0; i < 300000; i++) {
		struct psnat_ecmp_dst_key key = dst_key(1 + get_random_u32() % (i % 2 ? 20 : 3000));
		struct psnat_ecmp_inflight_key flow = flow_key(key.remote_ip, (u16)(get_random_u32() % 64), 1);
		struct psnat_ecmp_cands cands;
		bool tracked, explore;
		unsigned int n;
		u64 t;

		if (i % 50 == 0)
			jiffies += (unsigned long)(i / 100000) * HZ;
		fail_alloc = get_random_u32() % 5 == 0;
		n = psnat_ecmp_pick_candidates(&net, &key, all_ports, &cands, &tracked, &explore);
		assert(n <= PSNAT_ECMP_TOP_PORTS && !n == !cands.heap);
		for (unsigned int c = 0; c < n; c++)
			assert(psnat_ecmp_cand_next(&cands));
		kfree(cands.heap);
		psnat_ecmp_inflight_put(&net, &flow, 1, false);
		if (get_random_u32() & 1)
			psnat_ecmp_inflight_pop(net.ecmp, &flow, get_random_u32() & 1, &t, &explore);
		if (i % 5000 == 0)
			psnat_ecmp_sweep(&net, net.ecmp);
		psnat_ecmp_record(&net, &key, (u16)(1024 + get_random_u32() % 2000), get_random_u32() % 200000,
				  get_random_u32() % 16 == 0, get_random_u32() & 1);
	}
	fail_alloc = false;
	assert(atomic_read(&net.ecmp->dsts_active) > 1000);
	drain();
	puts("PASS: ECMP eviction, expiry and failed allocations leak and corrupt nothing");
}

static void test_dns_is_left_out(void)
{
	for (u32 port = 0; port < 65536; port++) {
		assert(psnat_ecmp_wants(IPPROTO_TCP, htons((u16)port)));
		assert(psnat_ecmp_wants(IPPROTO_UDP, htons((u16)port)) == (port != 53));
		assert(!psnat_ecmp_wants(IPPROTO_ICMP, htons((u16)port)));
	}
	puts("PASS: ECMP leaves out DNS over UDP and nothing else");
}

int main(void)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	memset(all_ports, 0xff, sizeof(all_ports));
	net.ecmp = psnat_ecmp_table_alloc();
	assert(net.ecmp);
	test_port_list_grows_on_demand();
	test_candidate_order();
	test_ports_expire();
	test_bad_ports();
	test_busy_candidates();
	test_port_limit();
	test_no_memory();
	test_many_long_lived_flows();
	test_many_destinations();
	test_flows_being_timed();
	test_random_operations();
	test_dns_is_left_out();
	free(net.ecmp);
	return 0;
}
