// SPDX-License-Identifier: GPL-2.0-only
/* Runs the EIM and EIF lifetime code of kernel/psnat.c itself, which the
 * Makefile copies to eim_flows.h. tests/eim_lifecycle.c is a model of the EIM
 * part that also covers threads.
 */
#include "kernel_shim.h"
#include "psnat_uapi.h"
#include "selector.h"

enum {
	IPS_SEEN_REPLY_BIT = 1,
	IPS_CONFIRMED_BIT = 3,
	IPS_DYING_BIT = 9,
	IPS_OFFLOAD_BIT = 14,
};

enum { IP_CT_DIR_ORIGINAL, IP_CT_DIR_REPLY, IP_CT_DIR_MAX };

struct nf_conntrack_end {
	struct { __be32 ip; } u3;
	struct { struct { __be16 port; } udp; } u;
};
struct nf_conntrack_tuple { struct nf_conntrack_end src, dst; };
struct nf_conn_acct { struct { atomic64_t packets; } counter[IP_CT_DIR_MAX]; };
struct nf_conntrack { atomic_t use; };
struct nf_conn {
	struct nf_conntrack ct_general;
	unsigned long status;
	unsigned long timeout;
	struct { struct nf_conntrack_tuple tuple; } tuplehash[IP_CT_DIR_MAX];
	struct nf_conn_acct acct;
	bool counted;
};
struct sock;

#define test_bit(bit, word) (*(word) >> (bit) & 1UL)
#define refcount_read(ref) atomic_read(ref)
#define nf_ct_is_dying(ct) (checks++, test_bit(IPS_DYING_BIT, &(ct)->status))
#define nf_ct_is_confirmed(ct) test_bit(IPS_CONFIRMED_BIT, &(ct)->status)
#define nf_ct_is_expired(ct) time_after_eq(jiffies, (ct)->timeout)
#define nf_conntrack_get(ref) atomic_inc(&(ref)->use)

#define nf_conn_acct_find(ct) ((ct)->counted ? &(ct)->acct : NULL)
#define nf_ct_zone(ct) (ct)
#define nf_ct_zone_id(zone, dir) ((void)(zone), 0)
#define atomic64_read(a) ((a)->v)
#define sock_diag_save_cookie(sk, cookie) memset(cookie, 1, 8)
#define jhash_2words(a, b, seed) ((a) * 31 + (b) + (seed))

static unsigned int live_cts;
static unsigned long checks;	/* flows looked at */

static void nf_ct_put(struct nf_conn *ct)
{
	assert(!locks_held && atomic_read(&ct->ct_general.use) > 0);
	if (--ct->ct_general.use.v)
		return;
	live_cts--;
	free(ct);
}

struct psnat_policy { u32 id; };
struct psnat_eim_table;
struct psnat_net {
	struct psnat_eim_table *eim;
	bool reap_stop;
	struct delayed_work reaper;
	struct { atomic64_t eim_evictions; } stats;
};

#include "eim_flows.h"

static struct psnat_net net;

static struct nf_conn *flow_new(bool confirmed, unsigned int seconds)
{
	struct nf_conn *ct = calloc(1, sizeof(*ct));

	assert(ct);
	atomic_set(&ct->ct_general.use, 1);
	ct->status = confirmed ? 1UL << IPS_CONFIRMED_BIT : 0;
	ct->timeout = jiffies + seconds * HZ;
	live_cts++;
	return ct;
}

static void flow_end(struct nf_conn *ct)
{
	ct->status |= 1UL << IPS_DYING_BIT;
	nf_ct_put(ct);
}

static struct psnat_eim_key eim_key(u32 ip, u16 port)
{
	struct psnat_eim_key key;

	memset(&key, 0, sizeof(key));
	key.src_ip = ip;
	key.public_ip = 9;
	key.src_port = htons(port);
	key.proto = IPPROTO_UDP;
	return key;
}

static u16 publish(const struct psnat_eim_key *key, u16 port, struct nf_conn *ct)
{
	bool anchored;

	return psnat_eim_publish(&net, key, port, ct, false, NULL, &anchored);
}

static bool bound(const struct psnat_eim_key *key)
{
	u16 port;

	return psnat_eim_lookup(&net, key, &port);
}

static void sweep(void)
{
	psnat_eif_sweep(net.eim, false, 0);
	for (unsigned int b = 0; b < PSNAT_EIM_BUCKETS; b++)
		psnat_eim_sweep_bucket(net.eim, &net.eim->buckets[b], false);
}

static void run(unsigned int seconds)
{
	for (unsigned int i = 0; i < 2 * seconds; i++) {
		jiffies += HZ / 2;
		sweep();
	}
}

static struct psnat_eif_map *map_new(const struct psnat_eim_key *key, u16 port)
{
	struct psnat_eif_map *map = kzalloc(sizeof(*map), GFP_ATOMIC);

	assert(map);
	psnat_flows_init(&map->flows);
	psnat_flows_init(&map->waiting);
	map->src_ip = key->src_ip;
	map->src_port = key->src_port;
	map->public_ip = key->public_ip;
	map->public_port = htons(port);
	hlist_add_head(&map->node,
		       &psnat_eif_bucket(net.eim, map->public_ip, map->public_port)->maps);
	atomic_inc(&net.eim->eif_maps);
	return map;
}

static void map_send(struct psnat_eif_map *map, struct nf_conn *ct)
{
	static const struct psnat_policy pol = { .id = 1 };
	const unsigned int count = map->flows.count;

	ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple.src.u3.ip = map->src_ip;
	ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple.src.u.udp.port = map->src_port;
	ct->tuplehash[IP_CT_DIR_REPLY].tuple.dst.u3.ip = map->public_ip;
	ct->tuplehash[IP_CT_DIR_REPLY].tuple.dst.u.udp.port = map->public_port;
	psnat_eif_publish(net.eim, ct, &pol, 1, 0, NULL);
	assert(map->flows.count <= count + 1 && !map->owner_cookie[0]);
}

static void map_receive(struct psnat_eif_map *map, struct nf_conn *ct)
{
	LIST_HEAD(retired);

	psnat_eif_track_inbound_locked(map, ct, &retired);
	psnat_flows_put(&retired);
}

static void check_empty(void)
{
	psnat_eif_sweep(net.eim, true, 0);
	psnat_eim_table_drain(&net);
	assert(!atomic_read(&net.eim->active) && !atomic_read(&net.eim->eif_maps));
	for (unsigned int port = 0; port < 65536; port++)
		assert(!atomic_read(&net.eim->port_use[port]));
	assert(!live_allocs && !live_cts && !locks_held);
}

static void test_any_flow_keeps_the_binding(void)
{
	enum { FLOWS = 1000 };
	struct psnat_eim_key key = eim_key(1, 1);
	struct nf_conn *cts[FLOWS];

	for (int lasting = 0; lasting < FLOWS; lasting += FLOWS / 9) {
		for (int i = 0; i < FLOWS; i++) {
			cts[i] = flow_new(true, 100000);
			assert(publish(&key, 5000, cts[i]) == 5000);
		}
		for (int i = 0; i < FLOWS; i++) {
			if (i != lasting)
				flow_end(cts[i]);
		}
		sweep();
		assert(live_cts == 1);
		run(600);
		assert(bound(&key));
		flow_end(cts[lasting]);
		run(120);
		assert(atomic_read(&net.eim->active) == 1);
		run(1);
		assert(atomic_read(&net.eim->active) == 0);
	}
	check_empty();
	puts("PASS: the last of 1,000 flows keeps a binding, whichever it is");
}

static void test_flow_states(void)
{
	struct psnat_eim_key key = eim_key(1, 1);
	struct nf_conn *ct = flow_new(true, 0);

	/* The old timeout may still be visible right after the confirmation. */
	publish(&key, 5000, ct);
	sweep();
	assert(atomic_read(&ct->ct_general.use) == 2);
	ct->timeout = jiffies + 30 * HZ;
	run(29);
	assert(atomic_read(&ct->ct_general.use) == 2);
	/* Conntrack has not collected it yet. */
	run(2);
	assert(atomic_read(&ct->ct_general.use) == 1);
	nf_ct_put(ct);

	ct = flow_new(true, 0);
	ct->status |= 1UL << IPS_OFFLOAD_BIT;
	publish(&key, 5000, ct);
	run(300);
	assert(bound(&key) && atomic_read(&ct->ct_general.use) == 2);
	flow_end(ct);

	/* Dropped after the NAT hook. The claim table holds the other reference. */
	ct = flow_new(false, 0);
	publish(&key, 5000, ct);
	run(1);
	assert(atomic_read(&ct->ct_general.use) == 2);
	run(2);
	assert(atomic_read(&ct->ct_general.use) == 1);
	nf_ct_put(ct);
	check_empty();
	puts("PASS: just confirmed, expired, offloaded and dropped flows");
}

static void test_flood(void)
{
	enum { PER_TICK = 40, LIVE = 60 * HZ * PER_TICK };
	struct nf_conn **cts = calloc(LIVE, sizeof(*cts));
	struct psnat_eim_key key = eim_key(1, 1);
	struct psnat_eif_map *map = map_new(&key, 5000);

	assert(cts);
	/* The reaper does not run at all. */
	for (int i = 0; i < 3 * LIVE; i++) {
		struct nf_conn **ct = &cts[i % LIVE];

		if (i % PER_TICK == 0)
			jiffies++;
		if (*ct)
			flow_end(*ct);
		*ct = flow_new(true, 60);
		publish(&key, 5000, *ct);
		map_send(map, *ct);
		assert(live_cts < LIVE + LIVE / 2);
	}
	for (int i = 0; i < LIVE; i++)
		flow_end(cts[i]);
	sweep();
	assert(!live_cts);
	free(cts);
	check_empty();
	puts("PASS: a flood of new flows does not pile up ended ones");
}

static void test_full_table(void)
{
	struct psnat_eim_key key, inbound = eim_key(1, 2);
	struct psnat_eim_key answered = eim_key(1, 3), offloaded = eim_key(1, 4);
	struct nf_conn *ct = flow_new(true, 100000), *silent = flow_new(true, 100000);
	struct nf_conn *fast = flow_new(true, 100000);
	struct nf_conn *in = flow_new(true, 100000);
	struct psnat_eif_map *map = map_new(&inbound, 5001);
	unsigned int bindings = 0;

	in->status |= 1UL << IPS_SEEN_REPLY_BIT;
	ct->status |= 1UL << IPS_SEEN_REPLY_BIT;
	fast->status |= 1UL << IPS_OFFLOAD_BIT;
	/* This endpoint has an answered inbound flow and one that nobody answers. */
	publish(&inbound, 5001, in);
	psnat_eim_detach_anchor(&net, &inbound, in);
	map_receive(map, in);
	run(200);
	assert(bound(&inbound));
	publish(&inbound, 5001, silent);
	publish(&answered, 5003, ct);
	publish(&offloaded, 5004, fast);

	for (u32 i = 0; atomic_read(&net.eim->active) < PSNAT_EIM_BINDINGS; i++) {
		key = eim_key(100 + (i >> 16), (u16)i);
		publish(&key, 6000, silent);
	}
	run(3);
	/* Enough to need room in nearly every bucket, though not to fill one. */
	for (u16 i = 0; i < 20000; i++) {
		key = eim_key(50, i);
		publish(&key, 7000, ct);
		bindings += bound(&key);
	}
	assert(bindings > 19900 && bound(&inbound));
	assert(bound(&answered) && bound(&offloaded));
	flow_end(silent);
	flow_end(ct);
	flow_end(in);
	flow_end(fast);
	check_empty();
	puts("PASS: a full table has room for new endpoints and keeps used ones");
}

static void test_longest_idle_goes_first(void)
{
	struct psnat_eim_key idle[2000], key;
	unsigned int old = 0, recent = 0;
	struct nf_conn *ct = flow_new(true, 100000);

	ct->status |= 1UL << IPS_SEEN_REPLY_BIT;
	for (u16 i = 0; i < 2000; i++) {
		struct nf_conn *once = flow_new(true, 100000);

		/* Neighbours are created in either order. */
		idle[i] = eim_key(1, i);
		publish(&idle[i], 5000, once);
		flow_end(once);
		if (i == 999)
			run(60);
	}
	run(1);
	for (u32 i = 0; atomic_read(&net.eim->active) < PSNAT_EIM_BINDINGS; i++) {
		key = eim_key(100 + (i >> 16), (u16)i);
		publish(&key, 6000, ct);
	}
	for (u16 i = 0; i < 3000; i++) {
		key = eim_key(50, i);
		publish(&key, 7000, ct);
	}
	for (int i = 0; i < 1000; i++) {
		old += !bound(&idle[i]);
		recent += !bound(&idle[1000 + i]);
	}
	assert(old > 400 && recent < old * 9 / 10);
	flow_end(ct);
	check_empty();
	puts("PASS: in a full table, the longest idle binding goes first");
}

static void test_offloaded_inbound_flow(void)
{
	struct psnat_eim_key key = eim_key(1, 1);

	for (int counted = 0; counted < 2; counted++) {
		struct psnat_eif_map *map = map_new(&key, 5000);
		struct nf_conn *out = flow_new(true, 100000), *in = flow_new(true, 100000);

		publish(&key, 5000, out);
		map_send(map, out);
		map_receive(map, in);
		in->status |= 1UL << IPS_OFFLOAD_BIT;
		in->counted = counted;
		in->acct.counter[IP_CT_DIR_ORIGINAL].packets.v = 9;
		flow_end(out);
		run(1);
		assert(map->waiting.count == 1 && !psnat_eif_map_live(map, true));
		/* The answer only goes through the flowtable. */
		in->acct.counter[IP_CT_DIR_REPLY].packets.v = 1;
		assert(psnat_eif_map_live(map, true) == counted);
		run(300);
		assert(bound(&key) == counted);
		flow_end(in);
		check_empty();
	}
	puts("PASS: an inbound flow that the flowtable took over counts once answered");
}

static void test_mapping_is_open_only_after_it_sent(void)
{
	static struct nf_conn *dropped[10000];
	struct psnat_eim_key key = eim_key(1, 1);

	for (int rate = 30; rate <= 1000; rate *= 5) {
		for (int lasting = 0; lasting < 2; lasting++) {
			struct psnat_eif_map *map = map_new(&key, 5000);
			struct nf_conn *ct = flow_new(true, 100000);

			if (lasting) {
				map_send(map, ct);
				sweep();
			}
			/* Everything else is dropped after the NAT hook. */
			for (int i = 0; i < 10 * rate; i++) {
				dropped[i] = flow_new(false, 0);
				map_send(map, dropped[i]);
				if (i % (rate / 10) == 0)
					jiffies += HZ / 10;
				if (i % (rate / 2) == 0)
					sweep();
				assert(psnat_eif_map_live(map, true) == lasting);
			}
			for (int i = 0; i < 10 * rate; i++)
				nf_ct_put(dropped[i]);
			flow_end(ct);
			check_empty();
		}
	}
	puts("PASS: dropped flows neither open a mapping nor close a used one");
}

static void test_inbound_flows(void)
{
	struct psnat_eim_key key = eim_key(1, 1);
	struct psnat_eif_map *map = map_new(&key, 5000);
	struct nf_conn *out = flow_new(true, 100000), *in[200], *late;

	publish(&key, 5000, out);
	map_send(map, out);
	for (int i = 0; i < 200; i++) {
		in[i] = flow_new(true, 100000);
		map_receive(map, in[i]);
	}
	assert(map->waiting.count == PSNAT_EIF_WAITING);
	/* Without them, a packet has nothing to go by, and not much to look at. */
	psnat_eif_sweep(net.eim, true, 0);
	assert(!atomic_read(&net.eim->eif_maps) && live_cts == 201);
	assert(atomic_read(&in[199]->ct_general.use) == 1);
	map = map_new(&key, 5000);
	map_send(map, out);
	for (int i = 0; i < 200; i++)
		map_receive(map, in[i]);
	for (int i = 0; i < 200; i++)
		flow_end(in[i]);
	run(1);
	assert(map->waiting.count == 0 && live_cts == 1);

	/* The host answers only after its last outbound flow has ended. */
	late = flow_new(true, 100000);
	map_receive(map, late);
	flow_end(out);
	run(10);
	assert(!psnat_eif_map_live(map, true));
	late->status |= 1UL << IPS_SEEN_REPLY_BIT;
	assert(psnat_eif_map_live(map, true));
	run(300);
	assert(psnat_eif_map_live(map, true) && bound(&key));
	flow_end(late);
	run(1);
	assert(!atomic_read(&net.eim->eif_maps) && bound(&key));
	run(120);
	assert(!bound(&key));
	check_empty();
	puts("PASS: answered inbound flows keep mapping and binding, others do not");
}

static void test_cost_per_packet(void)
{
	enum { FLOWS = 5000 };
	static struct nf_conn *cts[2 * FLOWS];
	struct psnat_eim_key key = eim_key(1, 1);
	struct psnat_eif_map *map = map_new(&key, 5000);
	unsigned long before;

	/* They end between two sweeps. */
	for (int i = 0; i < FLOWS; i++) {
		cts[i] = flow_new(true, 100000);
		map_send(map, cts[i]);
	}
	for (int i = 0; i < FLOWS; i++)
		cts[i]->status |= 1UL << IPS_DYING_BIT;
	jiffies += PSNAT_REAP_LAG;
	before = checks;
	assert(!psnat_eif_map_live(map, true));
	/* Another endpoint may not take the port before the next sweep. */
	assert(psnat_eif_map_live(map, false));
	assert(checks - before <= 2 * PSNAT_FLOW_WALK);
	for (int i = 0; i < FLOWS; i++)
		nf_ct_put(cts[i]);
	sweep();
	assert(!live_cts);
	map = map_new(&key, 5000);

	/* Remote hosts whose flows last for 200 more, without any sweep. */
	for (int i = 0; i < 2 * FLOWS; i++) {
		cts[i] = flow_new(true, 100000);
		before = checks;
		map_receive(map, cts[i]);
		assert(checks - before <= 1 + PSNAT_FLOW_PRUNE);
		cts[i]->status |= 1UL << IPS_SEEN_REPLY_BIT;
		if (i >= 200)
			flow_end(cts[i - 200]);
		assert(live_cts < 500);
	}
	for (int i = 2 * FLOWS - 200; i < 2 * FLOWS; i++)
		flow_end(cts[i]);
	check_empty();
	puts("PASS: a packet looks at few flows, and answered inbound ones do not pile up");
}

static void test_no_memory_and_removal(void)
{
	struct psnat_eim_key key = eim_key(1, 1);
	struct nf_conn *ct = flow_new(true, 100000);

	fail_alloc = true;
	assert(publish(&key, 5000, ct) == 5000 && !bound(&key));
	fail_alloc = false;
	publish(&key, 5000, ct);
	psnat_eim_detach_anchor(&net, &key, ct);
	assert(atomic_read(&ct->ct_general.use) == 1 && bound(&key));
	psnat_eim_forget(&net, &key, 5001);
	assert(bound(&key));
	psnat_eim_forget(&net, &key, 5000);
	assert(!bound(&key));
	publish(&key, 5000, ct);
	psnat_eim_flush_ip(&net, 8);
	assert(bound(&key));
	psnat_eim_flush_ip(&net, 9);
	assert(!bound(&key));
	flow_end(ct);
	check_empty();
	puts("PASS: failed allocations, detached flows and lost addresses leak nothing");
}

int main(void)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	net.eim = psnat_eim_table_alloc();
	assert(net.eim);
	test_any_flow_keeps_the_binding();
	test_flow_states();
	test_flood();
	test_full_table();
	test_longest_idle_goes_first();
	test_offloaded_inbound_flow();
	test_mapping_is_open_only_after_it_sent();
	test_inbound_flows();
	test_cost_per_packet();
	test_no_memory_and_removal();
	free(net.eim);
	return 0;
}
