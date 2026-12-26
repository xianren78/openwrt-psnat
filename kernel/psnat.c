// SPDX-License-Identifier: GPL-2.0-only
/* Policy & ECMP-aware IPv4 source NAT with pending-claim tracking. */
#include <linux/atomic.h>
#include <linux/bitmap.h>
#include <linux/cgroup.h>
#include <linux/errno.h>
#include <linux/icmp.h>
#include <linux/if_arp.h>
#include <linux/if_ether.h>
#include <linux/if_pppox.h>
#include <linux/if_vlan.h>
#include <linux/in.h>
#include <linux/inetdevice.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/jhash.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/list.h>
#include <linux/math64.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/netdevice.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/notifier.h>
#include <linux/random.h>
#include <linux/ratelimit.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <linux/sock_diag.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/version.h>
#include <linux/workqueue.h>
#include <uapi/linux/ppp_defs.h>
#include <net/genetlink.h>
#include <net/ip.h>
#include <net/net_namespace.h>
#include <net/netns/generic.h>
#include <net/route.h>
#include <net/netfilter/nf_conntrack_labels.h>
#include <net/sock.h>
#include <net/udp.h>
#include <net/netfilter/nf_conntrack.h>
#include <net/netfilter/nf_conntrack_acct.h>
#include <net/netfilter/nf_conntrack_core.h>
#include <net/netfilter/nf_conntrack_zones.h>
#include <net/netfilter/nf_nat.h>
#include <net/netfilter/nf_nat_masquerade.h>

#include "psnat_uapi.h"
#include "selector.h"

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 2, 0)
#error "psnat requires Linux 6.2 or newer (get_random_u32_below)"
#endif
#if !IS_ENABLED(CONFIG_NF_NAT_MASQUERADE)
#error "psnat requires CONFIG_NF_NAT_MASQUERADE"
#endif

#define PSNAT_CLAIM_BUCKETS		128
#define PSNAT_CLAIM_WAYS			8
#define PSNAT_EXTEND_BURST		16
#define PSNAT_CLAIM_REAP_INTERVAL	(HZ / 2)
#define PSNAT_EIM_BUCKETS		4096
/* A public address has no more ports than this. A binding outlives its flows by
 * two minutes, so nf_conntrack_max does not stop a LAN host that uses a new
 * source for every packet.
 */
#define PSNAT_EIM_BINDINGS		65536
/* Two minutes, however long before the last flow ended the reaper saw it. */
#define PSNAT_EIM_IDLE_TTL		(120 * HZ + PSNAT_CLAIM_REAP_INTERVAL)
#define PSNAT_FLOW_GRACE		(2 * HZ)
#define PSNAT_REAP_LAG			(2 * HZ)	/* the reaper has seen every flow by then */
#define PSNAT_FLOW_SWEEP		256	/* flows of a list checked per lock hold */
#define PSNAT_FLOW_PRUNE		4	/* flows checked per new flow */
#define PSNAT_FLOW_WALK			64	/* flows of a mapping a packet looks at */
#define PSNAT_ECMP_INFLIGHT_BUCKETS	2048
#define PSNAT_ECMP_INFLIGHT_TIMEOUT	((5 * HZ) / 2)
#define PSNAT_ECMP_DST_BUCKETS		4096
/* Limits per netns for flows being timed, destinations, and learned ports beyond
 * the first few of each destination. All are allocated on demand. The limits stop
 * a LAN host that opens connections in bulk from taking all the memory: about
 * 17 MiB in total on 64-bit. In a full table, a new flow or destination replaces
 * an old one of its bucket, and a new port only a worse one.
 */
#define PSNAT_ECMP_INFLIGHT_MAX		16384
#define PSNAT_ECMP_DST_MAX		65536
#define PSNAT_ECMP_EXTRA_PORTS_MAX	(256 * 1024)
/* A learned port stays busy for its destination while the flow that measured it
 * lives, so these bound how many long-lived (proxy) flows per destination can
 * run before new ones find every preferred port taken and fall back. Trying all
 * of them takes no more than half of the default probe budget. Going on after
 * PSNAT_ECMP_FAST_PROBES busy ones is limited to PSNAT_ECMP_DEEP_BURST flows per
 * 125 ms, so that a flood does not cost too much.
 */
#define PSNAT_ECMP_TOP_PORTS		512
#define PSNAT_ECMP_FAST_PROBES		128
#define PSNAT_ECMP_DEEP_BURST		64
#define PSNAT_ECMP_FIRST_PORTS		4
#define PSNAT_ECMP_MIN_PORTS		4
#define PSNAT_ECMP_EXPLORE_DENOM		5
#define PSNAT_ECMP_REFILL_EXPLORE_DENOM	3
#define PSNAT_ECMP_PORT_TTL		(1800 * HZ)
#define PSNAT_ECMP_PORT_STALE_AGE	(300 * HZ)
#define PSNAT_ECMP_DST_IDLE_TTL		(3600 * HZ)
#define PSNAT_ECMP_FAIL_COOLDOWN		(60 * HZ)
#define PSNAT_ECMP_TIER_MAX		4u
/* Microsecond units via div_u64 (32-bit safe). */
#define PSNAT_ECMP_MIN_RTT_US		50000u
#define PSNAT_ECMP_EVICT_RTT_US		25000u
#define PSNAT_ECMP_TIER_SLACK_US		5000u
#define PSNAT_ECMP_RETRANS_US		950000u
#define PSNAT_ECMP_FAIL_PENALTY_US	500000u
#define PSNAT_ECMP_MAX_FAILS		8u

struct psnat_policy {
	u32 id;
	struct list_head list;
	struct rcu_head rcu;
	bool by_ifindex;
	int ifindex;
	bool auto_budget;
	struct ratelimit_state extend_limit;
	struct ratelimit_state ecmp_limit;
	char ifname[IFNAMSIZ];
	char ingress_ifname[IFNAMSIZ];
	char eif_cgroups[PSNAT_EIF_CGROUPS_LEN];
	__be32 public_ip;
	u32 flags;
	u32 count;
	u32 budget;
	u32 stride;
	u8 port_bits[PSNAT_BITMAP_BYTES];
	/* ports[0..count-1] followed by precomputed hybrid order[0..count-1]. */
	u16 data[];
};

struct psnat_claim_key {
	__be32 remote_ip;
	__be32 public_ip;
	__be16 remote_port;
	__be16 public_port;
	u16 zone_id;
	u8 proto;
	u8 pad;
};

struct psnat_claim_slot {
	struct psnat_claim_key key;
	struct nf_conn *ct;
};

struct psnat_claim_bucket {
	spinlock_t lock;
	struct psnat_claim_slot slots[PSNAT_CLAIM_WAYS];
};

struct psnat_claim_table {
	u32 hash_seed;
	atomic_t active;
	struct psnat_claim_bucket buckets[PSNAT_CLAIM_BUCKETS];
};

struct psnat_eim_key {
	__be32 src_ip;
	__be32 public_ip;
	__be16 src_port;
	u16 zone_id;
	u8 proto;
	u8 pad[3];
};

/* A conntrack entry that keeps an EIM binding or an EIF mapping alive. */
struct psnat_flow {
	struct list_head node;
	struct nf_conn *ct;
	unsigned long born;
};

/* Flows that are new or were just found alive are at the end. */
struct psnat_flows {
	struct list_head list;
	unsigned int count;
	unsigned int unchecked;		/* what is left of the current sweep */
	unsigned long last_confirmed;	/* when a live confirmed flow was last seen */
};

/* One internal UDP endpoint and the public port it uses for every remote. */
struct psnat_eim_binding {
	struct hlist_node node;
	struct psnat_flows flows;
	struct psnat_eim_key key;
	u16 public_port; /* host order */
	unsigned long last_live;	/* last time a flow used it */
	unsigned long last_inbound;	/* the same for inbound flows, not in the list */
};

struct psnat_eim_bucket {
	spinlock_t lock;
	struct hlist_head bindings;
};

#define PSNAT_EIF_BUCKETS		4096
/* Remote hosts create these at will, unlike flows the inside has sent on. */
#define PSNAT_EIF_WAITING		64	/* per mapping */

/* One public UDP endpoint and the single internal endpoint that owns it. */
struct psnat_eif_map {
	struct hlist_node node;
	struct psnat_flows flows;	/* outbound, or inbound and answered */
	struct psnat_flows waiting;	/* inbound, not answered when last seen */
	u32 policy_id;
	int ifindex;
	__be32 public_ip;
	__be32 src_ip;
	__be16 public_port;
	__be16 src_port;
	u16 zone_id;		/* public side */
	u16 src_zone_id;	/* internal side */
	__u32 owner_cookie[2];	/* router socket that opened it, 0 for a host */
};

struct psnat_eif_bucket {
	spinlock_t lock;
	struct hlist_head maps;
};

struct psnat_eim_table {
	struct psnat_eif_bucket reverse[PSNAT_EIF_BUCKETS];
	atomic_t eif_maps;
	u32 hash_seed;
	atomic_t active;
	atomic_t port_use[65536];
	struct psnat_eim_bucket buckets[PSNAT_EIM_BUCKETS];
};

struct psnat_ecmp_inflight_key {
	__be32 remote_ip;
	__be32 public_ip;
	__be16 remote_port;
	u16 public_port; /* host order */
	u16 zone_id;
	u8 proto;
	u8 pad;
};

/* A flow that waits for its first reply. */
struct psnat_ecmp_inflight {
	struct hlist_node node;
	struct psnat_ecmp_inflight_key key;
	unsigned long ct_cookie;
	u64 t_syn_ns;
	unsigned long born;
	bool explored;
};

struct psnat_ecmp_inflight_bucket {
	spinlock_t lock;
	struct hlist_head flows;	/* newest first */
};

struct psnat_ecmp_dst_key {
	__be32 remote_ip;
	__be32 public_ip;
	__be16 remote_port;
	u16 zone_id;
	u8 proto;
	u8 pad[3];
};

struct psnat_ecmp_port {
	u16 port; /* host order; 0 = empty */
	u16 fails;
	u32 rtt_us;
	u32 last_seen;	/* jiffies */
	u32 last_fail;
};

struct psnat_ecmp_dst {
	struct hlist_node node;
	struct psnat_ecmp_dst_key key;
	unsigned long last_used;
	u32 baseline_rtt_us;
	bool warmed;
	u64 hits;
	unsigned int n_ports;		/* allocated, a power of two or 0 */
	struct psnat_ecmp_port *ports;
};

/* Learned ports to try for a new flow: a few near-best ones in random order, then
 * a min-heap of the others. Usually one of the first is free, so sorting them all
 * would be a waste.
 */
struct psnat_ecmp_cands {
	u64 *heap;	/* score << 16 | port */
	unsigned int n_heap;
	unsigned int n_first;
	u16 first[PSNAT_ECMP_TIER_MAX];
};

struct psnat_ecmp_dst_bucket {
	spinlock_t lock;
	struct hlist_head dsts;
};

struct psnat_ecmp_table {
	u32 hash_seed;
	atomic_t gen;
	atomic_t inflight_active;
	atomic_t udp_inflight_active;
	atomic_t dsts_active;
	atomic_t extra_ports;
	struct psnat_ecmp_inflight_bucket inflight[PSNAT_ECMP_INFLIGHT_BUCKETS];
	struct psnat_ecmp_dst_bucket dsts[PSNAT_ECMP_DST_BUCKETS];
};

#ifdef CONFIG_NETFILTER_INGRESS
struct psnat_ecmp_dev_hook {
	struct list_head list;
	struct rcu_head rcu;
	struct net_device *dev;
	struct nf_hook_ops hook;
};
#endif

struct psnat_stats {
	atomic64_t selected;
	atomic64_t pending_hits;
	atomic64_t recheck_hits;
	atomic64_t exhausted;
	atomic64_t extended;
	atomic64_t budget_miss;
	atomic64_t claim_overflow;
	atomic64_t claims_reaped;
	atomic64_t nat_fail;
	atomic64_t icmp_mapped;
	atomic64_t eim_hits;
	atomic64_t eim_misses;
	atomic64_t eim_conflicts;
	atomic64_t eim_evictions;
	atomic64_t ecmp_hits;
	atomic64_t ecmp_explores;
	atomic64_t ecmp_fallbacks;
	atomic64_t ecmp_samples;
	atomic64_t ecmp_timeouts;
};

struct psnat_net {
	struct mutex lock;
	struct list_head policies;
#ifdef CONFIG_NETFILTER_INGRESS
	struct list_head ecmp_dev_hooks;
#endif
	struct net *net;
	struct work_struct unhook_work;
	unsigned int policy_count;
	/* Bumped under lock on every policy list change; never 0 (see dump). */
	unsigned int policy_gen;
	bool hook_registered;
	bool ecmp_hook_registered;
	bool reap_stop;
	bool eif_used;
	struct nf_hook_ops nat_hook;
	struct nf_hook_ops dnat_hook;
	struct nf_hook_ops eif_hooks[2];	/* router services, in and out */
	struct nf_hook_ops ecmp_hook;
	struct psnat_claim_table *claims;
	struct psnat_eim_table *eim;
	struct psnat_ecmp_table *ecmp;
	struct delayed_work reaper;
	struct psnat_stats stats;
};

static unsigned int psnat_net_id __read_mostly;
static struct genl_family psnat_family;

static inline u32 psnat_claim_hash(const struct psnat_claim_table *claims,
				  const struct psnat_claim_key *key)
{
	return jhash(key, sizeof(*key), claims->hash_seed) &
	       (PSNAT_CLAIM_BUCKETS - 1);
}

static inline bool psnat_claim_slot_stale(const struct psnat_claim_slot *slot)
{
	struct nf_conn *ct = slot->ct;

	/* A queued packet may still confirm after an arbitrary delay. */
	return nf_ct_is_confirmed(ct) || nf_ct_is_dying(ct) ||
	       refcount_read(&ct->ct_general.use) <= 1;
}

static struct psnat_claim_table *psnat_claim_table_alloc(void)
{
	struct psnat_claim_table *claims;
	unsigned int i;

	claims = kvzalloc(sizeof(*claims), GFP_KERNEL);
	if (!claims)
		return NULL;

	claims->hash_seed = get_random_u32();
	atomic_set(&claims->active, 0);
	for (i = 0; i < PSNAT_CLAIM_BUCKETS; i++)
		spin_lock_init(&claims->buckets[i].lock);

	return claims;
}

static unsigned int psnat_claim_sweep_bucket(struct psnat_claim_table *claims,
					    struct psnat_claim_bucket *bucket,
					    bool drain_all)
{
	struct nf_conn *to_put[PSNAT_CLAIM_WAYS];
	unsigned int n_put = 0, i;

	spin_lock_bh(&bucket->lock);
	for (i = 0; i < PSNAT_CLAIM_WAYS; i++) {
		struct psnat_claim_slot *slot = &bucket->slots[i];

		if (!slot->ct)
			continue;
		if (drain_all || psnat_claim_slot_stale(slot)) {
			to_put[n_put++] = slot->ct;
			slot->ct = NULL;
			atomic_dec(&claims->active);
		}
	}
	spin_unlock_bh(&bucket->lock);

	for (i = 0; i < n_put; i++)
		nf_ct_put(to_put[i]);

	return n_put;
}

static void psnat_claim_table_drain(struct psnat_net *pnet)
{
	struct psnat_claim_table *claims = pnet->claims;
	unsigned int b, reaped = 0;

	if (!claims)
		return;

	for (b = 0; b < PSNAT_CLAIM_BUCKETS; b++)
		reaped += psnat_claim_sweep_bucket(claims, &claims->buckets[b],
						  true);

	if (reaped)
		atomic64_add(reaped, &pnet->stats.claims_reaped);
}

static inline u32 psnat_eim_hash(const struct psnat_eim_table *eim,
				const struct psnat_eim_key *key)
{
	return jhash(key, sizeof(*key), eim->hash_seed) &
	       (PSNAT_EIM_BUCKETS - 1);
}

static bool psnat_flow_dead(const struct psnat_flow *flow)
{
	struct nf_conn *ct = flow->ct;

	if (nf_ct_is_dying(ct) || refcount_read(&ct->ct_general.use) <= 1)
		return true;
	/* A flow that was confirmed only just may still show its old timeout on
	 * this CPU, which looks expired.
	 */
	if (time_before(jiffies, flow->born + PSNAT_FLOW_GRACE))
		return false;
	/* If an unconfirmed packet is dropped after NAT setup, both claim and
	 * EIM tables hold a ref (use == 2). Release the flow so that
	 * psnat_claim_reaper observes use <= 1 and reclaims ct.
	 */
	if (!nf_ct_is_confirmed(ct))
		return true;
	/* Conntrack may take a minute to collect an expired entry. The timeout of
	 * an offloaded one is not kept up to date.
	 */
	return nf_ct_is_expired(ct) && !test_bit(IPS_OFFLOAD_BIT, &ct->status);
}

static bool psnat_flow_answered(const struct psnat_flow *flow)
{
	const struct nf_conn_acct *acct;

	if (test_bit(IPS_SEEN_REPLY_BIT, &flow->ct->status))
		return true;
	/* The flowtable does not set that bit if it takes over before the reply,
	 * but with accounting it counts the packets.
	 */
	if (!test_bit(IPS_OFFLOAD_BIT, &flow->ct->status))
		return false;
	acct = nf_conn_acct_find(flow->ct);
	return acct && atomic64_read(&acct->counter[IP_CT_DIR_REPLY].packets) > 0;
}

static void psnat_flows_init(struct psnat_flows *flows)
{
	INIT_LIST_HEAD(&flows->list);
	flows->count = 0;
	flows->unchecked = 0;
	flows->last_confirmed = jiffies - PSNAT_REAP_LAG;
}

/* Best effort: without memory, only the idle timer keeps the binding. */
static bool psnat_flow_add(struct psnat_flows *flows, struct nf_conn *ct)
{
	struct psnat_flow *flow = kmalloc(sizeof(*flow), GFP_ATOMIC);

	if (!flow)
		return false;
	nf_conntrack_get(&ct->ct_general);
	flow->ct = ct;
	flow->born = jiffies;
	list_add_tail(&flow->node, &flows->list);
	flows->count++;
	return true;
}

/* Check the n flows that were not checked for the longest time. A dead flow
 * still counts towards nf_conntrack_max until it is dropped here, so this also
 * runs for every new flow. The reaper alone could not keep up with a flood.
 */
static void psnat_flows_prune(struct psnat_flows *flows, unsigned int n,
			      struct list_head *retired)
{
	for (n = min(n, flows->count); n; n--) {
		struct psnat_flow *flow = list_first_entry(&flows->list,
							   struct psnat_flow, node);

		if (psnat_flow_dead(flow)) {
			list_move_tail(&flow->node, retired);
			flows->count--;
		} else {
			if (nf_ct_is_confirmed(flow->ct))
				flows->last_confirmed = jiffies;
			list_move_tail(&flow->node, &flows->list);
		}
	}
}

/* Check the next part of a list and return true if flows are left. The caller
 * repeats this for as long as it sets more, and releases the lock in between.
 */
static bool psnat_flows_sweep(struct psnat_flows *flows, bool first, bool *more,
			      struct list_head *retired)
{
	unsigned int n;

	if (first)
		flows->unchecked = flows->count;
	n = min_t(unsigned int, flows->unchecked, PSNAT_FLOW_SWEEP);
	psnat_flows_prune(flows, n, retired);
	flows->unchecked -= n;
	if (flows->unchecked)
		*more = true;
	return flows->count > 0;
}

/* Drop conntrack references outside the bucket lock. */
static void psnat_flows_put(struct list_head *retired)
{
	struct psnat_flow *flow, *tmp;

	list_for_each_entry_safe(flow, tmp, retired, node) {
		nf_ct_put(flow->ct);
		kfree(flow);
	}
}

static struct psnat_eim_table *psnat_eim_table_alloc(void)
{
	struct psnat_eim_table *eim;
	unsigned int i;

	eim = kvzalloc(sizeof(*eim), GFP_KERNEL);
	if (!eim)
		return NULL;

	eim->hash_seed = get_random_u32();
	for (i = 0; i < PSNAT_EIF_BUCKETS; i++)
		spin_lock_init(&eim->reverse[i].lock);
	atomic_set(&eim->active, 0);
	for (i = 0; i < PSNAT_EIM_BUCKETS; i++)
		spin_lock_init(&eim->buckets[i].lock);

	return eim;
}

static struct psnat_eim_binding *
psnat_eim_find_locked(struct psnat_eim_bucket *bucket, const struct psnat_eim_key *key)
{
	struct psnat_eim_binding *binding;

	hlist_for_each_entry(binding, &bucket->bindings, node) {
		if (!memcmp(&binding->key, key, sizeof(*key)))
			return binding;
	}
	return NULL;
}

static void psnat_eim_free_locked(struct psnat_eim_table *eim,
				  struct psnat_eim_binding *binding,
				  struct list_head *retired)
{
	list_splice(&binding->flows.list, retired);
	hlist_del(&binding->node);
	atomic_dec(&eim->port_use[binding->public_port]);
	atomic_dec(&eim->active);
	kfree(binding);
}

/* RFC 4787 REQ-1, REQ-5 and REQ-6: a binding stays while any flow uses it and
 * for two more minutes, however long ago its last new flow was.
 */
static void psnat_eim_sweep_bucket(struct psnat_eim_table *eim,
				  struct psnat_eim_bucket *bucket,
				  bool drain_all)
{
	bool first = true, more;

	if (hlist_empty(&bucket->bindings))
		return;
	do {
		struct psnat_eim_binding *binding;
		struct hlist_node *tmp;
		LIST_HEAD(retired);

		more = false;
		spin_lock_bh(&bucket->lock);
		hlist_for_each_entry_safe(binding, tmp, &bucket->bindings, node) {
			if (drain_all)
				psnat_eim_free_locked(eim, binding, &retired);
			else if (psnat_flows_sweep(&binding->flows, first, &more, &retired))
				binding->last_live = jiffies;
			else if (time_after_eq(jiffies,
					       binding->last_live + PSNAT_EIM_IDLE_TTL))
				psnat_eim_free_locked(eim, binding, &retired);
		}
		spin_unlock_bh(&bucket->lock);
		psnat_flows_put(&retired);
		first = false;
		cond_resched();
	} while (more);
}

static void psnat_eim_table_drain(struct psnat_net *pnet)
{
	struct psnat_eim_table *eim = pnet->eim;
	unsigned int b;

	if (!eim)
		return;

	for (b = 0; b < PSNAT_EIM_BUCKETS; b++)
		psnat_eim_sweep_bucket(eim, &eim->buckets[b], true);
}

static void psnat_eim_flush_ip(struct psnat_net *pnet, __be32 ip)
{
	struct psnat_eim_table *eim = smp_load_acquire(&pnet->eim);
	unsigned int b;

	if (!eim || !ip)
		return;

	for (b = 0; b < PSNAT_EIM_BUCKETS; b++) {
		struct psnat_eim_bucket *bucket = &eim->buckets[b];
		struct psnat_eim_binding *binding;
		struct hlist_node *tmp;
		LIST_HEAD(retired);

		spin_lock_bh(&bucket->lock);
		hlist_for_each_entry_safe(binding, tmp, &bucket->bindings, node) {
			if (binding->key.public_ip == ip)
				psnat_eim_free_locked(eim, binding, &retired);
		}
		spin_unlock_bh(&bucket->lock);
		psnat_flows_put(&retired);
		cond_resched();
	}
}

static void psnat_maybe_drain_eim_locked(struct psnat_net *pnet)
{
	struct psnat_policy *pol;

	if (!pnet->eim)
		return;

	list_for_each_entry(pol, &pnet->policies, list) {
		if (pol->flags & PSNAT_POLICY_F_EIM_UDP)
			return;
	}

	if (pnet->hook_registered)
		synchronize_rcu();
	psnat_eim_table_drain(pnet);
}

/* The reaper ends idle bindings, so one that is still here is valid. */
static bool psnat_eim_lookup(struct psnat_net *pnet,
			    const struct psnat_eim_key *key, u16 *port_out)
{
	struct psnat_eim_table *eim = smp_load_acquire(&pnet->eim);
	struct psnat_eim_binding *binding;
	struct psnat_eim_bucket *bucket;

	if (!eim)
		return false;

	bucket = &eim->buckets[psnat_eim_hash(eim, key)];
	spin_lock_bh(&bucket->lock);
	binding = psnat_eim_find_locked(bucket, key);
	if (binding)
		*port_out = binding->public_port;
	spin_unlock_bh(&bucket->lock);

	return binding != NULL;
}

/* A full table means that someone creates endpoints in bulk. Replace the binding
 * that has been without a flow for the longest time or, failing that, one with a
 * single unanswered flow.
 */
static bool psnat_eim_make_room_locked(struct psnat_net *pnet,
				       struct psnat_eim_table *eim,
				       struct psnat_eim_bucket *bucket,
				       struct list_head *retired)
{
	struct psnat_eim_binding *binding, *idle = NULL, *unanswered = NULL;

	if (likely(atomic_read(&eim->active) < PSNAT_EIM_BINDINGS))
		return true;
	hlist_for_each_entry(binding, &bucket->bindings, node) {
		const struct psnat_flow *flow;

		if (time_before(jiffies, binding->last_inbound + PSNAT_REAP_LAG))
			continue;
		if (list_empty(&binding->flows.list)) {
			if (!idle || time_before(binding->last_live, idle->last_live))
				idle = binding;
			continue;
		}
		if (!list_is_singular(&binding->flows.list))
			continue;
		flow = list_first_entry(&binding->flows.list, struct psnat_flow, node);
		/* Without accounting, nobody knows if an offloaded flow has a reply. */
		if (!psnat_flow_answered(flow) &&
		    !test_bit(IPS_OFFLOAD_BIT, &flow->ct->status))
			unanswered = binding;	/* the last one is the oldest */
	}
	if (!idle)
		idle = unanswered;
	if (!idle)
		return false;
	psnat_eim_free_locked(eim, idle, retired);
	atomic64_inc(&pnet->stats.eim_evictions);
	return true;
}

static u16 psnat_eim_publish(struct psnat_net *pnet,
			    const struct psnat_eim_key *key, u16 port,
			    struct nf_conn *ct, bool force_update,
			    const u8 *allowed_bits, bool *anchored)
{
	struct psnat_eim_table *eim = smp_load_acquire(&pnet->eim);
	struct psnat_eim_binding *binding;
	struct psnat_eim_bucket *bucket;
	LIST_HEAD(retired);
	u16 result = port;

	*anchored = false;
	if (!eim || !port)
		return port;

	bucket = &eim->buckets[psnat_eim_hash(eim, key)];
	spin_lock_bh(&bucket->lock);
	binding = psnat_eim_find_locked(bucket, key);
	if (binding && binding->public_port != port) {
		bool allowed = allowed_bits &&
			       psnat_port_test(allowed_bits, binding->public_port);

		if (allowed) {
			/* A concurrent publisher was first. */
			binding->last_live = jiffies;
			result = binding->public_port;
			goto out;
		}
		/* It may use a different policy or generation. Keep our claim
		 * then, its port is not legal here.
		 */
		if (!force_update)
			goto out;
		psnat_eim_free_locked(eim, binding, &retired);
		binding = NULL;
	}
	if (!binding) {
		if (!psnat_eim_make_room_locked(pnet, eim, bucket, &retired))
			goto out;
		binding = kmalloc(sizeof(*binding), GFP_ATOMIC);
		if (!binding)
			goto out;
		psnat_flows_init(&binding->flows);
		binding->key = *key;
		binding->public_port = port;
		binding->last_inbound = jiffies - PSNAT_REAP_LAG;
		hlist_add_head(&binding->node, &bucket->bindings);
		atomic_inc(&eim->port_use[port]);
		atomic_inc(&eim->active);
	}
	binding->last_live = jiffies;
	psnat_flows_prune(&binding->flows, PSNAT_FLOW_PRUNE, &retired);
	*anchored = psnat_flow_add(&binding->flows, ct);
out:
	spin_unlock_bh(&bucket->lock);
	psnat_flows_put(&retired);

	if (!READ_ONCE(pnet->reap_stop) && !delayed_work_pending(&pnet->reaper))
		schedule_delayed_work(&pnet->reaper, PSNAT_CLAIM_REAP_INTERVAL);

	return result;
}

/* Forget a cached binding, unless a concurrent flow already moved it. */
static void psnat_eim_forget(struct psnat_net *pnet,
			    const struct psnat_eim_key *key, u16 port)
{
	struct psnat_eim_table *eim = smp_load_acquire(&pnet->eim);
	struct psnat_eim_binding *binding;
	struct psnat_eim_bucket *bucket;
	LIST_HEAD(retired);

	if (!eim)
		return;

	bucket = &eim->buckets[psnat_eim_hash(eim, key)];
	spin_lock_bh(&bucket->lock);
	binding = psnat_eim_find_locked(bucket, key);
	if (binding && binding->public_port == port)
		psnat_eim_free_locked(eim, binding, &retired);
	spin_unlock_bh(&bucket->lock);
	psnat_flows_put(&retired);
}

/* Restart the idle timer of a cached binding. Caller has BHs disabled. */
static void psnat_eim_touch(struct psnat_eim_table *eim,
			   const struct psnat_eim_key *key, u16 port)
{
	struct psnat_eim_bucket *bucket = &eim->buckets[psnat_eim_hash(eim, key)];
	struct psnat_eim_binding *binding;

	spin_lock(&bucket->lock);
	binding = psnat_eim_find_locked(bucket, key);
	if (binding && binding->public_port == port) {
		binding->last_live = jiffies;
		binding->last_inbound = jiffies;
	}
	spin_unlock(&bucket->lock);
}

static void psnat_eim_detach_anchor(struct psnat_net *pnet,
				   const struct psnat_eim_key *key,
				   struct nf_conn *ct)
{
	struct psnat_eim_table *eim = smp_load_acquire(&pnet->eim);
	struct psnat_eim_binding *binding;
	struct psnat_eim_bucket *bucket;
	struct psnat_flow *flow;
	LIST_HEAD(retired);

	if (!eim)
		return;

	bucket = &eim->buckets[psnat_eim_hash(eim, key)];
	spin_lock_bh(&bucket->lock);
	binding = psnat_eim_find_locked(bucket, key);
	if (binding) {
		list_for_each_entry_reverse(flow, &binding->flows.list, node) {
			if (flow->ct == ct) {
				list_move(&flow->node, &retired);
				binding->flows.count--;
				break;
			}
		}
	}
	spin_unlock_bh(&bucket->lock);
	psnat_flows_put(&retired);
}

static inline u32 psnat_ecmp_inflight_hash(const struct psnat_ecmp_table *ecmp,
					  const struct psnat_ecmp_inflight_key *key)
{
	return jhash(key, sizeof(*key), ecmp->hash_seed) &
	       (PSNAT_ECMP_INFLIGHT_BUCKETS - 1);
}

static inline u32 psnat_ecmp_dst_hash(const struct psnat_ecmp_table *ecmp,
				     const struct psnat_ecmp_dst_key *key)
{
	return jhash(key, sizeof(*key), ecmp->hash_seed) &
	       (PSNAT_ECMP_DST_BUCKETS - 1);
}

static inline u32 psnat_ecmp_port_score(const struct psnat_ecmp_port *p)
{
	u64 sc = (u64)p->rtt_us + (u64)p->fails * PSNAT_ECMP_FAIL_PENALTY_US;

	return sc > U32_MAX ? U32_MAX : (u32)sc;
}

static inline void psnat_ecmp_gen_bump(struct psnat_ecmp_table *ecmp)
{
	if (atomic_inc_return(&ecmp->gen) == 0)
		atomic_inc(&ecmp->gen);
}

static void psnat_ecmp_dst_free_locked(struct psnat_ecmp_table *ecmp,
				       struct psnat_ecmp_dst *dst)
{
	hlist_del(&dst->node);
	if (dst->n_ports)
		atomic_sub(dst->n_ports - PSNAT_ECMP_FIRST_PORTS, &ecmp->extra_ports);
	kfree(dst->ports);
	kfree(dst);
	atomic_dec(&ecmp->dsts_active);
	psnat_ecmp_gen_bump(ecmp);
}

static struct psnat_ecmp_dst *
psnat_ecmp_dst_find_locked(struct psnat_ecmp_table *ecmp,
			   struct psnat_ecmp_dst_bucket *bucket,
			   const struct psnat_ecmp_dst_key *key)
{
	struct psnat_ecmp_dst *dst;
	struct hlist_node *tmp;

	hlist_for_each_entry_safe(dst, tmp, &bucket->dsts, node) {
		if (time_after_eq(jiffies, dst->last_used + PSNAT_ECMP_DST_IDLE_TTL))
			psnat_ecmp_dst_free_locked(ecmp, dst);
		else if (!memcmp(&dst->key, key, sizeof(*key)))
			return dst;
	}
	return NULL;
}

/* n must have room for all ports in use. */
static bool psnat_ecmp_dst_resize(struct psnat_ecmp_table *ecmp,
				  struct psnat_ecmp_dst *dst, unsigned int n)
{
	unsigned int old = dst->n_ports ? dst->n_ports : PSNAT_ECMP_FIRST_PORTS;
	struct psnat_ecmp_port *ports;
	unsigned int i, used = 0;

	ports = kcalloc(n, sizeof(*ports), GFP_NOWAIT | __GFP_NOWARN);
	if (!ports)
		return false;
	for (i = 0; i < dst->n_ports; i++) {
		if (dst->ports[i].port)
			ports[used++] = dst->ports[i];
	}
	kfree(dst->ports);
	dst->ports = ports;
	dst->n_ports = n;
	atomic_add((int)n - (int)old, &ecmp->extra_ports);
	return true;
}

/* Double a full port list. A list may only take a small part of what is left for
 * all, so that destinations that come later can still learn. If this fails, a new
 * port can only replace a worse one.
 */
static bool psnat_ecmp_dst_grow(struct psnat_ecmp_table *ecmp,
				struct psnat_ecmp_dst *dst)
{
	int left = PSNAT_ECMP_EXTRA_PORTS_MAX - atomic_read(&ecmp->extra_ports);

	if (!dst->n_ports)
		return psnat_ecmp_dst_resize(ecmp, dst, PSNAT_ECMP_FIRST_PORTS);
	if (dst->n_ports >= PSNAT_ECMP_TOP_PORTS || (int)dst->n_ports > left / 256)
		return false;
	return psnat_ecmp_dst_resize(ecmp, dst, dst->n_ports * 2);
}

static struct psnat_ecmp_table *psnat_ecmp_table_alloc(void)
{
	struct psnat_ecmp_table *ecmp;
	unsigned int i;

	ecmp = kvzalloc(sizeof(*ecmp), GFP_KERNEL);
	if (!ecmp)
		return NULL;

	ecmp->hash_seed = get_random_u32();
	atomic_set(&ecmp->gen, 1);
	atomic_set(&ecmp->inflight_active, 0);
	atomic_set(&ecmp->udp_inflight_active, 0);
	atomic_set(&ecmp->dsts_active, 0);
	atomic_set(&ecmp->extra_ports, 0);
	for (i = 0; i < PSNAT_ECMP_INFLIGHT_BUCKETS; i++)
		spin_lock_init(&ecmp->inflight[i].lock);
	for (i = 0; i < PSNAT_ECMP_DST_BUCKETS; i++)
		spin_lock_init(&ecmp->dsts[i].lock);

	return ecmp;
}

static void psnat_ecmp_inflight_unlink_locked(struct psnat_ecmp_table *ecmp,
					      struct psnat_ecmp_inflight *flow)
{
	hlist_del(&flow->node);
	if (flow->key.proto == IPPROTO_UDP)
		atomic_dec(&ecmp->udp_inflight_active);
	atomic_dec(&ecmp->inflight_active);
}

/* Forget one public address, or everything if ip is 0. */
static void psnat_ecmp_table_flush(struct psnat_ecmp_table *ecmp, __be32 ip)
{
	struct hlist_node *tmp;
	unsigned int b;

	for (b = 0; b < PSNAT_ECMP_INFLIGHT_BUCKETS; b++) {
		struct psnat_ecmp_inflight_bucket *bucket = &ecmp->inflight[b];
		struct psnat_ecmp_inflight *flow;

		spin_lock_bh(&bucket->lock);
		hlist_for_each_entry_safe(flow, tmp, &bucket->flows, node) {
			if (ip && flow->key.public_ip != ip)
				continue;
			psnat_ecmp_inflight_unlink_locked(ecmp, flow);
			kfree(flow);
		}
		spin_unlock_bh(&bucket->lock);
		cond_resched();
	}

	for (b = 0; b < PSNAT_ECMP_DST_BUCKETS; b++) {
		struct psnat_ecmp_dst_bucket *bucket = &ecmp->dsts[b];
		struct psnat_ecmp_dst *dst;

		spin_lock_bh(&bucket->lock);
		hlist_for_each_entry_safe(dst, tmp, &bucket->dsts, node) {
			if (!ip || dst->key.public_ip == ip)
				psnat_ecmp_dst_free_locked(ecmp, dst);
		}
		spin_unlock_bh(&bucket->lock);
		cond_resched();
	}
}

static void psnat_ecmp_table_drain(struct psnat_net *pnet)
{
	if (pnet->ecmp)
		psnat_ecmp_table_flush(pnet->ecmp, 0);
}

static void psnat_ecmp_flush_ip(struct psnat_net *pnet, __be32 ip)
{
	struct psnat_ecmp_table *ecmp = smp_load_acquire(&pnet->ecmp);

	if (ecmp && ip)
		psnat_ecmp_table_flush(ecmp, ip);
}

/* Best effort: without memory, this flow is not timed. */
static void psnat_ecmp_inflight_put(struct psnat_net *pnet,
				   const struct psnat_ecmp_inflight_key *key,
				   unsigned long ct_cookie, bool explored)
{
	struct psnat_ecmp_table *ecmp = smp_load_acquire(&pnet->ecmp);
	struct psnat_ecmp_inflight *flow, *oldest = NULL;
	struct psnat_ecmp_inflight_bucket *bucket;

	if (!ecmp)
		return;

	bucket = &ecmp->inflight[psnat_ecmp_inflight_hash(ecmp, key)];
	spin_lock_bh(&bucket->lock);
	hlist_for_each_entry(flow, &bucket->flows, node) {
		if (!memcmp(&flow->key, key, sizeof(*key)))
			break;
		oldest = flow;
	}
	if (!flow && atomic_read(&ecmp->inflight_active) >= PSNAT_ECMP_INFLIGHT_MAX)
		flow = oldest;
	if (flow)
		psnat_ecmp_inflight_unlink_locked(ecmp, flow);
	else
		flow = kmalloc(sizeof(*flow), GFP_NOWAIT | __GFP_NOWARN);
	if (flow) {
		flow->key = *key;
		flow->ct_cookie = ct_cookie;
		flow->t_syn_ns = ktime_get_ns();
		flow->born = jiffies;
		flow->explored = explored;
		hlist_add_head(&flow->node, &bucket->flows);
		atomic_inc(&ecmp->inflight_active);
		if (key->proto == IPPROTO_UDP)
			atomic_inc(&ecmp->udp_inflight_active);
	}
	spin_unlock_bh(&bucket->lock);

	if (!READ_ONCE(pnet->reap_stop) && !delayed_work_pending(&pnet->reaper))
		schedule_delayed_work(&pnet->reaper, PSNAT_CLAIM_REAP_INTERVAL);
}

static bool psnat_ecmp_inflight_pop(struct psnat_ecmp_table *ecmp,
				   const struct psnat_ecmp_inflight_key *key,
				   unsigned long ct_cookie, u64 *t_syn_out,
				   bool *explored_out)
{
	struct psnat_ecmp_inflight_bucket *bucket;
	struct psnat_ecmp_inflight *flow;
	bool found = false;

	bucket = &ecmp->inflight[psnat_ecmp_inflight_hash(ecmp, key)];
	/* Most packets are not a first reply. */
	if (hlist_empty(&bucket->flows))
		return false;
	spin_lock_bh(&bucket->lock);
	hlist_for_each_entry(flow, &bucket->flows, node) {
		if ((!ct_cookie || flow->ct_cookie == ct_cookie) &&
		    !memcmp(&flow->key, key, sizeof(*key))) {
			if (time_before(jiffies,
					flow->born + PSNAT_ECMP_INFLIGHT_TIMEOUT)) {
				*t_syn_out = flow->t_syn_ns;
				*explored_out = flow->explored;
				found = true;
			}
			psnat_ecmp_inflight_unlink_locked(ecmp, flow);
			kfree(flow);
			break;
		}
	}
	spin_unlock_bh(&bucket->lock);
	return found;
}

static inline bool psnat_ecmp_port_cooling_down(const struct psnat_ecmp_port *p,
					       u32 now)
{
	return p->fails > 0 &&
	       time_before32(now, p->last_fail +
				  (u32)p->fails * PSNAT_ECMP_FAIL_COOLDOWN);
}

static inline bool psnat_ecmp_port_expired(const struct psnat_ecmp_port *p, u32 now)
{
	return !time_before32(now, p->last_seen + PSNAT_ECMP_PORT_TTL);
}

static bool psnat_ecmp_dst_is_warm(const struct psnat_ecmp_dst *s,
				  unsigned long now)
{
	unsigned int i, fresh = 0;

	for (i = 0; i < s->n_ports; i++) {
		const struct psnat_ecmp_port *p = &s->ports[i];

		if (p->port && p->fails == 0 && !psnat_ecmp_port_expired(p, now)) {
			if (++fresh >= PSNAT_ECMP_MIN_PORTS || s->warmed)
				return true;
		}
	}
	return false;
}

/* In a full table, replace the destination of the bucket that was not used for
 * the longest time, but one without enough measurements first.
 */
static void psnat_ecmp_dst_make_room_locked(struct psnat_ecmp_table *ecmp,
					    struct psnat_ecmp_dst_bucket *bucket)
{
	struct psnat_ecmp_dst *dst, *cold = NULL, *warm = NULL;

	if (likely(atomic_read(&ecmp->dsts_active) < PSNAT_ECMP_DST_MAX))
		return;
	hlist_for_each_entry(dst, &bucket->dsts, node) {
		struct psnat_ecmp_dst **oldest =
			psnat_ecmp_dst_is_warm(dst, jiffies) ? &warm : &cold;

		if (!*oldest || time_before(dst->last_used, (*oldest)->last_used))
			*oldest = dst;
	}
	if (cold || warm)
		psnat_ecmp_dst_free_locked(ecmp, cold ?: warm);
}

static void psnat_ecmp_record(struct psnat_net *pnet,
			     const struct psnat_ecmp_dst_key *dkey, u16 port,
			     u32 obs_us, bool is_timeout, bool explored)
{
	struct psnat_ecmp_table *ecmp = smp_load_acquire(&pnet->ecmp);
	struct psnat_ecmp_dst_bucket *bucket;
	struct psnat_ecmp_dst *dst;
	unsigned long now = jiffies;
	bool is_bad = is_timeout || obs_us >= PSNAT_ECMP_RETRANS_US;
	int match_p = -1, free_p = -1, worst_p = -1;
	u32 worst_sc = 0;
	unsigned int i, fresh_cnt = 0, used = 0;

	if (!ecmp || !port)
		return;

	bucket = &ecmp->dsts[psnat_ecmp_dst_hash(ecmp, dkey)];
	spin_lock_bh(&bucket->lock);
	dst = psnat_ecmp_dst_find_locked(ecmp, bucket, dkey);
	if (!dst) {
		/* Admit a new destination only on a real non-retransmitted reply
		 * above the cross-border threshold so local flows, SYN retransmits
		 * and scans never pollute or evict tracked entries.
		 */
		if (is_bad || obs_us < PSNAT_ECMP_MIN_RTT_US) {
			spin_unlock_bh(&bucket->lock);
			return;
		}
		psnat_ecmp_dst_make_room_locked(ecmp, bucket);
		dst = kzalloc(sizeof(*dst), GFP_NOWAIT | __GFP_NOWARN);
		if (!dst) {
			spin_unlock_bh(&bucket->lock);
			return;
		}
		dst->key = *dkey;
		dst->baseline_rtt_us = obs_us;
		hlist_add_head(&dst->node, &bucket->dsts);
		atomic_inc(&ecmp->dsts_active);
		psnat_ecmp_gen_bump(ecmp);
	}
	dst->last_used = now;

	if (!is_timeout) {
		if (!is_bad && (explored || !dst->baseline_rtt_us)) {
			if (!dst->baseline_rtt_us) {
				dst->baseline_rtt_us = obs_us;
			} else if (obs_us > dst->baseline_rtt_us) {
				/* Track upward RTT shifts (e.g. daytime load) faster. */
				dst->baseline_rtt_us =
					(u32)(((u64)dst->baseline_rtt_us * 3u + obs_us) >> 2);
			} else {
				dst->baseline_rtt_us =
					(u32)(((u64)dst->baseline_rtt_us * 7u + obs_us) >> 3);
			}
			/* Hysteresis de-admission for low-RTT local dsts admitted on a spike. */
			if (dst->baseline_rtt_us < PSNAT_ECMP_EVICT_RTT_US) {
				psnat_ecmp_dst_free_locked(ecmp, dst);
				spin_unlock_bh(&bucket->lock);
				atomic64_inc(&pnet->stats.ecmp_samples);
				return;
			}
		} else if (!explored) {
			dst->hits++;
		}
	}

	for (i = 0; i < dst->n_ports; i++) {
		struct psnat_ecmp_port *p = &dst->ports[i];
		u32 sc;

		if (!p->port) {
			if (free_p < 0)
				free_p = (int)i;
			continue;
		}
		if (psnat_ecmp_port_expired(p, now)) {
			memset(p, 0, sizeof(*p));
			if (free_p < 0)
				free_p = (int)i;
			continue;
		}
		used++;
		if (p->fails == 0)
			fresh_cnt++;
		if (p->port == port) {
			match_p = (int)i;
			continue;
		}
		sc = psnat_ecmp_port_score(p);
		if (worst_p < 0 || sc > worst_sc) {
			worst_p = (int)i;
			worst_sc = sc;
		}
	}

	if (match_p >= 0) {
		struct psnat_ecmp_port *p = &dst->ports[match_p];
		bool was_clean = (p->fails == 0);

		if (is_bad) {
			if (p->fails < PSNAT_ECMP_MAX_FAILS)
				p->fails++;
			p->last_fail = now;
			if (was_clean && fresh_cnt > 0)
				fresh_cnt--;
			if (!is_timeout) {
				p->rtt_us = (u32)(((u64)p->rtt_us + obs_us) >> 1);
				p->last_seen = now;
			}
		} else {
			p->fails >>= 1;
			if (!was_clean && p->fails == 0)
				fresh_cnt++;
			if (!time_before32(now, p->last_seen + PSNAT_ECMP_PORT_STALE_AGE))
				p->rtt_us = obs_us;
			else
				p->rtt_us = (u32)(((u64)p->rtt_us + obs_us) >> 1);
			p->last_seen = now;
		}
	} else if (!is_timeout) {
		u32 new_sc = obs_us + (is_bad ? PSNAT_ECMP_FAIL_PENALTY_US : 0u);
		unsigned int n_ports = dst->n_ports;
		int target = free_p;

		if (target < 0 && psnat_ecmp_dst_grow(ecmp, dst))
			target = (int)n_ports;
		if (target < 0 && worst_p >= 0 && new_sc < worst_sc)
			target = worst_p;
		if (target >= 0) {
			struct psnat_ecmp_port *p = &dst->ports[target];
			bool replaced_clean = (p->port && p->fails == 0);

			if (!is_bad && !replaced_clean)
				fresh_cnt++;
			else if (is_bad && replaced_clean && fresh_cnt > 0)
				fresh_cnt--;
			p->port = port;
			p->rtt_us = obs_us;
			p->fails = is_bad ? 1 : 0;
			p->last_seen = now;
			p->last_fail = is_bad ? now : 0;
		}
	}
	/* Give back the room that expired ports have left. */
	for (i = dst->n_ports; i > PSNAT_ECMP_FIRST_PORTS && used < i / 4;)
		i /= 2;
	if (i < dst->n_ports)
		psnat_ecmp_dst_resize(ecmp, dst, i);
	if (fresh_cnt >= PSNAT_ECMP_MIN_PORTS)
		dst->warmed = true;
	else if (fresh_cnt == 0)
		dst->warmed = false;
	spin_unlock_bh(&bucket->lock);

	if (!is_timeout)
		atomic64_inc(&pnet->stats.ecmp_samples);
}

static void psnat_ecmp_sift_down(u64 *heap, unsigned int n, unsigned int i)
{
	u64 item = heap[i];
	unsigned int child;

	while ((child = 2 * i + 1) < n) {
		if (child + 1 < n && heap[child + 1] < heap[child])
			child++;
		if (item <= heap[child])
			break;
		heap[i] = heap[child];
		i = child;
	}
	heap[i] = item;
}

/* The best port that is left. The end of the heap becomes free for the caller. */
static u16 psnat_ecmp_cand_next(struct psnat_ecmp_cands *cands)
{
	u16 port;

	if (cands->n_first)
		return cands->first[--cands->n_first];
	port = (u16)cands->heap[0];
	cands->heap[0] = cands->heap[--cands->n_heap];
	psnat_ecmp_sift_down(cands->heap, cands->n_heap, 0);
	return port;
}

/* Returns the number of preferred clean candidate ports. The caller frees
 * cands->heap, which is only set if there are any.
 * Sets *tracked_out = true when dst is actively tracked (even if exploring).
 */
static unsigned int
psnat_ecmp_pick_candidates(struct psnat_net *pnet,
			   const struct psnat_ecmp_dst_key *dkey,
			   const u8 *port_bits,
			   struct psnat_ecmp_cands *cands,
			   bool *tracked_out,
			   bool *explore_out)
{
	struct psnat_ecmp_table *ecmp = smp_load_acquire(&pnet->ecmp);
	struct psnat_ecmp_dst_bucket *bucket;
	struct psnat_ecmp_dst *dst;
	u64 *heap = NULL, best = U64_MAX;
	unsigned long now = jiffies;
	u32 baseline_us = 0;
	unsigned int n_cands = 0, fresh_cnt = 0, explore_denom, i;
	bool warmed = false;

	memset(cands, 0, sizeof(*cands));
	*tracked_out = false;
	*explore_out = false;
	if (!ecmp)
		return 0;

	bucket = &ecmp->dsts[psnat_ecmp_dst_hash(ecmp, dkey)];
	spin_lock_bh(&bucket->lock);
	dst = psnat_ecmp_dst_find_locked(ecmp, bucket, dkey);
	if (!dst) {
		spin_unlock_bh(&bucket->lock);
		return 0;
	}

	*tracked_out = true;
	dst->last_used = now;
	{
		baseline_us = dst->baseline_rtt_us;
		if (dst->n_ports)
			heap = kmalloc_array(dst->n_ports, sizeof(*heap),
					     GFP_NOWAIT | __GFP_NOWARN);

		for (i = 0; i < dst->n_ports; i++) {
			struct psnat_ecmp_port *p = &dst->ports[i];
			u32 sc;

			if (!p->port)
				continue;
			if (psnat_ecmp_port_expired(p, now)) {
				memset(p, 0, sizeof(*p));
				continue;
			}
			if (port_bits && !psnat_port_test(port_bits, p->port))
				continue;
			if (psnat_ecmp_port_cooling_down(p, now))
				continue;
			if (p->fails == 0) {
				fresh_cnt++;
				sc = p->rtt_us;
			} else {
				/* Cooldown expired: allow retry probe behind clean
				 * peers without clearing fails until a real reply.
				 */
				u32 bias = (u32)p->fails * PSNAT_ECMP_TIER_SLACK_US;

				sc = p->rtt_us <= U32_MAX - bias ?
				     p->rtt_us + bias : U32_MAX;
			}
			if (baseline_us && sc > baseline_us)
				continue;
			if (heap) {
				heap[n_cands] = (u64)sc << 16 | p->port;
				best = min(best, heap[n_cands]);
				n_cands++;
			}
		}
		if (fresh_cnt >= PSNAT_ECMP_MIN_PORTS)
			dst->warmed = true;
		else if (fresh_cnt == 0)
			dst->warmed = false;
		warmed = dst->warmed;
	}
	spin_unlock_bh(&bucket->lock);

	if ((!warmed && fresh_cnt < PSNAT_ECMP_MIN_PORTS) || n_cands == 0)
		goto explore;
	explore_denom = fresh_cnt < PSNAT_ECMP_MIN_PORTS ?
		PSNAT_ECMP_REFILL_EXPLORE_DENOM : PSNAT_ECMP_EXPLORE_DENOM;
	if (get_random_u32_below(explore_denom) == 0)
		goto explore;
	best >>= 16;

	/* Trim known-slow ports that still sit just below baseline (common when
	 * fast ports are a minority and baseline hovers near the slow tier):
	 * keep only the fast half of [best, baseline_us], with at least a
	 * 5 ms floor above best so tight/jittery fast tiers stay intact.
	 */
	if (baseline_us > best) {
		u64 cap = max((best + baseline_us) >> 1,
			      best + PSNAT_ECMP_TIER_SLACK_US);
		unsigned int kept = 0;

		for (i = 0; i < n_cands; i++) {
			if (heap[i] >> 16 <= cap)
				heap[kept++] = heap[i];
		}
		n_cands = kept;
	}

	cands->heap = heap;
	cands->n_heap = n_cands;
	for (i = n_cands / 2; i-- > 0;)
		psnat_ecmp_sift_down(heap, n_cands, i);

	/* Rotate across near-best ports (within 5 ms of the best, up to 4)
	 * so moderate traffic refreshes multiple fast ports instead of
	 * starving the others to TTL expiry and concentrating TIME_WAIT.
	 */
	{
		u16 tier[PSNAT_ECMP_TIER_MAX];
		unsigned int n = 0, rot;

		while (n < PSNAT_ECMP_TIER_MAX && cands->n_heap &&
		       heap[0] >> 16 <= best + PSNAT_ECMP_TIER_SLACK_US)
			tier[n++] = psnat_ecmp_cand_next(cands);
		rot = get_random_u32_below(n);
		/* They are taken from the end. */
		for (i = 0; i < n; i++)
			cands->first[n - 1 - i] = tier[(i + rot) % n];
		cands->n_first = n;
	}
	return n_cands;

explore:
	kfree(heap);
	*explore_out = true;
	return 0;
}

#ifdef CONFIG_NETFILTER_INGRESS
/* Run ahead of nftables flowtable ingress (priority 0) on both the policy
 * device (plain IPv4) and, for ARPHRD_TUNNEL6 MAP-E tunnels, its underlying
 * uplink device(s) (outer IPv6 + IPPROTO_IPIP 4-in-6) so forwarded UDP flows
 * offloaded on packet 2 before the first reply arrives are still timed even
 * when 4-in-6 tunnel flowtable acceleration bypasses the tunnel netdev.
 *
 * Pre-conntrack measurement covers default conntrack zone 0; non-zero zones
 * still fall back to psnat_ecmp_in_hook() at NF_INET_PRE_ROUTING.
 */
static unsigned int psnat_ecmp_ingress_hook(void *priv, struct sk_buff *skb,
					   const struct nf_hook_state *state)
{
	struct psnat_net *pnet = priv;
	struct psnat_ecmp_table *ecmp;
	struct iphdr _iph, *iph;
	struct udphdr _udph, *uh;
	struct psnat_ecmp_inflight_key ikey;
	struct psnat_ecmp_dst_key dkey;
	__be16 proto = skb->protocol;
	unsigned int off = 0, ip_avail, ihl, tot_len, udp_len;
	u64 t_syn_ns, now_ns, delta_ns;
	u32 rtt_us;
	bool explored = false;

	ecmp = smp_load_acquire(&pnet->ecmp);
	if (!ecmp || atomic_read(&ecmp->udp_inflight_active) == 0)
		return NF_ACCEPT;

	{
		unsigned int vlan_depth;

		for (vlan_depth = 0; vlan_depth < 2 &&
		     (proto == htons(ETH_P_8021Q) ||
		      proto == htons(ETH_P_8021AD)); vlan_depth++) {
			struct vlan_hdr _vh, *vh;

			vh = skb_header_pointer(skb, off, sizeof(_vh), &_vh);
			if (!vh)
				return NF_ACCEPT;
			proto = vh->h_vlan_encapsulated_proto;
			off += sizeof(_vh);
		}
	}

	if (proto == htons(ETH_P_PPP_SES)) {
		struct pppoe_hdr _ph, *ph;
		__be16 _ppp_proto, *ppp_proto;
		unsigned int plen;

		ph = skb_header_pointer(skb, off, sizeof(_ph), &_ph);
		if (!ph || ph->ver != 1 || ph->type != 1 || ph->code != 0)
			return NF_ACCEPT;
		plen = (unsigned int)ntohs(ph->length);
		if (plen < sizeof(_ppp_proto) + sizeof(_iph) + sizeof(_udph))
			return NF_ACCEPT;
		off += sizeof(_ph);
		ppp_proto = skb_header_pointer(skb, off, sizeof(_ppp_proto),
					       &_ppp_proto);
		if (!ppp_proto || *ppp_proto != htons(PPP_IP))
			return NF_ACCEPT;
		off += sizeof(_ppp_proto);
		ip_avail = plen - sizeof(_ppp_proto);
		if (off + ip_avail > skb->len)
			return NF_ACCEPT;
	} else if (proto == htons(ETH_P_IPV6)) {
		struct ipv6hdr _ip6h, *ip6h;
		unsigned int pay_len;

		ip6h = skb_header_pointer(skb, off, sizeof(_ip6h), &_ip6h);
		if (!ip6h || ip6h->version != 6 || ip6h->nexthdr != IPPROTO_IPIP)
			return NF_ACCEPT;
		pay_len = (unsigned int)ntohs(ip6h->payload_len);
		off += sizeof(_ip6h);
		if (pay_len < sizeof(_iph) + sizeof(_udph) ||
		    off + pay_len > skb->len)
			return NF_ACCEPT;
		ip_avail = pay_len;
	} else if (proto == htons(ETH_P_IP)) {
		if (off >= skb->len)
			return NF_ACCEPT;
		ip_avail = skb->len - off;
	} else {
		return NF_ACCEPT;
	}

	iph = skb_header_pointer(skb, off, sizeof(_iph), &_iph);
	if (!iph || iph->version != 4 || iph->ihl < 5 ||
	    iph->protocol != IPPROTO_UDP)
		return NF_ACCEPT;
	/* Reject both initial (IP_MF) and non-initial (IP_OFFSET) fragments. */
	if (iph->frag_off & htons(IP_MF | IP_OFFSET))
		return NF_ACCEPT;
	ihl = (unsigned int)iph->ihl * 4u;
	tot_len = (unsigned int)ntohs(iph->tot_len);
	if (tot_len < ihl + sizeof(_udph) || tot_len > ip_avail ||
	    off + tot_len > skb->len)
		return NF_ACCEPT;
	uh = skb_header_pointer(skb, off + ihl, sizeof(_udph), &_udph);
	if (!uh)
		return NF_ACCEPT;
	udp_len = (unsigned int)ntohs(uh->len);
	if (udp_len < sizeof(_udph) || ihl + udp_len > tot_len)
		return NF_ACCEPT;

	memset(&ikey, 0, sizeof(ikey));
	ikey.remote_ip = iph->saddr;
	ikey.public_ip = iph->daddr;
	ikey.remote_port = uh->source;
	ikey.public_port = ntohs(uh->dest);
	ikey.zone_id = 0;
	ikey.proto = IPPROTO_UDP;

	if (!psnat_ecmp_inflight_pop(ecmp, &ikey, 0, &t_syn_ns, &explored))
		return NF_ACCEPT;

	now_ns = ktime_get_ns();
	delta_ns = now_ns > t_syn_ns ? (now_ns - t_syn_ns) : 0;
	delta_ns = div_u64(delta_ns, NSEC_PER_USEC);
	rtt_us = delta_ns > U32_MAX ? U32_MAX : (u32)delta_ns;

	memset(&dkey, 0, sizeof(dkey));
	dkey.remote_ip = ikey.remote_ip;
	dkey.public_ip = ikey.public_ip;
	dkey.remote_port = ikey.remote_port;
	dkey.zone_id = ikey.zone_id;
	dkey.proto = IPPROTO_UDP;
	psnat_ecmp_record(pnet, &dkey, ikey.public_port, rtt_us, false, explored);

	return NF_ACCEPT;
}

static bool psnat_ecmp_policy_matches_dev(const struct psnat_policy *pol,
					 const struct net_device *dev)
{
	if (!(pol->flags & PSNAT_POLICY_F_ECMP))
		return false;
	if (pol->ingress_ifname[0] &&
	    strncmp(pol->ingress_ifname, dev->name, IFNAMSIZ) == 0)
		return true;
	if (pol->by_ifindex)
		return pol->ifindex == dev->ifindex;
	return strncmp(pol->ifname, dev->name, IFNAMSIZ) == 0;
}

static bool psnat_ecmp_dev_uses_iflink_rcu(struct net *net,
					   const struct net_device *tdev,
					   const struct net_device *cand)
{
	const struct net_device *cur = tdev;
	unsigned int hop;

	for (hop = 0; hop < 2; hop++) {
		int link = dev_get_iflink(cur);

		if (link <= 0 || link == cur->ifindex)
			return false;
		if (link == cand->ifindex)
			return true;
		cur = dev_get_by_index_rcu(net, link);
		if (!cur || cur->reg_state != NETREG_REGISTERED)
			return false;
	}
	return false;
}

static bool psnat_ecmp_dev_uses_lower_rcu(struct net *net,
					  struct net_device *tdev,
					  const struct net_device *cand)
{
	if (psnat_ecmp_dev_uses_iflink_rcu(net, tdev, cand))
		return true;

	if (netif_is_bridge_master(tdev)) {
		struct net_device *lower;
		struct list_head *iter = &tdev->adj_list.lower;

		while ((lower = netdev_next_lower_dev_rcu(tdev, &iter)) != NULL) {
			if (lower->reg_state != NETREG_REGISTERED)
				continue;
			if (lower == cand ||
			    psnat_ecmp_dev_uses_iflink_rcu(net, lower, cand))
				return true;
		}
	}
	return false;
}

static bool psnat_ecmp_dev_needs_hook_locked(struct net *net,
					    const struct psnat_net *pnet,
					    const struct net_device *cand,
					    const struct net_device *ignore_dev)
{
	struct psnat_policy *pol;

	list_for_each_entry(pol, &pnet->policies, list) {
		struct net_device *tdev, *idev;
		bool match = false;

		if (!(pol->flags & PSNAT_POLICY_F_ECMP))
			continue;
		if (cand != ignore_dev && psnat_ecmp_policy_matches_dev(pol, cand))
			return true;

		rcu_read_lock();
		tdev = pol->by_ifindex ? dev_get_by_index_rcu(net, pol->ifindex)
				       : dev_get_by_name_rcu(net, pol->ifname);
		if (tdev && tdev != ignore_dev &&
		    tdev->reg_state == NETREG_REGISTERED)
			match = psnat_ecmp_dev_uses_lower_rcu(net, tdev, cand);
		if (!match && pol->ingress_ifname[0]) {
			idev = dev_get_by_name_rcu(net, pol->ingress_ifname);
			if (idev && idev != ignore_dev &&
			    idev->reg_state == NETREG_REGISTERED)
				match = psnat_ecmp_dev_uses_lower_rcu(net, idev, cand);
		}
		rcu_read_unlock();
		if (match)
			return true;
	}
	return false;
}

static void psnat_ecmp_dev_hook_attach_locked(struct net *net,
					     struct psnat_net *pnet,
					     struct net_device *dev)
{
	struct psnat_ecmp_dev_hook *dh;
	int err;

	list_for_each_entry(dh, &pnet->ecmp_dev_hooks, list) {
		if (dh->dev == dev)
			return;
	}

	dh = kzalloc(sizeof(*dh), GFP_KERNEL);
	if (!dh) {
		pr_warn_ratelimited("psnat: failed to allocate ECMP ingress hook for %s\n",
				    dev->name);
		return;
	}

	dh->dev = dev;
	dh->hook.hook = psnat_ecmp_ingress_hook;
	dh->hook.pf = NFPROTO_NETDEV;
	dh->hook.hooknum = NF_NETDEV_INGRESS;
	dh->hook.priority = NF_IP_PRI_FILTER - 1;
	dh->hook.dev = dev;
	dh->hook.priv = pnet;
	err = nf_register_net_hook(net, &dh->hook);
	if (err) {
		pr_warn_ratelimited("psnat: failed to attach ECMP ingress hook on %s: %d\n",
				    dev->name, err);
		kfree(dh);
		return;
	}
	list_add(&dh->list, &pnet->ecmp_dev_hooks);
}

static void psnat_ecmp_attach_iflink_lowers_locked(struct net *net,
						   struct psnat_net *pnet,
						   struct net_device *tdev)
{
	int cur_idx = tdev->ifindex;
	int link = dev_get_iflink(tdev);
	unsigned int hop;

	for (hop = 0; hop < 2 && link > 0 && link != cur_idx; hop++) {
		struct net_device *lower;

		rcu_read_lock();
		lower = dev_get_by_index_rcu(net, link);
		if (lower && lower->reg_state == NETREG_REGISTERED)
			dev_hold(lower);
		else
			lower = NULL;
		rcu_read_unlock();
		if (!lower)
			break;
		psnat_ecmp_dev_hook_attach_locked(net, pnet, lower);
		cur_idx = lower->ifindex;
		link = dev_get_iflink(lower);
		dev_put(lower);
	}
}

static void psnat_ecmp_attach_lowers_locked(struct net *net,
					    struct psnat_net *pnet,
					    struct net_device *tdev)
{
	psnat_ecmp_attach_iflink_lowers_locked(net, pnet, tdev);

	if (netif_is_bridge_master(tdev)) {
		struct net_device *stack_lowers[16];
		struct net_device **lowers = stack_lowers;
		struct net_device *lower;
		struct list_head *iter;
		unsigned int cap = ARRAY_SIZE(stack_lowers), count = 0, n = 0, i;

		rcu_read_lock();
		iter = &tdev->adj_list.lower;
		while ((lower = netdev_next_lower_dev_rcu(tdev, &iter)) != NULL) {
			if (lower->reg_state == NETREG_REGISTERED)
				count++;
		}
		if (count <= cap) {
			iter = &tdev->adj_list.lower;
			while ((lower = netdev_next_lower_dev_rcu(tdev, &iter)) != NULL) {
				if (n >= cap)
					break;
				if (lower->reg_state == NETREG_REGISTERED) {
					dev_hold(lower);
					lowers[n++] = lower;
				}
			}
			rcu_read_unlock();
		} else {
			rcu_read_unlock();
			cap = count + 8;
			lowers = kmalloc_array(cap, sizeof(*lowers), GFP_KERNEL);
			if (!lowers) {
				pr_warn_ratelimited("psnat: failed to allocate bridge lower list for %s\n",
						    tdev->name);
				return;
			}
			rcu_read_lock();
			iter = &tdev->adj_list.lower;
			while ((lower = netdev_next_lower_dev_rcu(tdev, &iter)) != NULL) {
				if (n >= cap)
					break;
				if (lower->reg_state == NETREG_REGISTERED) {
					dev_hold(lower);
					lowers[n++] = lower;
				}
			}
			rcu_read_unlock();
		}

		for (i = 0; i < n; i++) {
			psnat_ecmp_dev_hook_attach_locked(net, pnet, lowers[i]);
			psnat_ecmp_attach_iflink_lowers_locked(net, pnet, lowers[i]);
			dev_put(lowers[i]);
		}
		if (lowers != stack_lowers)
			kfree(lowers);
	}
}

static void psnat_ecmp_dev_hooks_detach_all_locked(struct net *net,
						  struct psnat_net *pnet)
{
	struct psnat_ecmp_dev_hook *dh, *tmp;

	list_for_each_entry_safe(dh, tmp, &pnet->ecmp_dev_hooks, list) {
		nf_unregister_net_hook(net, &dh->hook);
		list_del(&dh->list);
		kfree_rcu(dh, rcu);
	}
}

static void psnat_ecmp_dev_hooks_prune_locked(struct net *net,
					     struct psnat_net *pnet,
					     const struct net_device *ignore_dev)
{
	struct psnat_ecmp_dev_hook *dh, *tmp;

	list_for_each_entry_safe(dh, tmp, &pnet->ecmp_dev_hooks, list) {
		if (dh->dev == ignore_dev ||
		    !psnat_ecmp_dev_needs_hook_locked(net, pnet, dh->dev,
						     ignore_dev)) {
			nf_unregister_net_hook(net, &dh->hook);
			list_del(&dh->list);
			kfree_rcu(dh, rcu);
		}
	}
}

static void psnat_ecmp_dev_hooks_sync_locked(struct net *net,
					    struct psnat_net *pnet)
{
	struct psnat_policy *pol;

	psnat_ecmp_dev_hooks_prune_locked(net, pnet, NULL);

	list_for_each_entry(pol, &pnet->policies, list) {
		struct net_device *dev, *idev = NULL;

		if (!(pol->flags & PSNAT_POLICY_F_ECMP))
			continue;
		rcu_read_lock();
		dev = pol->by_ifindex ? dev_get_by_index_rcu(net, pol->ifindex)
				      : dev_get_by_name_rcu(net, pol->ifname);
		if (dev && dev->reg_state == NETREG_REGISTERED)
			dev_hold(dev);
		else
			dev = NULL;
		if (pol->ingress_ifname[0]) {
			idev = dev_get_by_name_rcu(net, pol->ingress_ifname);
			if (idev && idev->reg_state == NETREG_REGISTERED)
				dev_hold(idev);
			else
				idev = NULL;
		}
		rcu_read_unlock();
		if (dev) {
			psnat_ecmp_dev_hook_attach_locked(net, pnet, dev);
			psnat_ecmp_attach_lowers_locked(net, pnet, dev);
			dev_put(dev);
		}
		if (idev) {
			psnat_ecmp_dev_hook_attach_locked(net, pnet, idev);
			psnat_ecmp_attach_lowers_locked(net, pnet, idev);
			dev_put(idev);
		}
	}
}
#else
static inline void psnat_ecmp_dev_hooks_detach_all_locked(struct net *net,
							 struct psnat_net *pnet)
{
}

static inline void psnat_ecmp_dev_hooks_sync_locked(struct net *net,
						   struct psnat_net *pnet)
{
}
#endif

static unsigned int psnat_ecmp_in_hook(void *priv, struct sk_buff *skb,
				      const struct nf_hook_state *state)
{
	struct psnat_net *pnet = priv;
	struct psnat_ecmp_table *ecmp;
	struct iphdr *iph;
	struct nf_conn *ct;
	enum ip_conntrack_info ctinfo;
	const struct nf_conntrack_tuple *rtup;
	struct psnat_ecmp_inflight_key ikey;
	struct psnat_ecmp_dst_key dkey;
	u64 t_syn_ns, now_ns, delta_ns;
	u32 rtt_us;
	bool explored = false;
	u8 proto;

	if (!state->in || skb->protocol != htons(ETH_P_IP))
		return NF_ACCEPT;
	ecmp = smp_load_acquire(&pnet->ecmp);
	if (!ecmp || atomic_read(&ecmp->inflight_active) == 0)
		return NF_ACCEPT;
	if (!pskb_may_pull(skb, sizeof(*iph)))
		return NF_ACCEPT;
	iph = ip_hdr(skb);
	if (iph->ihl < 5)
		return NF_ACCEPT;

	proto = iph->protocol;
	if (proto == IPPROTO_TCP) {
		struct tcphdr _tcph, *th;

		th = skb_header_pointer(skb, iph->ihl * 4, sizeof(_tcph), &_tcph);
		if (!th || !th->syn || !th->ack || th->rst)
			return NF_ACCEPT;
	} else if (proto == IPPROTO_UDP) {
		struct udphdr _udph, *uh;

		uh = skb_header_pointer(skb, iph->ihl * 4, sizeof(_udph), &_udph);
		if (!uh)
			return NF_ACCEPT;
	} else {
		return NF_ACCEPT;
	}

	ct = nf_ct_get(skb, &ctinfo);
	if (!ct || nf_ct_l3num(ct) != NFPROTO_IPV4 ||
	    CTINFO2DIR(ctinfo) != IP_CT_DIR_REPLY)
		return NF_ACCEPT;
	/* Established UDP streams set IPS_ASSURED only on packets after the
	 * first reply (nf_conntrack_in sets IPS_SEEN_REPLY after proto handler),
	 * so bulk UDP data bypasses the inflight hash lookup.
	 */
	if (proto == IPPROTO_UDP && test_bit(IPS_ASSURED_BIT, &ct->status))
		return NF_ACCEPT;

	rtup = &ct->tuplehash[IP_CT_DIR_REPLY].tuple;
	memset(&ikey, 0, sizeof(ikey));
	ikey.remote_ip = rtup->src.u3.ip;
	ikey.public_ip = rtup->dst.u3.ip;
	ikey.remote_port = rtup->src.u.all;
	ikey.public_port = ntohs(rtup->dst.u.all);
	ikey.zone_id = nf_ct_zone_id(nf_ct_zone(ct), IP_CT_DIR_REPLY);
	ikey.proto = proto;

	if (!psnat_ecmp_inflight_pop(ecmp, &ikey, (unsigned long)ct, &t_syn_ns,
				    &explored))
		return NF_ACCEPT;

	now_ns = ktime_get_ns();
	delta_ns = now_ns > t_syn_ns ? (now_ns - t_syn_ns) : 0;
	delta_ns = div_u64(delta_ns, NSEC_PER_USEC);
	rtt_us = delta_ns > U32_MAX ? U32_MAX : (u32)delta_ns;

	memset(&dkey, 0, sizeof(dkey));
	dkey.remote_ip = ikey.remote_ip;
	dkey.public_ip = ikey.public_ip;
	dkey.remote_port = ikey.remote_port;
	dkey.zone_id = ikey.zone_id;
	dkey.proto = proto;
	psnat_ecmp_record(pnet, &dkey, ikey.public_port, rtt_us, false, explored);

	return NF_ACCEPT;
}

static void psnat_ecmp_sweep(struct psnat_net *pnet, struct psnat_ecmp_table *ecmp)
{
	struct hlist_node *tmp;
	unsigned int b;

	for (b = 0; b < PSNAT_ECMP_INFLIGHT_BUCKETS; b++) {
		struct psnat_ecmp_inflight_bucket *bucket = &ecmp->inflight[b];
		struct psnat_ecmp_inflight *flow;
		HLIST_HEAD(timed_out);

		if (hlist_empty(&bucket->flows))
			continue;
		spin_lock_bh(&bucket->lock);
		hlist_for_each_entry_safe(flow, tmp, &bucket->flows, node) {
			if (time_before(jiffies,
					flow->born + PSNAT_ECMP_INFLIGHT_TIMEOUT))
				continue;
			psnat_ecmp_inflight_unlink_locked(ecmp, flow);
			hlist_add_head(&flow->node, &timed_out);
		}
		spin_unlock_bh(&bucket->lock);

		hlist_for_each_entry_safe(flow, tmp, &timed_out, node) {
			struct psnat_ecmp_dst_key dkey;

			memset(&dkey, 0, sizeof(dkey));
			dkey.remote_ip = flow->key.remote_ip;
			dkey.public_ip = flow->key.public_ip;
			dkey.remote_port = flow->key.remote_port;
			dkey.zone_id = flow->key.zone_id;
			dkey.proto = flow->key.proto;
			atomic64_inc(&pnet->stats.ecmp_timeouts);
			psnat_ecmp_record(pnet, &dkey, flow->key.public_port, 0, true,
					  flow->explored);
			kfree(flow);
		}
		cond_resched();
	}

	for (b = 0; b < PSNAT_ECMP_DST_BUCKETS; b++) {
		struct psnat_ecmp_dst_bucket *bucket = &ecmp->dsts[b];
		struct psnat_ecmp_dst *dst;

		if (hlist_empty(&bucket->dsts))
			continue;
		spin_lock_bh(&bucket->lock);
		hlist_for_each_entry_safe(dst, tmp, &bucket->dsts, node) {
			if (time_after_eq(jiffies,
					  dst->last_used + PSNAT_ECMP_DST_IDLE_TTL))
				psnat_ecmp_dst_free_locked(ecmp, dst);
		}
		spin_unlock_bh(&bucket->lock);
		cond_resched();
	}
}

static void psnat_maybe_disable_ecmp_locked(struct net *net,
					   struct psnat_net *pnet)
{
	struct psnat_policy *pol;
	bool unhooked = false;

	list_for_each_entry(pol, &pnet->policies, list) {
		if (pol->flags & PSNAT_POLICY_F_ECMP)
			return;
	}

	psnat_ecmp_dev_hooks_detach_all_locked(net, pnet);
	if (pnet->ecmp_hook_registered) {
		nf_unregister_net_hook(net, &pnet->ecmp_hook);
		WRITE_ONCE(pnet->ecmp_hook_registered, false);
		unhooked = true;
	}
	if (pnet->ecmp) {
		if (pnet->hook_registered || unhooked)
			synchronize_rcu();
		psnat_ecmp_table_drain(pnet);
	}
}

static int psnat_ensure_ecmp_locked(struct net *net, struct psnat_net *pnet)
{
	int err;

	if (!pnet->ecmp) {
		struct psnat_ecmp_table *ecmp = psnat_ecmp_table_alloc();

		if (!ecmp)
			return -ENOMEM;
		smp_store_release(&pnet->ecmp, ecmp);
	}

	if (pnet->ecmp_hook_registered)
		return 0;

	err = nf_register_net_hook(net, &pnet->ecmp_hook);
	if (err)
		return err;

	WRITE_ONCE(pnet->ecmp_hook_registered, true);
	return 0;
}

static struct psnat_policy *psnat_policy_match_dev_rcu(const struct psnat_net *pnet,
						       const struct net_device *dev);

/* Each public endpoint has one owner. The conntrack entries using it, in either
 * direction, keep it alive. An inbound flow counts only once the internal host
 * has answered it, so packets that nobody asked for do not hold a mapping open
 * (RFC 4787 REQ-6).
 */
static bool psnat_eif_map_live(const struct psnat_eif_map *map, bool confirmed)
{
	unsigned int left = PSNAT_FLOW_WALK;
	const struct psnat_flow *flow;

	list_for_each_entry_reverse(flow, &map->flows.list, node) {
		/* So many ended or did not get out since the last sweep. Go by
		 * what the sweep has seen.
		 */
		if (!left--) {
			if (!confirmed || time_before(jiffies, map->flows.last_confirmed +
							       PSNAT_REAP_LAG))
				return true;
			break;
		}
		if (!psnat_flow_dead(flow) &&
		    (!confirmed || nf_ct_is_confirmed(flow->ct)))
			return true;
	}
	list_for_each_entry(flow, &map->waiting.list, node) {
		if (psnat_flow_answered(flow) && !psnat_flow_dead(flow))
			return true;
	}
	return false;
}

static void psnat_eif_free_map(struct psnat_eim_table *table,
			       struct psnat_eif_map *map,
			       struct list_head *retired)
{
	list_splice(&map->flows.list, retired);
	list_splice(&map->waiting.list, retired);
	hlist_del(&map->node);
	atomic_dec(&table->eif_maps);
	kfree(map);
}

/* Take a flow off the waiting list once it is answered or dead, or with force in
 * any case.
 */
static void psnat_eif_settle(struct psnat_eif_map *map, struct psnat_flow *flow,
			     bool force, struct list_head *retired)
{
	bool dead = psnat_flow_dead(flow);

	if (!dead && psnat_flow_answered(flow)) {
		list_move_tail(&flow->node, &map->flows.list);
		map->flows.count++;
	} else if (dead || force) {
		list_move_tail(&flow->node, retired);
	} else {
		return;
	}
	map->waiting.count--;
}

/* Inbound flows do not anchor the EIM binding. Without this, an endpoint that only
 * has inbound flows left would get another port for its next outbound flow.
 */
static void psnat_eif_keep_binding(struct psnat_eim_table *table,
				   const struct psnat_eif_map *map)
{
	struct psnat_eim_key key;

	memset(&key, 0, sizeof(key));
	key.src_ip = map->src_ip;
	key.public_ip = map->public_ip;
	key.src_port = map->src_port;
	key.zone_id = map->src_zone_id;
	key.proto = IPPROTO_UDP;
	psnat_eim_touch(table, &key, ntohs(map->public_port));
}

/* Reap dead mappings or, with drain, remove those of ip (0 = every address). */
static void psnat_eif_sweep(struct psnat_eim_table *table, bool drain, __be32 ip)
{
	unsigned int i;

	if (!atomic_read(&table->eif_maps))
		return;
	for (i = 0; i < PSNAT_EIF_BUCKETS; i++) {
		struct psnat_eif_bucket *bucket = &table->reverse[i];
		bool first = true, more;

		if (hlist_empty(&bucket->maps))
			continue;
		do {
			struct psnat_flow *flow, *tmp;
			struct psnat_eif_map *map;
			struct hlist_node *next;
			LIST_HEAD(retired);

			more = false;
			spin_lock_bh(&bucket->lock);
			hlist_for_each_entry_safe(map, next, &bucket->maps, node) {
				if (drain) {
					if (!ip || map->public_ip == ip)
						psnat_eif_free_map(table, map, &retired);
					continue;
				}
				list_for_each_entry_safe(flow, tmp, &map->waiting.list, node)
					psnat_eif_settle(map, flow, false, &retired);
				if (psnat_flows_sweep(&map->flows, first, &more, &retired))
					psnat_eif_keep_binding(table, map);
				else if (!map->waiting.count)
					psnat_eif_free_map(table, map, &retired);
			}
			spin_unlock_bh(&bucket->lock);
			psnat_flows_put(&retired);
			first = false;
			cond_resched();
		} while (more);
	}
}

static struct psnat_eif_bucket *psnat_eif_bucket(struct psnat_eim_table *table,
						 __be32 addr, __be16 port)
{
	u32 hash = jhash_2words((__force u32)addr, (__force u16)port, table->hash_seed);

	return &table->reverse[hash % PSNAT_EIF_BUCKETS];
}

static struct psnat_eif_map *psnat_eif_find_locked(struct psnat_eif_bucket *bucket,
						   __be32 addr, __be16 port, u16 zone)
{
	struct psnat_eif_map *map;

	hlist_for_each_entry(map, &bucket->maps, node) {
		if (map->public_ip == addr && map->public_port == port &&
		    map->zone_id == zone)
			return map;
	}
	return NULL;
}

/* Internal hosts in different zones may use the same address and port. */
static bool psnat_eif_owns(const struct psnat_eif_map *map, const struct nf_conn *ct)
{
	const struct nf_conntrack_tuple *orig = &ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple;

	return map->src_ip == orig->src.u3.ip &&
	       map->src_port == orig->src.u.udp.port &&
	       map->src_zone_id == nf_ct_zone_id(nf_ct_zone(ct), IP_CT_DIR_ORIGINAL);
}

/* The socket on this router that would receive the datagram, if any. Caller
 * holds the RCU read lock.
 */
static struct sock *psnat_udp_local(struct net *net, __be32 saddr, __be16 sport,
				    __be32 daddr, __be16 dport, int dif)
{
	return __udp4_lib_lookup(net, saddr, sport, daddr, dport, dif, 0,
				 net->ipv4.udp_table, NULL);
}

/* True if sk was created in a cgroup the policy lists, or below one. Paths are
 * compared because procd removes the cgroup of a stopped service, so an ID
 * would no longer match after a restart.
 */
static noinline_for_stack bool psnat_eif_sk_allowed(const struct psnat_policy *pol,
						    struct sock *sk)
{
#ifdef CONFIG_SOCK_CGROUP_DATA
	const char *entry = pol->eif_cgroups;
	/* A slash, the longest entry, the character that follows it and the NUL.
	 * So a path that is cut off still compares correctly.
	 */
	char path[PSNAT_EIF_CGROUPS_LEN + 2];
	int ret;

	if (!*entry || !sk_fullsock(sk))
		return false;
	ret = cgroup_path(sock_cgroup_ptr(&sk->sk_cgrp_data), path, sizeof(path));
	if (ret < 0)
		return false;
	while (*entry) {
		size_t len = strcspn(entry, ",");

		/* path starts with a slash, entries do not. */
		if (!strncmp(path + 1, entry, len) &&
		    (!path[len + 1] || path[len + 1] == '/'))
			return true;
		entry += len;
		if (*entry)
			entry++;
	}
#endif
	return false;
}

/* True if sk is the socket that opened the mapping and its service is still on
 * the list. The next socket on the same port has another cookie.
 */
static bool psnat_eif_sk_owns(const struct psnat_policy *pol, struct sock *sk,
			      const __u32 *cookie)
{
	return !sock_diag_check_cookie(sk, cookie) && psnat_eif_sk_allowed(pol, sk);
}

/* The socket of a locally generated flow that may open a reverse mapping.
 * A connected socket never receives from another peer. A plain DNS query is
 * protected by its port being reachable for the server only, so it opens none.
 * sk is the sender of this packet. In a tunnel, skb->sk is still the socket
 * that sent the inner packet.
 */
static struct sock *psnat_eif_local_owner(const struct psnat_policy *pol,
					  const struct net *net,
					  struct sock *sk,
					  const struct nf_conn *ct)
{
	if (!pol->eif_cgroups[0] || !sk || !net_eq(sock_net(sk), net) ||
	    READ_ONCE(sk->sk_state) == TCP_ESTABLISHED ||
	    ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple.dst.u.udp.port == htons(53) ||
	    !psnat_eif_sk_allowed(pol, sk))
		return NULL;
	return sk;
}

/* In contrast with ordinary SNAT, the remote endpoint cannot disambiguate two
 * owners of a public UDP endpoint. Those are internal hosts and router sockets.
 * reply is the reply tuple a flow using the port would get. A router socket may
 * keep its own port, own is that socket or NULL for a forwarded flow.
 */
static bool psnat_eif_port_busy(struct psnat_eim_table *table, const struct nf_conn *ct,
				const struct nf_conntrack_tuple *reply, u16 zone,
				int ifindex, const struct sock *own_sk)
{
	__be32 addr = reply->dst.u3.ip;
	__be16 port = reply->dst.u.udp.port;
	struct psnat_eif_bucket *bucket = psnat_eif_bucket(table, addr, port);
	const struct psnat_eif_map *map;
	const struct sock *sk;
	bool live, own = false;

	spin_lock_bh(&bucket->lock);
	map = psnat_eif_find_locked(bucket, addr, port, zone);
	live = map && psnat_eif_map_live(map, false);
	if (live)
		own = psnat_eif_owns(map, ct);
	spin_unlock_bh(&bucket->lock);
	if (live)
		return !own;
	sk = psnat_udp_local(nf_ct_net(ct), reply->src.u3.ip, reply->src.u.udp.port,
			     addr, port, ifindex);
	return sk && sk != own_sk;
}

/* Best effort: a flow that is not tracked only makes the mapping lifetime less
 * exact. Of the inbound flows without an answer, the newest are kept.
 */
static void psnat_eif_track_inbound_locked(struct psnat_eif_map *map,
					   struct nf_conn *ct,
					   struct list_head *retired)
{
	while (map->waiting.count >= PSNAT_EIF_WAITING)
		psnat_eif_settle(map, list_first_entry(&map->waiting.list,
						       struct psnat_flow, node),
				 true, retired);
	psnat_flows_prune(&map->flows, PSNAT_FLOW_PRUNE, retired);
	psnat_flow_add(&map->waiting, ct);
}

/* Open the reverse mapping of a translated outbound flow. When the port belongs
 * to another endpoint, the flow stays ordinary SNAT.
 * sk is the router socket that sends it, or NULL for a forwarded flow.
 */
static void psnat_eif_publish(struct psnat_eim_table *table, struct nf_conn *ct,
			      const struct psnat_policy *pol, int ifindex, u16 zone,
			      struct sock *sk)
{
	const struct nf_conntrack_tuple *orig = &ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple;
	const struct nf_conntrack_tuple *reply = &ct->tuplehash[IP_CT_DIR_REPLY].tuple;
	__be32 addr = reply->dst.u3.ip;
	__be16 port = reply->dst.u.udp.port;
	struct psnat_eif_bucket *bucket = psnat_eif_bucket(table, addr, port);
	struct psnat_eif_map *map;
	LIST_HEAD(retired);

	spin_lock_bh(&bucket->lock);
	map = psnat_eif_find_locked(bucket, addr, port, zone);
	if (map && !psnat_eif_owns(map, ct)) {
		if (psnat_eif_map_live(map, false))
			goto out;
		psnat_eif_free_map(table, map, &retired);
		map = NULL;
	}
	if (!map) {
		map = kzalloc(sizeof(*map), GFP_ATOMIC);
		if (!map)
			goto out;
		psnat_flows_init(&map->flows);
		psnat_flows_init(&map->waiting);
		map->public_ip = addr;
		map->public_port = port;
		map->zone_id = zone;
		map->src_ip = orig->src.u3.ip;
		map->src_port = orig->src.u.udp.port;
		map->src_zone_id = nf_ct_zone_id(nf_ct_zone(ct), IP_CT_DIR_ORIGINAL);
		hlist_add_head(&map->node, &bucket->maps);
		atomic_inc(&table->eif_maps);
	}
	map->policy_id = pol->id;
	map->ifindex = ifindex;
	if (sk)
		sock_diag_save_cookie(sk, map->owner_cookie);
	else
		memset(map->owner_cookie, 0, sizeof(map->owner_cookie));
	psnat_flows_prune(&map->flows, PSNAT_FLOW_PRUNE, &retired);
	if (!psnat_flow_add(&map->flows, ct) && !psnat_eif_map_live(map, false))
		psnat_eif_free_map(table, map, &retired);
out:
	spin_unlock_bh(&bucket->lock);
	psnat_flows_put(&retired);
}

/* Reserved by the fw4 rules shipped in the psnat package. */
#define PSNAT_EIF_LABEL 127

static unsigned int psnat_eif_dnat(void *priv, struct sk_buff *skb,
				    const struct nf_hook_state *state)
{
	struct psnat_net *pnet = priv;
	const struct psnat_policy *pol;
	const struct nf_conntrack_tuple *tuple;
	struct psnat_eif_bucket *bucket;
	struct psnat_eif_map *map;
	struct nf_nat_range2 range = { 0 };
	enum ip_conntrack_info info;
	struct nf_conn *ct = nf_ct_get(skb, &info);
	LIST_HEAD(retired);
	struct sock *sk;
	__u32 cookie[2] = { 0 };
	bool local;
	u16 zone;

	if (!state->in || !ct || info != IP_CT_NEW || nf_ct_protonum(ct) != IPPROTO_UDP ||
	    nf_ct_is_confirmed(ct) || nf_nat_initialized(ct, NF_NAT_MANIP_DST))
		return NF_ACCEPT;
	pol = psnat_policy_match_dev_rcu(pnet, state->in);
	if (!pol || !(pol->flags & PSNAT_POLICY_F_EIF_UDP))
		return NF_ACCEPT;

	tuple = &ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple;
	zone = nf_ct_zone_id(nf_ct_zone(ct), IP_CT_DIR_ORIGINAL);
	bucket = psnat_eif_bucket(pnet->eim, tuple->dst.u3.ip, tuple->dst.u.udp.port);
	spin_lock_bh(&bucket->lock);
	map = psnat_eif_find_locked(bucket, tuple->dst.u3.ip, tuple->dst.u.udp.port, zone);
	/* A packet can reserve a port before confirmation but cannot open it yet. */
	if (map && map->policy_id == pol->id && map->ifindex == state->in->ifindex &&
	    psnat_eif_map_live(map, true)) {
		range.flags = NF_NAT_RANGE_MAP_IPS | NF_NAT_RANGE_PROTO_SPECIFIED;
		range.min_addr.ip = range.max_addr.ip = map->src_ip;
		range.min_proto.udp.port = range.max_proto.udp.port = map->src_port;
		memcpy(cookie, map->owner_cookie, sizeof(cookie));
	}
	spin_unlock_bh(&bucket->lock);
	if (!range.flags)
		return NF_ACCEPT;
	local = cookie[0] || cookie[1];
	sk = psnat_udp_local(state->net, tuple->src.u3.ip, tuple->src.u.udp.port,
			     tuple->dst.u3.ip, tuple->dst.u.udp.port,
			     state->in->ifindex);
	if (sk) {
		/* A service opened after the mapping keeps its own traffic. The
		 * owner of the mapping needs no translation on its own port.
		 */
		if (!local || range.min_proto.udp.port != tuple->dst.u.udp.port ||
		    !psnat_eif_sk_owns(pol, sk, cookie))
			return NF_ACCEPT;
	} else {
		/* Another socket may have taken over the port since. */
		if (local) {
			sk = psnat_udp_local(state->net, tuple->src.u3.ip,
					     tuple->src.u.udp.port,
					     range.min_addr.ip,
					     range.min_proto.udp.port,
					     state->in->ifindex);
			if (!sk || !psnat_eif_sk_owns(pol, sk, cookie))
				return NF_ACCEPT;
		}
		if (nf_nat_setup_info(ct, &range, NF_NAT_MANIP_DST) != NF_ACCEPT)
			return NF_DROP;
	}
#ifdef CONFIG_NF_CONNTRACK_LABELS
	if (local || (ct->status & IPS_DST_NAT)) {
		struct nf_conn_labels *labels = nf_ct_labels_find(ct);

		/* Only extend unconfirmed EIF flows. NAT setup may move ct->ext. */
		if (!labels)
			labels = nf_ct_ext_add(ct, NF_CT_EXT_LABELS, GFP_ATOMIC);
		if (!labels)
			return NF_DROP;
		set_bit(PSNAT_EIF_LABEL, labels->bits);
	}
#endif

	spin_lock_bh(&bucket->lock);
	map = psnat_eif_find_locked(bucket, tuple->dst.u3.ip, tuple->dst.u.udp.port, zone);
	if (map && map->src_ip == range.min_addr.ip &&
	    map->src_port == range.min_proto.udp.port)
		psnat_eif_track_inbound_locked(map, ct, &retired);
	spin_unlock_bh(&bucket->lock);
	psnat_flows_put(&retired);
	return NF_ACCEPT;
}

/* psnat_eif_dnat() sees only the first packet of a flow. After that, the entry
 * alone would let the remote host reach whatever uses the port next, for as long
 * as it keeps sending. So check every later packet for a router service again,
 * and drop the entry if the service is gone. The next packet then starts over
 * and is up to the firewall.
 */
static unsigned int psnat_eif_local_in(void *priv, struct sk_buff *skb,
				       const struct nf_hook_state *state)
{
#ifdef CONFIG_NF_CONNTRACK_LABELS
	struct psnat_net *pnet = priv;
	const struct nf_conntrack_tuple *orig, *reply;
	const struct psnat_policy *pol;
	const struct nf_conn_labels *labels;
	const struct psnat_eif_map *map;
	struct psnat_eif_bucket *bucket;
	enum ip_conntrack_info info;
	struct nf_conn *ct = nf_ct_get(skb, &info);
	struct sock *sk;
	bool ok;

	if (!ct || (info != IP_CT_NEW && info != IP_CT_ESTABLISHED) ||
	    nf_ct_protonum(ct) != IPPROTO_UDP || !nf_ct_is_confirmed(ct) ||
	    !READ_ONCE(pnet->eif_used))
		return NF_ACCEPT;
	labels = nf_ct_labels_find(ct);
	if (!labels || !test_bit(PSNAT_EIF_LABEL, labels->bits))
		return NF_ACCEPT;

	orig = &ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple;
	reply = &ct->tuplehash[IP_CT_DIR_REPLY].tuple;
	pol = psnat_policy_match_dev_rcu(pnet, state->in);
	if (!pol || !(pol->flags & PSNAT_POLICY_F_EIF_UDP))
		goto drop;
	sk = psnat_udp_local(state->net, orig->src.u3.ip, orig->src.u.udp.port,
			     reply->src.u3.ip, reply->src.u.udp.port,
			     state->in->ifindex);
	if (!sk || !psnat_eif_sk_allowed(pol, sk))
		goto drop;

	bucket = psnat_eif_bucket(pnet->eim, orig->dst.u3.ip, orig->dst.u.udp.port);
	spin_lock_bh(&bucket->lock);
	map = psnat_eif_find_locked(bucket, orig->dst.u3.ip, orig->dst.u.udp.port,
				    nf_ct_zone_id(nf_ct_zone(ct), IP_CT_DIR_ORIGINAL));
	/* A mapping may end before the last inbound flow, which it tracks only as
	 * best it can. A flow the service has answered then goes on like any other.
	 */
	if (map && psnat_eif_map_live(map, true))
		ok = !sock_diag_check_cookie(sk, map->owner_cookie);
	else
		ok = test_bit(IPS_SEEN_REPLY_BIT, &ct->status);
	spin_unlock_bh(&bucket->lock);
	if (ok)
		return NF_ACCEPT;
drop:
	nf_ct_kill(ct);
	return NF_DROP;
#else
	return NF_ACCEPT;
#endif
}

/* psnat_hook() sees only the first packet of a flow, too. A service that restarts
 * on the same port may continue flows that conntrack still knows, so hand the
 * mapping to its new socket here.
 */
static unsigned int psnat_eif_local_out(void *priv, struct sk_buff *skb,
					const struct nf_hook_state *state)
{
	struct psnat_net *pnet = priv;
	const struct nf_conntrack_tuple *reply;
	const struct psnat_policy *pol;
	struct psnat_eif_bucket *bucket;
	struct psnat_eif_map *map;
	enum ip_conntrack_info info;
	struct sock *sk = state->sk;
	struct nf_conn *ct;

	if (!sk || !READ_ONCE(pnet->eif_used))
		return NF_ACCEPT;
	ct = nf_ct_get(skb, &info);
	if (!ct || (info != IP_CT_NEW && info != IP_CT_ESTABLISHED) ||
	    nf_ct_protonum(ct) != IPPROTO_UDP || !nf_ct_is_confirmed(ct))
		return NF_ACCEPT;
	pol = psnat_policy_match_dev_rcu(pnet, state->out);
	if (!pol || !pol->eif_cgroups[0])
		return NF_ACCEPT;

	reply = &ct->tuplehash[IP_CT_DIR_REPLY].tuple;
	bucket = psnat_eif_bucket(pnet->eim, reply->dst.u3.ip, reply->dst.u.udp.port);
	spin_lock_bh(&bucket->lock);
	map = psnat_eif_find_locked(bucket, reply->dst.u3.ip, reply->dst.u.udp.port,
				    nf_ct_zone_id(nf_ct_zone(ct), IP_CT_DIR_REPLY));
	if (map && psnat_eif_owns(map, ct) &&
	    sock_diag_check_cookie(sk, map->owner_cookie) &&
	    psnat_eif_local_owner(pol, state->net, sk, ct))
		sock_diag_save_cookie(sk, map->owner_cookie);
	spin_unlock_bh(&bucket->lock);
	return NF_ACCEPT;
}

#ifdef CONFIG_NF_CONNTRACK_LABELS
static int psnat_eif_inbound_to(struct nf_conn *ct, void *data)
{
	const __be32 *ip = data;
	struct nf_conn_labels *labels;

	if (nf_ct_l3num(ct) != NFPROTO_IPV4 || nf_ct_protonum(ct) != IPPROTO_UDP ||
	    ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple.dst.u3.ip != *ip)
		return 0;
	labels = nf_ct_labels_find(ct);
	return labels && test_bit(PSNAT_EIF_LABEL, labels->bits);
}
#endif

/* nf_nat_masquerade only retires flows with masq_index set, which outbound
 * translations have. Without this, an internal host that keeps answering an
 * inbound flow would send from the lost address for as long as it transmits.
 */
static void psnat_eif_flush_ip(struct net *net, struct psnat_net *pnet, __be32 ip)
{
	struct psnat_eim_table *table = smp_load_acquire(&pnet->eim);

	if (!table || !ip || !READ_ONCE(pnet->eif_used))
		return;
	psnat_eif_sweep(table, true, ip);
#ifdef CONFIG_NF_CONNTRACK_LABELS
	{
		struct nf_ct_iter_data iter = { .net = net, .data = &ip };

		nf_ct_iterate_cleanup_net(psnat_eif_inbound_to, &iter);
	}
#endif
}

static void psnat_claim_reaper(struct work_struct *work)
{
	struct psnat_net *pnet = container_of(work, struct psnat_net, reaper.work);
	struct psnat_claim_table *claims = smp_load_acquire(&pnet->claims);
	struct psnat_eim_table *eim = smp_load_acquire(&pnet->eim);
	struct psnat_ecmp_table *ecmp = smp_load_acquire(&pnet->ecmp);
	unsigned int b, reaped = 0;

	if (claims) {
		for (b = 0; b < PSNAT_CLAIM_BUCKETS; b++)
			reaped += psnat_claim_sweep_bucket(claims,
							  &claims->buckets[b],
							  false);
		if (reaped)
			atomic64_add(reaped, &pnet->stats.claims_reaped);
	}

	if (eim) {
		psnat_eif_sweep(eim, false, 0);
		for (b = 0; b < PSNAT_EIM_BUCKETS; b++)
			psnat_eim_sweep_bucket(eim, &eim->buckets[b], false);
	}

	if (ecmp)
		psnat_ecmp_sweep(pnet, ecmp);

	if (!READ_ONCE(pnet->reap_stop) &&
	    ((claims && atomic_read(&claims->active) > 0) ||
	     (eim && (atomic_read(&eim->active) || atomic_read(&eim->eif_maps))) ||
	     (ecmp && (atomic_read(&ecmp->inflight_active) > 0 ||
		       atomic_read(&ecmp->dsts_active) > 0))))
		schedule_delayed_work(&pnet->reaper, PSNAT_CLAIM_REAP_INTERVAL);
}

static int psnat_claim_acquire(struct psnat_net *pnet,
			      const struct psnat_claim_key *key,
			      struct nf_conn *ct)
{
	struct psnat_claim_table *claims = smp_load_acquire(&pnet->claims);
	struct nf_conn *to_put[PSNAT_CLAIM_WAYS];
	struct psnat_claim_bucket *bucket;
	unsigned int n_put = 0, i;
	int free_idx = -1;
	bool conflict = false;

	if (unlikely(!claims))
		return -ENOSPC;

	bucket = &claims->buckets[psnat_claim_hash(claims, key)];
	spin_lock_bh(&bucket->lock);
	for (i = 0; i < PSNAT_CLAIM_WAYS; i++) {
		struct psnat_claim_slot *slot = &bucket->slots[i];

		if (!slot->ct) {
			if (free_idx < 0)
				free_idx = (int)i;
			continue;
		}
		if (psnat_claim_slot_stale(slot)) {
			to_put[n_put++] = slot->ct;
			slot->ct = NULL;
			atomic_dec(&claims->active);
			if (free_idx < 0)
				free_idx = (int)i;
			continue;
		}
		if (!memcmp(&slot->key, key, sizeof(*key))) {
			conflict = true;
			break;
		}
	}

	if (!conflict && free_idx >= 0) {
		struct psnat_claim_slot *slot = &bucket->slots[free_idx];

		nf_conntrack_get(&ct->ct_general);
		slot->key = *key;
		slot->ct = ct;
		atomic_inc(&claims->active);
	}
	spin_unlock_bh(&bucket->lock);

	for (i = 0; i < n_put; i++)
		nf_ct_put(to_put[i]);
	if (n_put)
		atomic64_add(n_put, &pnet->stats.claims_reaped);

	if (conflict) {
		atomic64_inc(&pnet->stats.pending_hits);
		return -EEXIST;
	}

	/* Never select an unprotected tuple. Try the next candidate instead. */
	if (free_idx < 0) {
		atomic64_inc(&pnet->stats.claim_overflow);
		return -ENOSPC;
	}

	if (!READ_ONCE(pnet->reap_stop) && !delayed_work_pending(&pnet->reaper))
		schedule_delayed_work(&pnet->reaper, PSNAT_CLAIM_REAP_INTERVAL);

	return 0;
}

static void psnat_claim_release(struct psnat_net *pnet,
			       const struct psnat_claim_key *key,
			       struct nf_conn *ct)
{
	struct psnat_claim_table *claims = smp_load_acquire(&pnet->claims);
	struct psnat_claim_bucket *bucket;
	struct nf_conn *to_put = NULL;
	unsigned int i;

	if (!claims)
		return;

	bucket = &claims->buckets[psnat_claim_hash(claims, key)];
	spin_lock_bh(&bucket->lock);
	for (i = 0; i < PSNAT_CLAIM_WAYS; i++) {
		struct psnat_claim_slot *slot = &bucket->slots[i];

		if (slot->ct == ct && !memcmp(&slot->key, key, sizeof(*key))) {
			to_put = slot->ct;
			slot->ct = NULL;
			atomic_dec(&claims->active);
			break;
		}
	}
	spin_unlock_bh(&bucket->lock);

	if (to_put)
		nf_ct_put(to_put);
}

enum psnat_eim_filter {
	PSNAT_EIM_ANY = 0,
	PSNAT_EIM_FREE_ONLY,
	PSNAT_EIM_USED_ONLY,
};

struct psnat_candidate_ctx {
	struct psnat_net *pnet;
	const struct psnat_policy *pol;
	struct nf_conn *ct;
	struct psnat_eim_table *eim;
	struct nf_conntrack_tuple reply;
	struct psnat_claim_key claimed_key;
	__be32 public_ip;
	u16 zone_id;
	u16 skip_port1;
	u16 skip_port2;
	u16 n_skip_ecmp;
	const u64 *skip_ecmp; /* busy ECMP candidates, owned by the hook */
	u8 proto;
	bool is_icmp;
	enum psnat_eim_filter eim_filter;
	bool eif;	/* flow will open a reverse mapping */
	bool eif_share;	/* no exclusive port left: allow ordinary sharing */
	struct sock *eif_sk;	/* router socket opening the mapping, if any */
	int ifindex;
	u32 eif_skipped;
	u32 probes_used;
	u32 probe_limit;
	u32 eim_skipped;
	bool budget_capped;
};

/* Check confirmed conntrack first, then claim a pending slot, then recheck
 * confirmed conntrack so confirm-vs-retire races cannot duplicate a tuple.
 * Relies on conntrack inserting into the hash before setting IPS_CONFIRMED
 * (Linux 6.18, and backported to 6.6 / 6.12 stable).
 */
static int psnat_try_claim_port(unsigned short port, void *data)
{
	struct psnat_candidate_ctx *c = data;
	struct psnat_claim_key key;
	unsigned int si;

	if (port == c->skip_port1 || port == c->skip_port2)
		return 1;
	for (si = 0; si < c->n_skip_ecmp; si++) {
		if (port == (u16)c->skip_ecmp[si])
			return 1;
	}

	if (c->eim_filter != PSNAT_EIM_ANY && c->eim) {
		bool used = atomic_read(&c->eim->port_use[port]) > 0;

		if (c->eim_filter == PSNAT_EIM_FREE_ONLY && used) {
			c->eim_skipped++;
			return 1;
		}
		if (c->eim_filter == PSNAT_EIM_USED_ONLY && !used)
			return 1;
	}

	c->reply.dst.u3.ip = c->public_ip;
	if (c->is_icmp)
		c->reply.src.u.icmp.id = htons(port);
	else
		c->reply.dst.u.all = htons(port);

	/* Like the EIM filter, a port skipped here does not use up a probe. */
	if (c->eif && !c->eif_share &&
	    psnat_eif_port_busy(c->eim, c->ct, &c->reply, c->zone_id, c->ifindex,
				c->eif_sk)) {
		c->eif_skipped++;
		return 1;
	}

	if (c->probe_limit && c->probes_used >= c->probe_limit) {
		c->budget_capped = true;
		return 1;
	}
	c->probes_used++;

	if (nf_conntrack_tuple_taken(&c->reply, c->ct))
		return 1;

	memset(&key, 0, sizeof(key));
	key.remote_ip = c->reply.src.u3.ip;
	key.public_ip = c->public_ip;
	key.remote_port = c->is_icmp ?
		htons(((u16)c->reply.dst.u.icmp.type << 8) |
		      c->reply.dst.u.icmp.code) :
		c->reply.src.u.all;
	key.public_port = htons(port);
	key.zone_id = c->zone_id;
	key.proto = c->proto;

	if (psnat_claim_acquire(c->pnet, &key, c->ct))
		return 1;

	if (nf_conntrack_tuple_taken(&c->reply, c->ct)) {
		atomic64_inc(&c->pnet->stats.recheck_hits);
		psnat_claim_release(c->pnet, &key, c->ct);
		return 1;
	}

	c->claimed_key = key;
	return 0;
}

static struct psnat_policy *psnat_policy_find_key_rcu(const struct psnat_net *pnet,
						    bool by_ifindex,
						    int ifindex,
						    const char *ifname)
{
	struct psnat_policy *pol;

	list_for_each_entry_rcu(pol, &pnet->policies, list) {
		if (by_ifindex) {
			if (pol->by_ifindex && pol->ifindex == ifindex)
				return pol;
		} else if (!pol->by_ifindex && strcmp(pol->ifname, ifname) == 0) {
			return pol;
		}
	}
	return NULL;
}

static struct psnat_policy *psnat_policy_match_dev_rcu(const struct psnat_net *pnet,
						     const struct net_device *dev)
{
	struct psnat_policy *pol, *name_match = NULL;

	list_for_each_entry_rcu(pol, &pnet->policies, list) {
		if (pol->by_ifindex) {
			if (pol->ifindex == dev->ifindex)
				return pol;
		} else if (!name_match &&
			   strncmp(pol->ifname, dev->name, IFNAMSIZ) == 0) {
			name_match = pol;
		}
	}
	return name_match;
}

/*
 * Netlink skips the consistency check while cb->seq is 0, so the generation
 * skips 0 on wrap. Readers use READ_ONCE without the lock.
 */
static void psnat_policy_gen_bump_locked(struct psnat_net *pnet)
{
	unsigned int gen = pnet->policy_gen + 1;

	WRITE_ONCE(pnet->policy_gen, gen ? gen : 1);
}

static struct psnat_policy *psnat_policy_find_key_locked(const struct psnat_net *pnet,
						       bool by_ifindex,
						       int ifindex,
						       const char *ifname)
{
	struct psnat_policy *pol;

	list_for_each_entry(pol, &pnet->policies, list) {
		if (by_ifindex) {
			if (pol->by_ifindex && pol->ifindex == ifindex)
				return pol;
		} else if (!pol->by_ifindex && strcmp(pol->ifname, ifname) == 0) {
			return pol;
		}
	}
	return NULL;
}

static bool psnat_icmp_has_id(u8 type)
{
	return type == ICMP_ECHO || type == ICMP_TIMESTAMP ||
	       type == ICMP_INFO_REQUEST || type == ICMP_ADDRESS;
}

static bool psnat_ipv4_is_non_global(__be32 addr)
{
	u32 h = ntohl(addr);

	if (ipv4_is_loopback(addr) || ipv4_is_private_10(addr) ||
	    ipv4_is_private_172(addr) || ipv4_is_private_192(addr) ||
	    ipv4_is_linklocal_169(addr) || ipv4_is_multicast(addr) ||
	    ipv4_is_lbcast(addr) || ipv4_is_zeronet(addr))
		return true;
	/* RFC 6598 Shared Address Space (100.64.0.0/10), e.g. CGNAT/Tailscale. */
	if ((h & 0xffc00000u) == 0x64400000u)
		return true;
	return false;
}

/* Strictly select a primary RT_SCOPE_UNIVERSE IPv4 address belonging to dev
 * itself (never falling back to another interface's address like
 * inet_select_addr() can during PPPoE/DHCP transitions).
 */
static __be32 psnat_dev_select_ipv4_rcu(const struct net_device *dev, __be32 dst)
{
	struct in_device *in_dev = __in_dev_get_rcu(dev);
	const struct in_ifaddr *ifa;
	__be32 fallback = 0;

	if (!in_dev)
		return 0;

	in_dev_for_each_ifa_rcu(ifa, in_dev) {
		if (ifa->ifa_flags & IFA_F_SECONDARY)
			continue;
		if (ifa->ifa_scope > RT_SCOPE_UNIVERSE)
			continue;
		if (!dst || inet_ifa_match(dst, ifa))
			return ifa->ifa_local;
		if (!fallback)
			fallback = ifa->ifa_local;
	}
	return fallback;
}

/* Try the learned ports from the best to the worst. Returns 0 if none is free. The
 * busy ones are left in ctx, so that the ordinary search does not try them again.
 */
static u16 psnat_ecmp_claim_candidate(struct psnat_policy *pol,
				      struct psnat_ecmp_cands *cands,
				      unsigned int n_cands,
				      struct psnat_candidate_ctx *ctx)
{
	unsigned int n_tries = n_cands, n_busy = 0, i;
	u16 found = 0;

	/* Each busy candidate costs a probe. Keep half of an explicit budget for the
	 * ordinary search so a saturated destination cannot drop flows while other
	 * ports are free.
	 */
	if (!pol->auto_budget)
		n_tries = min(n_tries, max(pol->budget / 2, 1u));

	for (i = 0; i < n_tries; i++) {
		u32 before_probes = ctx->probes_used;
		u16 cand;

		if (n_busy == PSNAT_ECMP_FAST_PROBES && !__ratelimit(&pol->ecmp_limit))
			break;
		cand = psnat_ecmp_cand_next(cands);
		if (!psnat_port_test(pol->port_bits, cand))
			continue;
		if (!psnat_try_claim_port(cand, ctx)) {
			found = cand;
			break;
		}
		/* The end of the heap is free by at least one item per port tried. */
		if (ctx->probes_used > before_probes)
			cands->heap[n_cands - ++n_busy] = cand;
	}
	ctx->skip_ecmp = &cands->heap[n_cands - n_busy];
	ctx->n_skip_ecmp = n_busy;
	return found;
}

/* Not for DNS over UDP. The first reply times the lookup of the resolver, not the
 * path, so a near resolver would be tracked after a slow answer. Taking the same few
 * ports again would also help to forge answers (RFC 5452).
 */
static bool psnat_ecmp_wants(u8 proto, __be16 remote_port)
{
	return proto == IPPROTO_TCP ||
	       (proto == IPPROTO_UDP && remote_port != htons(53));
}

static unsigned int psnat_hook(void *priv, struct sk_buff *skb,
				   const struct nf_hook_state *state)
{
	struct psnat_net *pnet = priv;
	struct psnat_policy *pol;
	struct nf_conn *ct;
	enum ip_conntrack_info ctinfo;
	const struct rtable *rt;
	struct nf_nat_range2 range = { 0 };
	struct psnat_candidate_ctx ctx;
	struct psnat_ecmp_cands cands = {};
	struct psnat_eim_key eim_key;
	struct psnat_ecmp_dst_key ecmp_dkey;
	enum psnat_result rc = PSNAT_BUDGET;
	__be32 public_ip, daddr;
	unsigned short port = 0, eif_moved = 0;
	unsigned int start, ret, limit;
	bool use_eim, eim_hit = false, eim_conflict = false;
	bool eim_force_update = false, eim_anchored = false;
	bool use_ecmp, ecmp_sample = false;
	bool ecmp_hit = false, ecmp_explored = false, ecmp_fallback = false;
	u8 proto;

	if (!state->out || skb->protocol != htons(ETH_P_IP))
		return NF_ACCEPT;

	rcu_read_lock();
	pol = psnat_policy_match_dev_rcu(pnet, state->out);
	if (!pol) {
		rcu_read_unlock();
		return NF_ACCEPT;
	}

	ct = nf_ct_get(skb, &ctinfo);
	if (!ct || nf_ct_l3num(ct) != NFPROTO_IPV4 ||
	    nf_ct_is_confirmed(ct) || nf_nat_initialized(ct, NF_NAT_MANIP_SRC)) {
		rcu_read_unlock();
		return NF_ACCEPT;
	}

	proto = nf_ct_protonum(ct);
	if (proto != IPPROTO_TCP && proto != IPPROTO_UDP &&
	    proto != IPPROTO_ICMP) {
		rcu_read_unlock();
		return NF_ACCEPT;
	}

	rt = skb_rtable(skb);
	daddr = ct->tuplehash[IP_CT_DIR_REPLY].tuple.src.u3.ip;

	if (pol->flags & PSNAT_POLICY_F_GATEWAY_ONLY) {
		if (!rt || !rt->rt_uses_gateway || psnat_ipv4_is_non_global(daddr)) {
			rcu_read_unlock();
			return NF_ACCEPT;
		}
	}

	if (pol->flags & PSNAT_POLICY_F_MASQUERADE) {
		/* Source 0.0.0.0 (e.g. DHCP client) must not be masqueraded. */
		if (ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple.src.u3.ip == 0) {
			rcu_read_unlock();
			return NF_ACCEPT;
		}
		/* Ordinary single-IP WAN/bypass-router masquerade does not
		 * need restricted ICMP ID mapping; let fw4 masquerade handle
		 * ICMP cleanly.
		 */
		if (proto == IPPROTO_ICMP) {
			rcu_read_unlock();
			return NF_ACCEPT;
		}
		if (!rt) {
			rcu_read_unlock();
			return NF_DROP;
		}
		public_ip = psnat_dev_select_ipv4_rcu(state->out,
						      rt_nexthop(rt, daddr));
		if (!public_ip) {
			rcu_read_unlock();
			return NF_DROP;
		}
	} else {
		/* Only ICMP queries with an Identifier can be mapped into the
		 * PSID port set; drop any other IP_CT_NEW ICMP type instead of
		 * leaking an unmapped ID onto the shared IPv4 address. ICMP
		 * errors are IP_CT_RELATED and handled by
		 * nf_nat_icmp_reply_translation().
		 */
		if (proto == IPPROTO_ICMP &&
		    !psnat_icmp_has_id(ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple.dst.u.icmp.type)) {
			rcu_read_unlock();
			return NF_DROP;
		}
		public_ip = pol->public_ip;
	}

	use_eim = (proto == IPPROTO_UDP && (pol->flags & PSNAT_POLICY_F_EIM_UDP));
	use_ecmp = (pol->flags & PSNAT_POLICY_F_ECMP) &&
		   psnat_ecmp_wants(proto, ct->tuplehash[IP_CT_DIR_REPLY].tuple.src.u.all);
	if (use_ecmp) {
		if (proto == IPPROTO_UDP) {
			ecmp_sample = true;
		} else if (pskb_may_pull(skb, sizeof(struct iphdr))) {
			const struct iphdr *iph = ip_hdr(skb);

			if (iph->ihl >= 5) {
				struct tcphdr _th, *th;

				th = skb_header_pointer(skb, iph->ihl * 4,
							sizeof(_th), &_th);
				ecmp_sample = th && th->syn && !th->ack;
			}
		}
	}

	memset(&ctx, 0, sizeof(ctx));
	ctx.pnet = pnet;
	ctx.pol = pol;
	ctx.ct = ct;
	ctx.eim = use_eim ? smp_load_acquire(&pnet->eim) : NULL;
	ctx.reply = ct->tuplehash[IP_CT_DIR_REPLY].tuple;
	ctx.public_ip = public_ip;
	ctx.zone_id = nf_ct_zone_id(nf_ct_zone(ct), IP_CT_DIR_REPLY);
	ctx.proto = proto;
	ctx.is_icmp = (proto == IPPROTO_ICMP);
	ctx.probe_limit = pol->budget;
	ctx.ifindex = state->out->ifindex;
	/* Forwarded UDP creates an inbound mapping, and so do the router services
	 * the policy lists. Exclude other router sockets, hairpin traffic and flows
	 * already translated by port forwards.
	 */
	ctx.eif = ctx.eim && (pol->flags & PSNAT_POLICY_F_EIF_UDP) &&
		  skb->skb_iif != state->out->ifindex && !(ct->status & IPS_DST_NAT);
	if (ctx.eif && !skb->skb_iif) {
		ctx.eif_sk = psnat_eif_local_owner(pol, state->net, state->sk, ct);
		ctx.eif = ctx.eif_sk != NULL;
	}

	/* EIM lookup runs before ECMP so existing UDP endpoint bindings always
	 * keep RFC 4787 endpoint-independent mapping; brand-new UDP sockets
	 * still use ECMP candidates and publish the chosen port into EIM.
	 */
	if (use_eim) {
		u16 cached_port = 0;

		memset(&eim_key, 0, sizeof(eim_key));
		eim_key.src_ip = ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple.src.u3.ip;
		eim_key.public_ip = public_ip;
		eim_key.src_port = ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple.src.u.udp.port;
		eim_key.zone_id = nf_ct_zone_id(nf_ct_zone(ct), IP_CT_DIR_ORIGINAL);
		eim_key.proto = proto;

		if (psnat_eim_lookup(pnet, &eim_key, &cached_port)) {
			if (psnat_port_test(pol->port_bits, cached_port)) {
				if (!psnat_try_claim_port(cached_port, &ctx)) {
					port = cached_port;
					rc = PSNAT_FOUND;
					eim_hit = true;
				} else if (ctx.eif_skipped) {
					/* Another endpoint owns this port for every
					 * remote. Move the binding, or the next flows
					 * would each get a different port.
					 */
					eif_moved = cached_port;
				} else {
					ctx.skip_port1 = cached_port;
					eim_conflict = true;
					atomic64_inc(&pnet->stats.eim_conflicts);
				}
			} else {
				eim_force_update = true;
			}
		}
	}

	if (use_ecmp) {
		memset(&ecmp_dkey, 0, sizeof(ecmp_dkey));
		ecmp_dkey.remote_ip = ctx.reply.src.u3.ip;
		ecmp_dkey.public_ip = public_ip;
		ecmp_dkey.remote_port = ctx.reply.src.u.all;
		ecmp_dkey.zone_id = ctx.zone_id;
		ecmp_dkey.proto = proto;

		if (rc != PSNAT_FOUND) {
			bool tracked = false, explore = false;
			unsigned int n_cands;

			n_cands = psnat_ecmp_pick_candidates(pnet, &ecmp_dkey,
							    pol->port_bits, &cands,
							    &tracked, &explore);
			if (n_cands > 0) {
				if (use_eim)
					ctx.eim_filter = PSNAT_EIM_FREE_ONLY;
				port = psnat_ecmp_claim_candidate(pol, &cands, n_cands,
								  &ctx);
				if (port) {
					rc = PSNAT_FOUND;
					ecmp_hit = true;
				}
				ctx.eim_filter = PSNAT_EIM_ANY;
				if (!ecmp_hit)
					ecmp_fallback = true;
			} else if (tracked && explore) {
				ecmp_explored = true;
			}
		}
	}

	if (rc != PSNAT_FOUND) {
		/* Not a counter: a sequential start would let anyone who sees
		 * one mapping predict the next public port (RFC 6056). Claims,
		 * not distinct starts, keep concurrent flows apart.
		 */
		start = get_random_u32_below(pol->count);
		limit = pol->auto_budget ? min_t(u32, pol->budget, PSNAT_FAST_PROBES)
					 : pol->budget;

		if (use_eim) {
			u16 orig_port = ntohs(eim_key.src_port);

			if (orig_port && orig_port != ctx.skip_port1 &&
			    ctx.probes_used < ctx.probe_limit &&
			    psnat_port_test(pol->port_bits, orig_port) &&
			    (!ctx.eim || atomic_read(&ctx.eim->port_use[orig_port]) == 0)) {
				u32 skipped = ctx.eif_skipped;

				if (!psnat_try_claim_port(orig_port, &ctx)) {
					port = orig_port;
					rc = PSNAT_FOUND;
				} else if (ctx.eif_skipped == skipped) {
					ctx.skip_port2 = orig_port;
				}
			}
			if (rc != PSNAT_FOUND) {
				ctx.eim_filter = PSNAT_EIM_FREE_ONLY;
				ctx.eim_skipped = 0;
				/* An exclusive port is worth a longer walk: skipping
				 * used ports needs no conntrack lookup.
				 */
				rc = psnat_select_order(pol->data, pol->data + pol->count,
						       pol->count, start,
						       ctx.eif ? pol->budget : limit,
						       psnat_try_claim_port, &ctx, &port);
				/* Pass 2 probes only candidates skipped as EIM-used in Pass 1,
				 * so both passes share pol->budget without duplicate lookups.
				 */
				if (rc != PSNAT_FOUND && ctx.eim_skipped) {
					if (ctx.probes_used >= ctx.probe_limit) {
						ctx.budget_capped = true;
					} else {
						ctx.eim_filter = PSNAT_EIM_USED_ONLY;
						rc = psnat_select_order(pol->data,
								       pol->data + pol->count,
								       pol->count, start, limit,
								       psnat_try_claim_port,
								       &ctx, &port);
					}
				}
				ctx.eim_filter = PSNAT_EIM_ANY;
			}
			/* Every port has an owner. Share one per destination like
			 * ordinary SNAT, without opening it for this endpoint.
			 */
			if (rc != PSNAT_FOUND && ctx.eif_skipped) {
				ctx.eif_share = true;
				if (eif_moved && !psnat_try_claim_port(eif_moved, &ctx)) {
					port = eif_moved;
					rc = PSNAT_FOUND;
					eim_hit = true;
				} else {
					if (eif_moved)
						ctx.skip_port1 = eif_moved;
					rc = psnat_select_order(pol->data,
							       pol->data + pol->count,
							       pol->count, start, limit,
							       psnat_try_claim_port,
							       &ctx, &port);
				}
			}
		} else {
			rc = psnat_select_order(pol->data, pol->data + pol->count,
					       pol->count, start, limit,
					       psnat_try_claim_port, &ctx, &port);
		}

		if (rc != PSNAT_FOUND && ctx.budget_capped)
			rc = PSNAT_BUDGET;

		/* Bound extra conntrack lookups under sustained exhaustion.
		 * Explicit nonzero budgets always take precedence, including
		 * values above 64.
		 */
		if (rc == PSNAT_BUDGET && limit < pol->budget &&
		    __ratelimit(&pol->extend_limit)) {
			ctx.budget_capped = false;
			atomic64_inc(&pnet->stats.extended);
			rc = psnat_select_order_from(pol->data, pol->data + pol->count,
						    pol->count, start, limit, pol->budget,
						    psnat_try_claim_port, &ctx, &port);
			if (rc != PSNAT_FOUND && ctx.budget_capped)
				rc = PSNAT_BUDGET;
		}
	}

	ctx.n_skip_ecmp = 0;
	kfree(cands.heap);

	if (rc != PSNAT_FOUND) {
		rcu_read_unlock();
		if (use_eim && !eim_conflict)
			atomic64_inc(&pnet->stats.eim_misses);
		if (rc == PSNAT_EXHAUSTED)
			atomic64_inc(&pnet->stats.exhausted);
		else
			atomic64_inc(&pnet->stats.budget_miss);
		return NF_DROP;
	}

	if (eif_moved && !eim_hit) {
		if (ctx.eif_share) {
			eim_conflict = true;
			atomic64_inc(&pnet->stats.eim_conflicts);
		} else {
			psnat_eim_forget(pnet, &eim_key, eif_moved);
		}
	}

	if (use_eim && !eim_hit && !eim_conflict) {
		u16 winner = psnat_eim_publish(pnet, &eim_key, port, ct,
					      eim_force_update, pol->port_bits,
					      &eim_anchored);
		if (winner != port) {
			struct psnat_claim_key old_key = ctx.claimed_key;

			ctx.eim_filter = PSNAT_EIM_ANY;
			ctx.probe_limit = 0;
			ctx.skip_port1 = 0;
			ctx.skip_port2 = 0;
			ctx.n_skip_ecmp = 0;
			if (!psnat_try_claim_port(winner, &ctx)) {
				psnat_claim_release(pnet, &old_key, ct);
				port = winner;
				eim_hit = true;
				ecmp_hit = false;
			} else {
				eim_conflict = true;
				atomic64_inc(&pnet->stats.eim_conflicts);
			}
		}
	}

	if (pol->flags & PSNAT_POLICY_F_MASQUERADE) {
		struct nf_conn_nat *nat = nf_ct_nat_ext_add(ct);

		if (nat)
			nat->masq_index = state->out->ifindex;
	}

	range.flags = NF_NAT_RANGE_MAP_IPS | NF_NAT_RANGE_PROTO_SPECIFIED;
	range.min_addr.ip = public_ip;
	range.max_addr.ip = public_ip;
	if (ctx.is_icmp) {
		range.min_proto.icmp.id = htons(port);
		range.max_proto.icmp.id = htons(port);
	} else {
		range.min_proto.all = htons(port);
		range.max_proto.all = htons(port);
	}

	ret = nf_nat_setup_info(ct, &range, NF_NAT_MANIP_SRC);
	if (ret == NF_ACCEPT && ctx.eif)
		psnat_eif_publish(ctx.eim, ct, pol, state->out->ifindex, ctx.zone_id,
				  ctx.eif_sk);
	rcu_read_unlock();

	if (ret != NF_ACCEPT) {
		psnat_claim_release(pnet, &ctx.claimed_key, ct);
		if (eim_anchored)
			psnat_eim_detach_anchor(pnet, &eim_key, ct);
		atomic64_inc(&pnet->stats.nat_fail);
		return NF_DROP;
	}

	atomic64_inc(&pnet->stats.selected);
	if (ctx.is_icmp)
		atomic64_inc(&pnet->stats.icmp_mapped);
	if (eim_hit) {
		atomic64_inc(&pnet->stats.eim_hits);
		if (!eim_anchored)
			psnat_eim_publish(pnet, &eim_key, port, ct, false, NULL,
					 &eim_anchored);
	} else if (use_eim && !eim_conflict) {
		atomic64_inc(&pnet->stats.eim_misses);
	}
	if (ecmp_hit)
		atomic64_inc(&pnet->stats.ecmp_hits);
	else if (ecmp_explored)
		atomic64_inc(&pnet->stats.ecmp_explores);
	else if (ecmp_fallback)
		atomic64_inc(&pnet->stats.ecmp_fallbacks);

	if (ecmp_sample) {
		struct psnat_ecmp_inflight_key ikey;

		memset(&ikey, 0, sizeof(ikey));
		ikey.remote_ip = ecmp_dkey.remote_ip;
		ikey.public_ip = public_ip;
		ikey.remote_port = ecmp_dkey.remote_port;
		ikey.public_port = port;
		ikey.zone_id = ecmp_dkey.zone_id;
		ikey.proto = proto;
		psnat_ecmp_inflight_put(pnet, &ikey, (unsigned long)ct, !ecmp_hit);
	}
	return NF_ACCEPT;
}

/* Requests only; strict validation rejects reply-only attributes as NLA_UNSPEC. */
static const struct nla_policy psnat_policy[PSNAT_ATTR_MAX + 1] = {
	[PSNAT_ATTR_IFINDEX]		= { .type = NLA_U32 },
	[PSNAT_ATTR_IFNAME]		= { .type = NLA_NUL_STRING, .len = IFNAMSIZ - 1 },
	[PSNAT_ATTR_PUBLIC_IP]		= { .type = NLA_U32 },
	[PSNAT_ATTR_PORT_BITMAP]	= NLA_POLICY_EXACT_LEN(PSNAT_BITMAP_BYTES),
	[PSNAT_ATTR_BUDGET]		= { .type = NLA_U32 },
	[PSNAT_ATTR_FLAGS]		= { .type = NLA_U32 },
	[PSNAT_ATTR_INGRESS_IFNAME]	= { .type = NLA_NUL_STRING, .len = IFNAMSIZ - 1 },
	[PSNAT_ATTR_EIF_CGROUPS]	= { .type = NLA_NUL_STRING,
				    .len = PSNAT_EIF_CGROUPS_LEN - 1 },
};

static int psnat_ensure_hook_locked(struct net *net, struct psnat_net *pnet)
{
	int err;

	if (!pnet->claims) {
		struct psnat_claim_table *claims = psnat_claim_table_alloc();

		if (!claims)
			return -ENOMEM;
		smp_store_release(&pnet->claims, claims);
	}

	if (pnet->hook_registered)
		return 0;

	err = nf_ct_netns_get(net, NFPROTO_IPV4);
	if (err)
		return err;

	err = nf_nat_ipv4_register_fn(net, &pnet->nat_hook);
	if (err) {
		nf_ct_netns_put(net, NFPROTO_IPV4);
		return err;
	}

	err = nf_nat_ipv4_register_fn(net, &pnet->dnat_hook);
	if (err) {
		nf_nat_ipv4_unregister_fn(net, &pnet->nat_hook);
		nf_ct_netns_put(net, NFPROTO_IPV4);
		return err;
	}

	err = nf_register_net_hooks(net, pnet->eif_hooks, ARRAY_SIZE(pnet->eif_hooks));
	if (err) {
		nf_nat_ipv4_unregister_fn(net, &pnet->dnat_hook);
		nf_nat_ipv4_unregister_fn(net, &pnet->nat_hook);
		nf_ct_netns_put(net, NFPROTO_IPV4);
		return err;
	}
	WRITE_ONCE(pnet->hook_registered, true);
	return 0;
}

static void psnat_maybe_unhook_locked(struct net *net, struct psnat_net *pnet)
{
	if (!pnet->hook_registered || pnet->policy_count > 0)
		return;

	nf_unregister_net_hooks(net, pnet->eif_hooks, ARRAY_SIZE(pnet->eif_hooks));
	nf_nat_ipv4_unregister_fn(net, &pnet->dnat_hook);
	nf_nat_ipv4_unregister_fn(net, &pnet->nat_hook);
	WRITE_ONCE(pnet->hook_registered, false);
	synchronize_rcu();
	/* Keep live claims across a rapid policy reinstall until reaped. */
	nf_ct_netns_put(net, NFPROTO_IPV4);
}

static void psnat_unhook_work(struct work_struct *work)
{
	struct psnat_net *pnet = container_of(work, struct psnat_net, unhook_work);

	/* Outside RTNL; recheck in case a new policy won the race. */
	mutex_lock(&pnet->lock);
	psnat_maybe_unhook_locked(pnet->net, pnet);
	psnat_maybe_drain_eim_locked(pnet);
	psnat_maybe_disable_ecmp_locked(pnet->net, pnet);
	mutex_unlock(&pnet->lock);
}

static int psnat_parse_selector(struct genl_info *info, bool *by_ifindex,
			       int *ifindex, char ifname[IFNAMSIZ])
{
	bool has_ifindex = info->attrs[PSNAT_ATTR_IFINDEX] != NULL;
	bool has_ifname = info->attrs[PSNAT_ATTR_IFNAME] != NULL;
	ssize_t len;
	u32 ifindex_u32;

	if (has_ifindex == has_ifname)
		return -EINVAL;

	if (has_ifindex) {
		ifindex_u32 = nla_get_u32(info->attrs[PSNAT_ATTR_IFINDEX]);
		if (!ifindex_u32 || ifindex_u32 > INT_MAX)
			return -EINVAL;
		*by_ifindex = true;
		*ifindex = (int)ifindex_u32;
		ifname[0] = '\0';
		return 0;
	}

	len = nla_strscpy(ifname, info->attrs[PSNAT_ATTR_IFNAME], IFNAMSIZ);
	if (len < 1 || !dev_valid_name(ifname))
		return -EINVAL;

	*by_ifindex = false;
	*ifindex = 0;
	return 0;
}

/* Every path needs at least one component and no empty ones. */
static bool psnat_eif_cgroups_valid(const char *s)
{
	bool empty = true;

	for (;; s++) {
		if (*s && *s != ',' && *s != '/') {
			empty = false;
			continue;
		}
		if (empty)
			return false;
		if (!*s)
			return true;
		empty = true;
	}
}

static int psnat_cmd_set_policy(struct sk_buff *skb, struct genl_info *info)
{
	struct net *net = genl_info_net(info);
	struct psnat_net *pnet = net_generic(net, psnat_net_id);
	struct psnat_policy *pol, *old;
	const u8 *bits = NULL;
	const char *eif_cgroups = NULL;
	char ifname[IFNAMSIZ];
	char ingress_ifname[IFNAMSIZ] = "";
	bool by_ifindex = false, is_masq;
	int ifindex = 0;
	u32 count, budget, stride, flags = 0, i, n;
	__be32 public_ip = 0;
	bool dev_exists;
	int err;

	err = psnat_parse_selector(info, &by_ifindex, &ifindex, ifname);
	if (err)
		return err;

	if (info->attrs[PSNAT_ATTR_FLAGS]) {
		flags = nla_get_u32(info->attrs[PSNAT_ATTR_FLAGS]);
		if (flags & ~PSNAT_POLICY_FLAGS_MASK)
			return -EINVAL;
	}
	is_masq = (flags & PSNAT_POLICY_F_MASQUERADE) != 0;
	if ((flags & PSNAT_POLICY_F_EIF_UDP) && !(flags & PSNAT_POLICY_F_EIM_UDP))
		return -EINVAL;
	/* Labels mark inbound flows for the firewall and for address cleanup. */
	if ((flags & PSNAT_POLICY_F_EIF_UDP) && !IS_ENABLED(CONFIG_NF_CONNTRACK_LABELS))
		return -EOPNOTSUPP;
	if (info->attrs[PSNAT_ATTR_EIF_CGROUPS]) {
		eif_cgroups = nla_data(info->attrs[PSNAT_ATTR_EIF_CGROUPS]);
		if (!(flags & PSNAT_POLICY_F_EIF_UDP) ||
		    !psnat_eif_cgroups_valid(eif_cgroups))
			return -EINVAL;
		if (!IS_ENABLED(CONFIG_SOCK_CGROUP_DATA))
			return -EOPNOTSUPP;
	}

	if (info->attrs[PSNAT_ATTR_PUBLIC_IP])
		public_ip = nla_get_be32(info->attrs[PSNAT_ATTR_PUBLIC_IP]);

	if (is_masq) {
		if (info->attrs[PSNAT_ATTR_PUBLIC_IP])
			return -EINVAL;
	} else {
		if (!public_ip || !info->attrs[PSNAT_ATTR_PORT_BITMAP])
			return -EINVAL;
	}

	if (info->attrs[PSNAT_ATTR_INGRESS_IFNAME]) {
		ssize_t ilen;

		if (!(flags & PSNAT_POLICY_F_ECMP))
			return -EINVAL;
		ilen = nla_strscpy(ingress_ifname,
				   info->attrs[PSNAT_ATTR_INGRESS_IFNAME],
				   IFNAMSIZ);
		if (ilen < 1 || !dev_valid_name(ingress_ifname))
			return -EINVAL;
	}

	if (info->attrs[PSNAT_ATTR_PORT_BITMAP]) {
		bits = nla_data(info->attrs[PSNAT_ATTR_PORT_BITMAP]);
		if (psnat_port_test(bits, 0))
			return -EINVAL;
		count = 0;
		for (i = 0; i < PSNAT_BITMAP_BYTES; i++)
			count += hweight8(bits[i]);
		if (!count)
			return -EINVAL;
	} else {
		count = PSNAT_DEFAULT_PORT_MAX - PSNAT_DEFAULT_PORT_MIN + 1;
	}

	budget = info->attrs[PSNAT_ATTR_BUDGET] ?
		 nla_get_u32(info->attrs[PSNAT_ATTR_BUDGET]) : 0;

	stride = psnat_stride(count);
	if (!stride)
		return -EINVAL;

	pol = kvzalloc(struct_size(pol, data, (size_t)count * 2), GFP_KERNEL);
	if (!pol)
		return -ENOMEM;

	pol->by_ifindex = by_ifindex;
	pol->ifindex = ifindex;
	strscpy(pol->ifname, ifname, IFNAMSIZ);
	strscpy(pol->ingress_ifname, ingress_ifname, IFNAMSIZ);
	if (eif_cgroups)
		strscpy(pol->eif_cgroups, eif_cgroups, sizeof(pol->eif_cgroups));
	pol->public_ip = public_ip;
	pol->flags = flags;
	pol->count = count;
	pol->auto_budget = !budget;
	pol->budget = min_t(u32, count, budget ?: PSNAT_DEFAULT_BUDGET);
	ratelimit_state_init(&pol->extend_limit, HZ / 8, PSNAT_EXTEND_BURST);
	ratelimit_state_init(&pol->ecmp_limit, HZ / 8, PSNAT_ECMP_DEEP_BURST);
	/* Count throttling via budget_miss instead of logging in the packet path. */
	ratelimit_set_flags(&pol->extend_limit, RATELIMIT_MSG_ON_RELEASE);
	ratelimit_set_flags(&pol->ecmp_limit, RATELIMIT_MSG_ON_RELEASE);
	pol->stride = stride;
	if (bits) {
		memcpy(pol->port_bits, bits, PSNAT_BITMAP_BYTES);
	} else {
		for (i = PSNAT_DEFAULT_PORT_MIN; i <= PSNAT_DEFAULT_PORT_MAX; i++)
			psnat_port_set(pol->port_bits, i);
	}
	for (i = 1, n = 0; i <= 65535; i++)
		if (psnat_port_test(pol->port_bits, i))
			pol->data[n++] = i;
	if (psnat_build_hybrid_order(pol->data + count, count,
				    PSNAT_HYBRID_NEAR) != count) {
		kvfree(pol);
		return -EINVAL;
	}

	mutex_lock(&pnet->lock);
	/* Unlisting precedes NETDEV_UNREGISTER. The notifier takes this same
	 * mutex, so it cannot miss a policy published after the lookup.
	 */
	if (by_ifindex) {
		rcu_read_lock();
		dev_exists = dev_get_by_index_rcu(net, ifindex) != NULL;
		rcu_read_unlock();
		if (!dev_exists) {
			mutex_unlock(&pnet->lock);
			kvfree(pol);
			return -ENODEV;
		}
	}
	if ((pol->flags & PSNAT_POLICY_F_EIM_UDP) && !pnet->eim) {
		struct psnat_eim_table *eim = psnat_eim_table_alloc();

		if (!eim) {
			mutex_unlock(&pnet->lock);
			kvfree(pol);
			return -ENOMEM;
		}
		smp_store_release(&pnet->eim, eim);
	}
	if (pol->flags & PSNAT_POLICY_F_EIF_UDP)
		WRITE_ONCE(pnet->eif_used, true);
	if (pol->flags & PSNAT_POLICY_F_ECMP) {
		err = psnat_ensure_ecmp_locked(net, pnet);
		if (err) {
			mutex_unlock(&pnet->lock);
			kvfree(pol);
			return err;
		}
	}
	err = psnat_ensure_hook_locked(net, pnet);
	if (err) {
		if (pol->flags & PSNAT_POLICY_F_ECMP)
			psnat_maybe_disable_ecmp_locked(net, pnet);
		mutex_unlock(&pnet->lock);
		kvfree(pol);
		return err;
	}

	pol->id = pnet->policy_gen;
	old = psnat_policy_find_key_locked(pnet, pol->by_ifindex, pol->ifindex,
					  pol->ifname);
	if (old) {
		bool disabled_eim = (old->flags & PSNAT_POLICY_F_EIM_UDP) &&
				    !(pol->flags & PSNAT_POLICY_F_EIM_UDP);
		bool disabled_ecmp = (old->flags & PSNAT_POLICY_F_ECMP) &&
				     !(pol->flags & PSNAT_POLICY_F_ECMP);
		__be32 old_ip = old->public_ip;

		/* An identical hotplug refresh must not revoke active mappings. */
		if (pol->flags == old->flags && pol->public_ip == old_ip &&
		    !memcmp(pol->port_bits, old->port_bits, sizeof(pol->port_bits)))
			pol->id = old->id;
		list_replace_rcu(&old->list, &pol->list);
		kvfree_rcu(old, rcu);
		if (old_ip && old_ip != pol->public_ip)
			psnat_ecmp_flush_ip(pnet, old_ip);
		psnat_ecmp_dev_hooks_sync_locked(net, pnet);
		if (disabled_eim)
			psnat_maybe_drain_eim_locked(pnet);
		if (disabled_ecmp)
			psnat_maybe_disable_ecmp_locked(net, pnet);
	} else {
		list_add_rcu(&pol->list, &pnet->policies);
		pnet->policy_count++;
		psnat_ecmp_dev_hooks_sync_locked(net, pnet);
	}
	psnat_policy_gen_bump_locked(pnet);
	mutex_unlock(&pnet->lock);
	return 0;
}

static int psnat_cmd_del_policy(struct sk_buff *skb, struct genl_info *info)
{
	struct net *net = genl_info_net(info);
	struct psnat_net *pnet = net_generic(net, psnat_net_id);
	struct psnat_policy *old;
	char ifname[IFNAMSIZ];
	bool by_ifindex = false;
	int ifindex = 0;
	int err;

	err = psnat_parse_selector(info, &by_ifindex, &ifindex, ifname);
	if (err)
		return err;

	mutex_lock(&pnet->lock);
	old = psnat_policy_find_key_locked(pnet, by_ifindex, ifindex, ifname);
	if (!old) {
		mutex_unlock(&pnet->lock);
		return -ENOENT;
	}

	bool was_eim = (old->flags & PSNAT_POLICY_F_EIM_UDP) != 0;
	bool was_ecmp = (old->flags & PSNAT_POLICY_F_ECMP) != 0;

	list_del_rcu(&old->list);
	pnet->policy_count--;
	psnat_policy_gen_bump_locked(pnet);
	kvfree_rcu(old, rcu);
	psnat_maybe_unhook_locked(net, pnet);
	if (was_eim)
		psnat_maybe_drain_eim_locked(pnet);
	if (was_ecmp) {
		psnat_ecmp_dev_hooks_sync_locked(net, pnet);
		psnat_maybe_disable_ecmp_locked(net, pnet);
	}
	mutex_unlock(&pnet->lock);
	return 0;
}

static int psnat_fill_policy(struct sk_buff *skb, u32 portid, u32 seq, int flags,
			    const struct psnat_policy *pol, u8 cmd,
			    struct netlink_callback *cb)
{
	void *hdr;

	hdr = genlmsg_put(skb, portid, seq, &psnat_family, flags, cmd);
	if (!hdr)
		return -EMSGSIZE;
	if (cb)
		genl_dump_check_consistent(cb, hdr);

	if ((pol->by_ifindex ? nla_put_u32(skb, PSNAT_ATTR_IFINDEX, pol->ifindex)
			     : nla_put_string(skb, PSNAT_ATTR_IFNAME, pol->ifname)) ||
	    nla_put_be32(skb, PSNAT_ATTR_PUBLIC_IP, pol->public_ip) ||
	    nla_put_u32(skb, PSNAT_ATTR_PORT_COUNT, pol->count) ||
	    nla_put_u32(skb, PSNAT_ATTR_BUDGET, pol->budget) ||
	    nla_put_u32(skb, PSNAT_ATTR_STRIDE, pol->stride) ||
	    nla_put_u32(skb, PSNAT_ATTR_FLAGS, pol->flags))
		goto too_small;

	if (pol->ingress_ifname[0] &&
	    nla_put_string(skb, PSNAT_ATTR_INGRESS_IFNAME, pol->ingress_ifname))
		goto too_small;
	if (pol->eif_cgroups[0] &&
	    nla_put_string(skb, PSNAT_ATTR_EIF_CGROUPS, pol->eif_cgroups))
		goto too_small;

	if (cmd == PSNAT_CMD_GET_POLICY_DETAIL) {
		struct nlattr *attr;
		u8 *bits;

		attr = nla_reserve(skb, PSNAT_ATTR_PORT_BITMAP, PSNAT_BITMAP_BYTES);
		if (!attr)
			goto too_small;
		bits = nla_data(attr);
		memcpy(bits, pol->port_bits, PSNAT_BITMAP_BYTES);
	}
	genlmsg_end(skb, hdr);
	return 0;

too_small:
	genlmsg_cancel(skb, hdr);
	return -EMSGSIZE;
}

static int psnat_cmd_get_policy(struct sk_buff *skb, struct genl_info *info)
{
	struct net *net = genl_info_net(info);
	struct psnat_net *pnet = net_generic(net, psnat_net_id);
	struct psnat_policy *pol;
	struct sk_buff *msg;
	char ifname[IFNAMSIZ];
	bool by_ifindex = false;
	int ifindex = 0;
	u8 cmd = info->genlhdr->cmd;
	size_t size = NLMSG_DEFAULT_SIZE;
	int err;

	err = psnat_parse_selector(info, &by_ifindex, &ifindex, ifname);
	if (err)
		return err;

	if (cmd == PSNAT_CMD_GET_POLICY_DETAIL)
		size += nla_total_size(PSNAT_BITMAP_BYTES);
	msg = genlmsg_new(size, GFP_KERNEL);
	if (!msg)
		return -ENOMEM;

	/* Metadata and ports must come from the same RCU snapshot. */
	rcu_read_lock();
	pol = psnat_policy_find_key_rcu(pnet, by_ifindex, ifindex, ifname);
	err = pol ? psnat_fill_policy(msg, info->snd_portid, info->snd_seq, 0,
				     pol, cmd, NULL) : -ENOENT;
	rcu_read_unlock();
	if (err) {
		nlmsg_free(msg);
		return err;
	}

	return genlmsg_reply(msg, info);
}

static int psnat_cmd_dump_policy(struct sk_buff *skb, struct netlink_callback *cb)
{
	struct net *net = sock_net(skb->sk);
	struct psnat_net *pnet = net_generic(net, psnat_net_id);
	struct psnat_policy *pol;
	long skip = cb->args[0];
	long idx = 0;

	/*
	 * The walk resumes by position, so a list change between batches can
	 * skip or repeat a policy. Netlink then marks the next message and
	 * NLMSG_DONE with NLM_F_DUMP_INTR; clients must retry the dump.
	 */
	cb->seq = READ_ONCE(pnet->policy_gen);

	rcu_read_lock();
	list_for_each_entry_rcu(pol, &pnet->policies, list) {
		if (idx < skip) {
			idx++;
			continue;
		}
		if (psnat_fill_policy(skb, NETLINK_CB(cb->skb).portid,
				     cb->nlh->nlmsg_seq, NLM_F_MULTI,
				     pol, PSNAT_CMD_GET_POLICY, cb))
			break;
		idx++;
	}
	rcu_read_unlock();

	cb->args[0] = idx;
	return skb->len;
}

/* Copy the destination at a position of its bucket and sum up its ports. */
static bool psnat_ecmp_dst_snapshot(struct psnat_ecmp_dst_bucket *bucket, long pos,
				    struct psnat_ecmp_dst *snap, u32 *best_us,
				    u16 *best_port, u32 *port_count)
{
	const struct psnat_ecmp_dst *dst;
	unsigned long now = jiffies;
	unsigned int i;

	*best_us = 0;
	*best_port = 0;
	*port_count = 0;
	spin_lock_bh(&bucket->lock);
	hlist_for_each_entry(dst, &bucket->dsts, node) {
		if (time_after_eq(now, dst->last_used + PSNAT_ECMP_DST_IDLE_TTL))
			continue;
		if (!pos--)
			break;
	}
	if (dst) {
		*snap = *dst;
		for (i = 0; i < dst->n_ports; i++) {
			const struct psnat_ecmp_port *p = &dst->ports[i];
			u32 sc;

			if (!p->port ||
			    psnat_ecmp_port_expired(p, now))
				continue;
			(*port_count)++;
			if (psnat_ecmp_port_cooling_down(p, now))
				continue;
			sc = psnat_ecmp_port_score(p);
			if (!*best_port || sc < *best_us) {
				*best_us = sc;
				*best_port = p->port;
			}
		}
	}
	spin_unlock_bh(&bucket->lock);
	return dst;
}

static int psnat_cmd_dump_ecmp(struct sk_buff *skb, struct netlink_callback *cb)
{
	struct net *net = sock_net(skb->sk);
	struct psnat_net *pnet = net_generic(net, psnat_net_id);
	struct psnat_ecmp_table *ecmp = smp_load_acquire(&pnet->ecmp);
	long b = cb->args[0], pos = cb->args[1];

	if (!ecmp)
		return 0;

	cb->seq = (u32)atomic_read(&ecmp->gen);

	for (; b < PSNAT_ECMP_DST_BUCKETS; b++, pos = 0) {
		struct psnat_ecmp_dst dst;
		u32 best_us, port_count;
		u16 best_port;

		if (hlist_empty(&ecmp->dsts[b].dsts))
			continue;
		for (; psnat_ecmp_dst_snapshot(&ecmp->dsts[b], pos, &dst, &best_us,
					       &best_port, &port_count); pos++) {
			void *hdr = genlmsg_put(skb, NETLINK_CB(cb->skb).portid,
						cb->nlh->nlmsg_seq,
						&psnat_family, NLM_F_MULTI,
						PSNAT_CMD_DUMP_ECMP);

			if (!hdr)
				goto out;
			genl_dump_check_consistent(cb, hdr);
			if (nla_put_u8(skb, PSNAT_ATTR_ECMP_PROTO, dst.key.proto) ||
			    nla_put_be32(skb, PSNAT_ATTR_ECMP_DST_IP, dst.key.remote_ip) ||
			    nla_put_be32(skb, PSNAT_ATTR_ECMP_PUBLIC_IP, dst.key.public_ip) ||
			    nla_put_u16(skb, PSNAT_ATTR_ECMP_DST_PORT, ntohs(dst.key.remote_port)) ||
			    nla_put_u32(skb, PSNAT_ATTR_ECMP_BASELINE_US, dst.baseline_rtt_us) ||
			    nla_put_u32(skb, PSNAT_ATTR_ECMP_BEST_US, best_us) ||
			    nla_put_u16(skb, PSNAT_ATTR_ECMP_BEST_PORT, best_port) ||
			    nla_put_u32(skb, PSNAT_ATTR_ECMP_PORT_COUNT, port_count) ||
			    nla_put_u64_64bit(skb, PSNAT_ATTR_ECMP_HITS, dst.hits, PSNAT_ATTR_PAD)) {
				genlmsg_cancel(skb, hdr);
				goto out;
			}
			genlmsg_end(skb, hdr);
		}
	}

out:
	cb->args[0] = b;
	cb->args[1] = pos;
	return skb->len;
}

static int psnat_cmd_get_stats(struct sk_buff *skb, struct genl_info *info)
{
	struct net *net = genl_info_net(info);
	struct psnat_net *pnet = net_generic(net, psnat_net_id);
	struct psnat_claim_table *claims = smp_load_acquire(&pnet->claims);
	struct psnat_eim_table *eim = smp_load_acquire(&pnet->eim);
	struct psnat_ecmp_table *ecmp = smp_load_acquire(&pnet->ecmp);
	struct sk_buff *msg;
	void *hdr;
	u64 active, eim_active, ecmp_dsts;

	msg = genlmsg_new(NLMSG_DEFAULT_SIZE, GFP_KERNEL);
	if (!msg)
		return -ENOMEM;

	hdr = genlmsg_put(msg, info->snd_portid, info->snd_seq,
			  &psnat_family, 0, PSNAT_CMD_GET_STATS);
	if (!hdr) {
		nlmsg_free(msg);
		return -EMSGSIZE;
	}

	active = claims ? (u64)atomic_read(&claims->active) : 0;
	eim_active = eim ? (u64)atomic_read(&eim->active) : 0;
	ecmp_dsts = ecmp ? (u64)atomic_read(&ecmp->dsts_active) : 0;

	if (nla_put_u64_64bit(msg, PSNAT_ATTR_STAT_SELECTED,
			      (u64)atomic64_read(&pnet->stats.selected),
			      PSNAT_ATTR_PAD) ||
	    nla_put_u64_64bit(msg, PSNAT_ATTR_STAT_PENDING_HITS,
			      (u64)atomic64_read(&pnet->stats.pending_hits),
			      PSNAT_ATTR_PAD) ||
	    nla_put_u64_64bit(msg, PSNAT_ATTR_STAT_RECHECK_HITS,
			      (u64)atomic64_read(&pnet->stats.recheck_hits),
			      PSNAT_ATTR_PAD) ||
	    nla_put_u64_64bit(msg, PSNAT_ATTR_STAT_EXHAUSTED,
			      (u64)atomic64_read(&pnet->stats.exhausted),
			      PSNAT_ATTR_PAD) ||
	    nla_put_u64_64bit(msg, PSNAT_ATTR_STAT_BUDGET_MISS,
			      (u64)atomic64_read(&pnet->stats.budget_miss),
			      PSNAT_ATTR_PAD) ||
	    nla_put_u64_64bit(msg, PSNAT_ATTR_STAT_CLAIM_OVERFLOW,
			      (u64)atomic64_read(&pnet->stats.claim_overflow),
			      PSNAT_ATTR_PAD) ||
	    nla_put_u64_64bit(msg, PSNAT_ATTR_STAT_CLAIMS_REAPED,
			      (u64)atomic64_read(&pnet->stats.claims_reaped),
			      PSNAT_ATTR_PAD) ||
	    nla_put_u64_64bit(msg, PSNAT_ATTR_STAT_NAT_FAIL,
			      (u64)atomic64_read(&pnet->stats.nat_fail),
			      PSNAT_ATTR_PAD) ||
	    nla_put_u64_64bit(msg, PSNAT_ATTR_STAT_ICMP_MAPPED,
			      (u64)atomic64_read(&pnet->stats.icmp_mapped),
			      PSNAT_ATTR_PAD) ||
	    nla_put_u64_64bit(msg, PSNAT_ATTR_STAT_ACTIVE_CLAIMS,
			      active, PSNAT_ATTR_PAD) ||
	    nla_put_u64_64bit(msg, PSNAT_ATTR_STAT_EXTENDED,
			      (u64)atomic64_read(&pnet->stats.extended),
			      PSNAT_ATTR_PAD) ||
	    nla_put_u64_64bit(msg, PSNAT_ATTR_STAT_HOOK_REGISTERED,
			      READ_ONCE(pnet->hook_registered), PSNAT_ATTR_PAD) ||
	    nla_put_u64_64bit(msg, PSNAT_ATTR_STAT_EIM_HITS,
			      (u64)atomic64_read(&pnet->stats.eim_hits),
			      PSNAT_ATTR_PAD) ||
	    nla_put_u64_64bit(msg, PSNAT_ATTR_STAT_EIM_MISSES,
			      (u64)atomic64_read(&pnet->stats.eim_misses),
			      PSNAT_ATTR_PAD) ||
	    nla_put_u64_64bit(msg, PSNAT_ATTR_STAT_EIM_CONFLICTS,
			      (u64)atomic64_read(&pnet->stats.eim_conflicts),
			      PSNAT_ATTR_PAD) ||
	    nla_put_u64_64bit(msg, PSNAT_ATTR_STAT_EIM_ACTIVE,
			      eim_active, PSNAT_ATTR_PAD) ||
	    nla_put_u64_64bit(msg, PSNAT_ATTR_STAT_EIM_EVICTIONS,
			      (u64)atomic64_read(&pnet->stats.eim_evictions),
			      PSNAT_ATTR_PAD) ||
	    nla_put_u64_64bit(msg, PSNAT_ATTR_STAT_ECMP_HITS,
			      (u64)atomic64_read(&pnet->stats.ecmp_hits),
			      PSNAT_ATTR_PAD) ||
	    nla_put_u64_64bit(msg, PSNAT_ATTR_STAT_ECMP_EXPLORES,
			      (u64)atomic64_read(&pnet->stats.ecmp_explores),
			      PSNAT_ATTR_PAD) ||
	    nla_put_u64_64bit(msg, PSNAT_ATTR_STAT_ECMP_FALLBACKS,
			      (u64)atomic64_read(&pnet->stats.ecmp_fallbacks),
			      PSNAT_ATTR_PAD) ||
	    nla_put_u64_64bit(msg, PSNAT_ATTR_STAT_ECMP_SAMPLES,
			      (u64)atomic64_read(&pnet->stats.ecmp_samples),
			      PSNAT_ATTR_PAD) ||
	    nla_put_u64_64bit(msg, PSNAT_ATTR_STAT_ECMP_TIMEOUTS,
			      (u64)atomic64_read(&pnet->stats.ecmp_timeouts),
			      PSNAT_ATTR_PAD) ||
	    nla_put_u64_64bit(msg, PSNAT_ATTR_STAT_ECMP_DSTS_ACTIVE,
			      ecmp_dsts, PSNAT_ATTR_PAD)) {
		genlmsg_cancel(msg, hdr);
		nlmsg_free(msg);
		return -EMSGSIZE;
	}

	genlmsg_end(msg, hdr);
	return genlmsg_reply(msg, info);
}

static const struct genl_small_ops psnat_ops[] = {
	{
		.cmd	= PSNAT_CMD_SET_POLICY,
		.doit	= psnat_cmd_set_policy,
		.flags	= GENL_ADMIN_PERM,
	},
	{
		.cmd	= PSNAT_CMD_DEL_POLICY,
		.doit	= psnat_cmd_del_policy,
		.flags	= GENL_ADMIN_PERM,
	},
	{
		.cmd	= PSNAT_CMD_GET_POLICY,
		.doit	= psnat_cmd_get_policy,
		.dumpit	= psnat_cmd_dump_policy,
	},
	{
		.cmd	= PSNAT_CMD_GET_POLICY_DETAIL,
		.doit	= psnat_cmd_get_policy,
		.flags	= GENL_ADMIN_PERM,
	},
	{
		.cmd	= PSNAT_CMD_GET_STATS,
		.doit	= psnat_cmd_get_stats,
	},
	{
		.cmd	= PSNAT_CMD_DUMP_ECMP,
		.dumpit	= psnat_cmd_dump_ecmp,
	},
};

static struct genl_family psnat_family __ro_after_init = {
	.name		= PSNAT_GENL_NAME,
	.version	= PSNAT_GENL_VERSION,
	.maxattr	= PSNAT_ATTR_MAX,
	.policy		= psnat_policy,
	.netnsok	= true,
	.module		= THIS_MODULE,
	.small_ops	= psnat_ops,
	.n_small_ops	= ARRAY_SIZE(psnat_ops),
};

static int psnat_netdev_event(struct notifier_block *nb, unsigned long event,
			     void *ptr)
{
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);
	struct net *net = dev_net(dev);
	struct psnat_net *pnet = net_generic(net, psnat_net_id);
	struct psnat_policy *old;

	if (event != NETDEV_UNREGISTER && event != NETDEV_REGISTER &&
	    event != NETDEV_CHANGENAME && event != NETDEV_CHANGEUPPER)
		return NOTIFY_DONE;

	if (event != NETDEV_UNREGISTER && !READ_ONCE(pnet->ecmp_hook_registered))
		return NOTIFY_DONE;

	mutex_lock(&pnet->lock);
	if (event == NETDEV_UNREGISTER) {
		old = psnat_policy_find_key_locked(pnet, true, dev->ifindex, NULL);
		if (old) {
			bool was_eim = old->flags & PSNAT_POLICY_F_EIM_UDP;
			bool was_ecmp = old->flags & PSNAT_POLICY_F_ECMP;

			list_del_rcu(&old->list);
			pnet->policy_count--;
			psnat_policy_gen_bump_locked(pnet);
			kvfree_rcu(old, rcu);
			/* Recheck for the last EIM/ECMP policy outside RTNL even if
			 * other policies still need the NAT hook.
			 */
			if (!pnet->policy_count || was_eim || was_ecmp)
				schedule_work(&pnet->unhook_work);
		}
#ifdef CONFIG_NETFILTER_INGRESS
		psnat_ecmp_dev_hooks_prune_locked(net, pnet, dev);
#endif
		mutex_unlock(&pnet->lock);
		return NOTIFY_DONE;
	}
#ifdef CONFIG_NETFILTER_INGRESS
	if (event == NETDEV_REGISTER) {
		if (psnat_ecmp_dev_needs_hook_locked(net, pnet, dev, NULL)) {
			psnat_ecmp_dev_hook_attach_locked(net, pnet, dev);
			psnat_ecmp_attach_lowers_locked(net, pnet, dev);
		}
	} else if (event == NETDEV_CHANGENAME || event == NETDEV_CHANGEUPPER) {
		psnat_ecmp_dev_hooks_sync_locked(net, pnet);
	}
#endif
	mutex_unlock(&pnet->lock);

	return NOTIFY_DONE;
}

static struct notifier_block psnat_netdev_notifier = {
	.notifier_call = psnat_netdev_event,
};

static int psnat_inetaddr_event(struct notifier_block *nb, unsigned long event,
				void *ptr)
{
	const struct in_ifaddr *ifa = ptr;
	struct net_device *dev;
	struct psnat_net *pnet;
	struct psnat_policy *pol;
	bool flush_ecmp = false, flush_eim = false;

	if (event != NETDEV_DOWN || !ifa || !ifa->ifa_dev || !ifa->ifa_dev->dev)
		return NOTIFY_DONE;

	dev = ifa->ifa_dev->dev;
	pnet = net_generic(dev_net(dev), psnat_net_id);
	/* Inbound flows can outlive their policy and the hooks. */
	psnat_eif_flush_ip(dev_net(dev), pnet, ifa->ifa_local);
	if (!READ_ONCE(pnet->hook_registered))
		return NOTIFY_DONE;

	rcu_read_lock();
	pol = psnat_policy_match_dev_rcu(pnet, dev);
	if (pol && (pol->flags & PSNAT_POLICY_F_MASQUERADE)) {
		if (pol->flags & PSNAT_POLICY_F_ECMP)
			flush_ecmp = true;
		if (pol->flags & PSNAT_POLICY_F_EIM_UDP)
			flush_eim = true;
	}
	rcu_read_unlock();

	if (flush_ecmp)
		psnat_ecmp_flush_ip(pnet, ifa->ifa_local);
	if (flush_eim)
		psnat_eim_flush_ip(pnet, ifa->ifa_local);

	return NOTIFY_DONE;
}

static struct notifier_block psnat_inetaddr_notifier = {
	.notifier_call = psnat_inetaddr_event,
};

static int __net_init psnat_net_init(struct net *net)
{
	struct psnat_net *pnet = net_generic(net, psnat_net_id);

	mutex_init(&pnet->lock);
	INIT_LIST_HEAD(&pnet->policies);
#ifdef CONFIG_NETFILTER_INGRESS
	INIT_LIST_HEAD(&pnet->ecmp_dev_hooks);
#endif
	pnet->policy_gen = 1;
	pnet->net = net;
	INIT_WORK(&pnet->unhook_work, psnat_unhook_work);
	INIT_DELAYED_WORK(&pnet->reaper, psnat_claim_reaper);
	pnet->nat_hook.hook = psnat_hook;
	pnet->nat_hook.pf = NFPROTO_IPV4;
	pnet->nat_hook.hooknum = NF_INET_POST_ROUTING;
	pnet->nat_hook.priority = NF_IP_PRI_NAT_SRC - 10;
	pnet->nat_hook.priv = pnet;
	pnet->dnat_hook.hook = psnat_eif_dnat;
	pnet->dnat_hook.pf = NFPROTO_IPV4;
	pnet->dnat_hook.hooknum = NF_INET_PRE_ROUTING;
	/* Give explicit fw4 port forwards precedence. */
	pnet->dnat_hook.priority = NF_IP_PRI_NAT_DST + 2;
	pnet->dnat_hook.priv = pnet;
	pnet->eif_hooks[0].hook = psnat_eif_local_in;
	pnet->eif_hooks[0].pf = NFPROTO_IPV4;
	pnet->eif_hooks[0].hooknum = NF_INET_LOCAL_IN;
	pnet->eif_hooks[0].priority = NF_IP_PRI_FILTER - 1;
	pnet->eif_hooks[0].priv = pnet;
	pnet->eif_hooks[1].hook = psnat_eif_local_out;
	pnet->eif_hooks[1].pf = NFPROTO_IPV4;
	pnet->eif_hooks[1].hooknum = NF_INET_POST_ROUTING;
	pnet->eif_hooks[1].priority = NF_IP_PRI_NAT_SRC + 1;
	pnet->eif_hooks[1].priv = pnet;
	pnet->ecmp_hook.hook = psnat_ecmp_in_hook;
	pnet->ecmp_hook.pf = NFPROTO_IPV4;
	pnet->ecmp_hook.hooknum = NF_INET_PRE_ROUTING;
	pnet->ecmp_hook.priority = NF_IP_PRI_CONNTRACK + 1;
	pnet->ecmp_hook.priv = pnet;
	return 0;
}

static void __net_exit psnat_net_exit(struct net *net)
{
	struct psnat_net *pnet = net_generic(net, psnat_net_id);
	struct psnat_policy *pol, *tmp;
	bool had_hook;

	cancel_work_sync(&pnet->unhook_work);
	mutex_lock(&pnet->lock);
	had_hook = pnet->hook_registered;
	psnat_ecmp_dev_hooks_detach_all_locked(net, pnet);
	if (pnet->ecmp_hook_registered) {
		nf_unregister_net_hook(net, &pnet->ecmp_hook);
		WRITE_ONCE(pnet->ecmp_hook_registered, false);
	}
	if (had_hook) {
		nf_unregister_net_hooks(net, pnet->eif_hooks, ARRAY_SIZE(pnet->eif_hooks));
		nf_nat_ipv4_unregister_fn(net, &pnet->dnat_hook);
		nf_nat_ipv4_unregister_fn(net, &pnet->nat_hook);
		WRITE_ONCE(pnet->hook_registered, false);
	}
	list_for_each_entry_safe(pol, tmp, &pnet->policies, list) {
		list_del_rcu(&pol->list);
		kvfree_rcu(pol, rcu);
	}
	pnet->policy_count = 0;
	mutex_unlock(&pnet->lock);

	synchronize_rcu();
	WRITE_ONCE(pnet->reap_stop, true);
	cancel_delayed_work_sync(&pnet->reaper);
	psnat_claim_table_drain(pnet);
	kvfree(pnet->claims);
	pnet->claims = NULL;
	psnat_eim_table_drain(pnet);
	if (pnet->eim)
		psnat_eif_sweep(pnet->eim, true, 0);
	kvfree(pnet->eim);
	pnet->eim = NULL;
	psnat_ecmp_table_drain(pnet);
	kvfree(pnet->ecmp);
	pnet->ecmp = NULL;
	if (had_hook)
		nf_ct_netns_put(net, NFPROTO_IPV4);
}

static struct pernet_operations psnat_net_ops = {
	.init	= psnat_net_init,
	.exit	= psnat_net_exit,
	.id	= &psnat_net_id,
	.size	= sizeof(struct psnat_net),
};

static int __init psnat_init(void)
{
	int err;

	err = register_pernet_subsys(&psnat_net_ops);
	if (err)
		return err;

	err = nf_nat_masquerade_inet_register_notifiers();
	if (err)
		goto err_pernet;

	err = register_netdevice_notifier(&psnat_netdev_notifier);
	if (err)
		goto err_masq;

	err = register_inetaddr_notifier(&psnat_inetaddr_notifier);
	if (err)
		goto err_netdev;

	err = genl_register_family(&psnat_family);
	if (err)
		goto err_inetaddr;

	return 0;

err_inetaddr:
	unregister_inetaddr_notifier(&psnat_inetaddr_notifier);
err_netdev:
	unregister_netdevice_notifier(&psnat_netdev_notifier);
err_masq:
	nf_nat_masquerade_inet_unregister_notifiers();
err_pernet:
	unregister_pernet_subsys(&psnat_net_ops);
	rcu_barrier();
	return err;
}

static void __exit psnat_exit(void)
{
	genl_unregister_family(&psnat_family);
	unregister_inetaddr_notifier(&psnat_inetaddr_notifier);
	unregister_netdevice_notifier(&psnat_netdev_notifier);
	nf_nat_masquerade_inet_unregister_notifiers();
	unregister_pernet_subsys(&psnat_net_ops);
	rcu_barrier();
}

module_init(psnat_init);
module_exit(psnat_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Policy & ECMP-aware IPv4 source NAT (MAP-E, PPPoE, Masquerade, EIM)");
