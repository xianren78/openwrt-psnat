/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef PSNAT_UAPI_H
#define PSNAT_UAPI_H

#define PSNAT_GENL_NAME "psnat"
#define PSNAT_GENL_VERSION 1

#define PSNAT_FAST_PROBES 64
#define PSNAT_DEFAULT_BUDGET 1024
#define PSNAT_HYBRID_NEAR 16
#define PSNAT_BITMAP_BYTES 8192
#define PSNAT_DEFAULT_PORT_MIN 1024u
#define PSNAT_DEFAULT_PORT_MAX 65535u
#define PSNAT_EIF_CGROUPS_LEN 256
#define PSNAT_POLICY_F_EIM_UDP		(1u << 0)
#define PSNAT_POLICY_F_ECMP		(1u << 1)
#define PSNAT_POLICY_F_MASQUERADE	(1u << 2)
#define PSNAT_POLICY_F_GATEWAY_ONLY	(1u << 3)
#define PSNAT_POLICY_F_EIF_UDP		(1u << 4)
#define PSNAT_POLICY_FLAGS_MASK		(PSNAT_POLICY_F_EIM_UDP | \
					 PSNAT_POLICY_F_ECMP | \
					 PSNAT_POLICY_F_MASQUERADE | \
					 PSNAT_POLICY_F_GATEWAY_ONLY | \
					 PSNAT_POLICY_F_EIF_UDP)

/* Byte-oriented wire format; independent of word size and endianness. */
static inline void psnat_port_set(unsigned char *bits, unsigned int port)
{
	bits[port >> 3] |= 1u << (port & 7);
}

static inline int psnat_port_test(const unsigned char *bits, unsigned int port)
{
	return !!(bits[port >> 3] & (1u << (port & 7)));
}

enum psnat_cmd {
	PSNAT_CMD_UNSPEC,
	PSNAT_CMD_SET_POLICY,
	PSNAT_CMD_DEL_POLICY,
	PSNAT_CMD_GET_POLICY,
	PSNAT_CMD_GET_POLICY_DETAIL,
	PSNAT_CMD_GET_STATS,
	PSNAT_CMD_DUMP_ECMP,
	__PSNAT_CMD_MAX,
};

#define PSNAT_CMD_MAX (__PSNAT_CMD_MAX - 1)

enum psnat_attr {
	PSNAT_ATTR_UNSPEC,
	PSNAT_ATTR_PAD,
	/* Policy selector: exactly one of these. */
	PSNAT_ATTR_IFINDEX,		/* u32: netdevice ifindex */
	PSNAT_ATTR_IFNAME,		/* nul-terminated string: netdevice name */
	/* Policy. */
	PSNAT_ATTR_PUBLIC_IP,		/* u32 (__be32): public IPv4 address */
	PSNAT_ATTR_PORT_BITMAP,		/* 8192 bytes; bit 0 must be clear */
	PSNAT_ATTR_BUDGET,		/* u32: max candidate probes per flow */
	PSNAT_ATTR_FLAGS,		/* u32: policy feature bitmask (PSNAT_POLICY_F_*) */
	PSNAT_ATTR_PORT_COUNT,		/* u32, reply: number of active ports */
	PSNAT_ATTR_STRIDE,		/* u32, reply: coprime dispersed stride */
	/* Statistics (u64, reply). */
	PSNAT_ATTR_STAT_SELECTED,	/* successful NAT mappings */
	PSNAT_ATTR_STAT_PENDING_HITS,	/* skipped pending claims */
	PSNAT_ATTR_STAT_RECHECK_HITS,	/* skipped post-claim races */
	PSNAT_ATTR_STAT_EXHAUSTED,	/* full port set exhausted */
	PSNAT_ATTR_STAT_BUDGET_MISS,	/* probe budget exhausted */
	PSNAT_ATTR_STAT_CLAIM_OVERFLOW,	/* candidate skipped: bucket full */
	PSNAT_ATTR_STAT_CLAIMS_REAPED,	/* background/stale reaps */
	PSNAT_ATTR_STAT_NAT_FAIL,	/* nf_nat_setup_info failures */
	PSNAT_ATTR_STAT_ICMP_MAPPED,	/* mapped ICMP packets */
	PSNAT_ATTR_STAT_ACTIVE_CLAIMS,	/* live entries in claim table */
	PSNAT_ATTR_STAT_EXTENDED,	/* searches continued after fast probes */
	PSNAT_ATTR_STAT_HOOK_REGISTERED,	/* NAT hook currently registered */
	PSNAT_ATTR_STAT_EIM_HITS,	/* UDP flows mapped via cached EIM port */
	PSNAT_ATTR_STAT_EIM_MISSES,	/* UDP flows without a reusable EIM port */
	PSNAT_ATTR_STAT_EIM_CONFLICTS,	/* cached EIM port busy for this 5-tuple */
	PSNAT_ATTR_STAT_EIM_ACTIVE,	/* live entries in EIM table */
	PSNAT_ATTR_STAT_EIM_EVICTIONS,	/* EIM bindings replaced in a full table */
	PSNAT_ATTR_STAT_ECMP_HITS,	/* flows mapped via preferred ECMP port */
	PSNAT_ATTR_STAT_ECMP_EXPLORES,	/* tracked flows exploring random port */
	PSNAT_ATTR_STAT_ECMP_FALLBACKS,	/* preferred ECMP ports busy/reserved */
	PSNAT_ATTR_STAT_ECMP_SAMPLES,	/* valid RTT samples recorded */
	PSNAT_ATTR_STAT_ECMP_TIMEOUTS,	/* in-flight probes timed out */
	PSNAT_ATTR_STAT_ECMP_DSTS_ACTIVE,/* live tracked ECMP destinations */
	/* ECMP table dump (reply). */
	PSNAT_ATTR_ECMP_PROTO,		/* u8: IPPROTO_TCP or IPPROTO_UDP */
	PSNAT_ATTR_ECMP_DST_IP,		/* u32 (__be32): remote IPv4 address */
	PSNAT_ATTR_ECMP_DST_PORT,	/* u16: remote port (host order) */
	PSNAT_ATTR_ECMP_BASELINE_US,	/* u32: explore EWMA RTT (~us) */
	PSNAT_ATTR_ECMP_BEST_US,		/* u32: best fresh port score (~us) */
	PSNAT_ATTR_ECMP_BEST_PORT,	/* u16: best fresh SNAT port (host order) */
	PSNAT_ATTR_ECMP_PORT_COUNT,	/* u32: fresh ports tracked for target */
	PSNAT_ATTR_ECMP_HITS,		/* u64: ECMP hits for this target */
	/* Optional ingress netdev for PPPoE/offload ECMP measurement (request & reply). */
	PSNAT_ATTR_INGRESS_IFNAME,	/* nul-terminated string: ingress netdevice name */
	PSNAT_ATTR_ECMP_PUBLIC_IP,	/* u32 (__be32), reply: egress IPv4 for target */
	/* Router services that EIF also covers (request & reply): cgroup v2 paths
	 * separated by commas, relative to the root (for example services/foo).
	 */
	PSNAT_ATTR_EIF_CGROUPS,		/* nul-terminated string */
	__PSNAT_ATTR_MAX,
};

#define PSNAT_ATTR_MAX (__PSNAT_ATTR_MAX - 1)

#endif
