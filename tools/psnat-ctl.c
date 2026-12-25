// SPDX-License-Identifier: GPL-2.0-only
/* Zero-dependency Generic Netlink client for the psnat kernel module. */
#define _DEFAULT_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <inttypes.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "psnat_uapi.h"

#define CTL_BUF_CAP 131072U
#define DUMP_RETRIES 5
#define ECMP_DUMP_RETRIES 2
#define MAX_POLICY_ATTRS (PSNAT_ATTR_MAX + 1)

struct nla_buf {
	uint8_t *data;
	size_t cap;
	size_t len;
};

struct nla_view {
	const uint8_t *data;
	size_t len;
	bool present;
};

struct genl_client {
	int fd;
	uint32_t pid;
	uint32_t seq;
	uint8_t *tx;
	uint8_t *rx;
};

struct policy_record {
	bool has_ifname;
	bool has_ingress;
	char ifname[IFNAMSIZ];
	char ingress_ifname[IFNAMSIZ];
	char eif_cgroups[PSNAT_EIF_CGROUPS_LEN];
	uint32_t ifindex;
	uint32_t public_ip;
	uint32_t port_count;
	uint32_t budget;
	uint32_t stride;
	uint32_t flags;
	const uint8_t *bits; /* Single reply, valid until next recv(). */
};

static const struct {
	int attr;
	const char *name;
} stat_defs[] = {
	{ PSNAT_ATTR_STAT_SELECTED, "selected" },
	{ PSNAT_ATTR_STAT_PENDING_HITS, "pending_hits" },
	{ PSNAT_ATTR_STAT_RECHECK_HITS, "recheck_hits" },
	{ PSNAT_ATTR_STAT_EXHAUSTED, "exhausted" },
	{ PSNAT_ATTR_STAT_BUDGET_MISS, "budget_miss" },
	{ PSNAT_ATTR_STAT_CLAIM_OVERFLOW, "claim_overflow" },
	{ PSNAT_ATTR_STAT_CLAIMS_REAPED, "claims_reaped" },
	{ PSNAT_ATTR_STAT_NAT_FAIL, "nat_fail" },
	{ PSNAT_ATTR_STAT_ICMP_MAPPED, "icmp_mapped" },
	{ PSNAT_ATTR_STAT_ACTIVE_CLAIMS, "active_claims" },
	{ PSNAT_ATTR_STAT_EXTENDED, "extended" },
	{ PSNAT_ATTR_STAT_HOOK_REGISTERED, "hook_registered" },
	{ PSNAT_ATTR_STAT_EIM_HITS, "eim_hits" },
	{ PSNAT_ATTR_STAT_EIM_MISSES, "eim_misses" },
	{ PSNAT_ATTR_STAT_EIM_CONFLICTS, "eim_conflicts" },
	{ PSNAT_ATTR_STAT_EIM_ACTIVE, "eim_active" },
	{ PSNAT_ATTR_STAT_EIM_EVICTIONS, "eim_evictions" },
	{ PSNAT_ATTR_STAT_ECMP_HITS, "ecmp_hits" },
	{ PSNAT_ATTR_STAT_ECMP_EXPLORES, "ecmp_explores" },
	{ PSNAT_ATTR_STAT_ECMP_FALLBACKS, "ecmp_fallbacks" },
	{ PSNAT_ATTR_STAT_ECMP_SAMPLES, "ecmp_samples" },
	{ PSNAT_ATTR_STAT_ECMP_TIMEOUTS, "ecmp_timeouts" },
	{ PSNAT_ATTR_STAT_ECMP_DSTS_ACTIVE, "ecmp_dsts_active" },
};

#define STAT_COUNT (sizeof(stat_defs) / sizeof(stat_defs[0]))

static void print_json_string(const char *s)
{
	putchar('"');
	for (; *s; s++) {
		unsigned char c = (unsigned char)*s;

		if (c == '"' || c == '\\') {
			putchar('\\');
			putchar(c);
		} else if (c < 0x20) {
			printf("\\u%04x", c);
		} else {
			putchar(c);
		}
	}
	putchar('"');
}

static int nla_put(struct nla_buf *b, uint16_t type, const void *payload, size_t len)
{
	size_t attr_len = sizeof(struct nlattr) + len;
	size_t aligned = NLA_ALIGN(attr_len);
	struct nlattr nla;

	if (attr_len > 0xffffU || aligned > b->cap - b->len)
		return -1;

	nla.nla_len = (uint16_t)attr_len;
	nla.nla_type = type;
	memcpy(b->data + b->len, &nla, sizeof(nla));
	if (len > 0)
		memcpy(b->data + b->len + sizeof(nla), payload, len);
	if (aligned > attr_len)
		memset(b->data + b->len + attr_len, 0, aligned - attr_len);
	b->len += aligned;
	return 0;
}

static int nla_put_u32(struct nla_buf *b, uint16_t type, uint32_t v)
{
	return nla_put(b, type, &v, sizeof(v));
}

static int nla_put_string(struct nla_buf *b, uint16_t type, const char *s)
{
	return nla_put(b, type, s, strlen(s) + 1);
}

static void nla_parse(const uint8_t *buf, size_t len, struct nla_view *out, size_t max_attr)
{
	size_t pos = 0;

	memset(out, 0, sizeof(*out) * max_attr);
	while (pos + sizeof(struct nlattr) <= len) {
		struct nlattr nla;
		uint16_t type;
		size_t step;

		memcpy(&nla, buf + pos, sizeof(nla));
		if (nla.nla_len < sizeof(struct nlattr) || pos + nla.nla_len > len)
			break;
		type = nla.nla_type & NLA_TYPE_MASK;
		if (type < max_attr) {
			out[type].data = buf + pos + sizeof(struct nlattr);
			out[type].len = nla.nla_len - sizeof(struct nlattr);
			out[type].present = true;
		}
		step = NLA_ALIGN(nla.nla_len);
		if (step == 0 || pos + step > len)
			break;
		pos += step;
	}
}

static uint8_t read_u8(const struct nla_view *v)
{
	return v->data[0];
}

static uint16_t read_u16(const struct nla_view *v)
{
	uint16_t out = 0;

	memcpy(&out, v->data, sizeof(out));
	return out;
}

static uint32_t read_u32(const struct nla_view *v)
{
	uint32_t out = 0;

	memcpy(&out, v->data, sizeof(out));
	return out;
}

static uint64_t read_u64(const struct nla_view *v)
{
	uint64_t out = 0;

	memcpy(&out, v->data, sizeof(out));
	return out;
}

static bool attr_has_len(const struct nla_view *v, size_t len)
{
	return v->present && v->len == len;
}

static void read_str(const struct nla_view *v, char *dst, size_t cap)
{
	size_t n = v->len < cap - 1 ? v->len : cap - 1;

	memcpy(dst, v->data, n);
	dst[n] = '\0';
}

static int genl_open(struct genl_client *c)
{
	struct sockaddr_nl addr;
	socklen_t alen = sizeof(addr);

	memset(c, 0, sizeof(*c));
	c->tx = malloc(CTL_BUF_CAP);
	c->rx = malloc(CTL_BUF_CAP);
	if (!c->tx || !c->rx) {
		fprintf(stderr, "ERROR: out of memory\n");
		free(c->tx);
		free(c->rx);
		return -1;
	}

	c->fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC);
	if (c->fd < 0) {
		fprintf(stderr, "ERROR: netlink socket failed: %s\n", strerror(errno));
		free(c->tx);
		free(c->rx);
		c->tx = c->rx = NULL;
		return -1;
	}

	memset(&addr, 0, sizeof(addr));
	addr.nl_family = AF_NETLINK;
	if (bind(c->fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		fprintf(stderr, "ERROR: netlink bind failed: %s\n", strerror(errno));
		close(c->fd);
		free(c->tx);
		free(c->rx);
		c->fd = -1;
		c->tx = c->rx = NULL;
		return -1;
	}
	if (getsockname(c->fd, (struct sockaddr *)&addr, &alen) == 0)
		c->pid = addr.nl_pid;
	return 0;
}

static void genl_close(struct genl_client *c)
{
	if (c->fd >= 0)
		close(c->fd);
	free(c->tx);
	free(c->rx);
}

/* Returns 0, or a positive errno that fails the request. */
typedef int (*genl_reply_cb)(uint8_t cmd, const struct nla_view *attrs, void *arg);

static int genl_request(struct genl_client *c, uint16_t nl_type, uint16_t flags,
			uint8_t cmd, uint8_t version,
			const uint8_t *attrs_buf, size_t attrs_len,
			genl_reply_cb cb, void *cb_arg, int *nl_errno_out)
{
	struct nlmsghdr nlh;
	struct genlmsghdr gh;
	struct sockaddr_nl dst;
	size_t hdr_len = NLMSG_HDRLEN + GENL_HDRLEN;
	size_t total = hdr_len + attrs_len;
	struct nla_view parsed[MAX_POLICY_ATTRS];
	uint32_t seq = ++c->seq;
	bool done = false;
	bool dump_intr = false;

	if (nl_errno_out)
		*nl_errno_out = 0;

	if (total > CTL_BUF_CAP) {
		fprintf(stderr, "ERROR: netlink request exceeds buffer (%zu bytes)\n", total);
		return -1;
	}

	memset(&nlh, 0, sizeof(nlh));
	nlh.nlmsg_len = (uint32_t)total;
	nlh.nlmsg_type = nl_type;
	nlh.nlmsg_flags = flags;
	nlh.nlmsg_seq = seq;
	nlh.nlmsg_pid = c->pid;

	memset(&gh, 0, sizeof(gh));
	gh.cmd = cmd;
	gh.version = version;

	memset(c->tx, 0, hdr_len);
	memcpy(c->tx, &nlh, sizeof(nlh));
	memcpy(c->tx + NLMSG_HDRLEN, &gh, sizeof(gh));
	if (attrs_len > 0)
		memcpy(c->tx + hdr_len, attrs_buf, attrs_len);

	memset(&dst, 0, sizeof(dst));
	dst.nl_family = AF_NETLINK;
	if (sendto(c->fd, c->tx, total, 0, (struct sockaddr *)&dst, sizeof(dst)) < 0) {
		fprintf(stderr, "ERROR: netlink send failed: %s\n", strerror(errno));
		return -1;
	}

	while (!done) {
		/* MSG_TRUNC makes recv() return the full datagram length. */
		ssize_t n = recv(c->fd, c->rx, CTL_BUF_CAP, MSG_TRUNC);
		size_t pos = 0;

		if (n < 0) {
			if (errno == EINTR)
				continue;
			fprintf(stderr, "ERROR: netlink recv failed: %s\n", strerror(errno));
			return -1;
		}
		if (n == 0) {
			fprintf(stderr, "ERROR: netlink socket returned no data\n");
			return -1;
		}
		/* The rest of a cut datagram is gone; waiting for it would hang. */
		if ((size_t)n > CTL_BUF_CAP) {
			fprintf(stderr, "ERROR: netlink reply truncated (%zd bytes)\n", n);
			return -1;
		}

		while (pos + NLMSG_HDRLEN <= (size_t)n) {
			struct nlmsghdr msg;
			size_t mlen;
			size_t step;

			memcpy(&msg, c->rx + pos, sizeof(msg));
			mlen = msg.nlmsg_len;
			if (mlen < NLMSG_HDRLEN || pos + mlen > (size_t)n) {
				fprintf(stderr, "ERROR: malformed netlink reply\n");
				return -1;
			}
			step = NLMSG_ALIGN(mlen);

			if (msg.nlmsg_seq != seq) {
				if (step == 0 || pos + step > (size_t)n)
					break;
				pos += step;
				continue;
			}

			if (msg.nlmsg_flags & NLM_F_DUMP_INTR)
				dump_intr = true;

			if (msg.nlmsg_type == NLMSG_ERROR) {
				struct nlmsgerr nle;

				if (mlen >= NLMSG_HDRLEN + sizeof(nle)) {
					memcpy(&nle, c->rx + pos + NLMSG_HDRLEN, sizeof(nle));
					if (nle.error < 0) {
						if (nl_errno_out)
							*nl_errno_out = -nle.error;
						return -1;
					}
				}
				done = true;
				break;
			}

			if (msg.nlmsg_type == NLMSG_DONE) {
				int32_t err;

				/* A dump that failed part-way reports its errno here. */
				if (mlen >= NLMSG_HDRLEN + sizeof(err)) {
					memcpy(&err, c->rx + pos + NLMSG_HDRLEN, sizeof(err));
					if (err < 0) {
						if (nl_errno_out)
							*nl_errno_out = -err;
						return -1;
					}
				}
				done = true;
				break;
			}

			if (mlen >= NLMSG_HDRLEN + GENL_HDRLEN && cb) {
				struct genlmsghdr rgh;
				int err;

				memcpy(&rgh, c->rx + pos + NLMSG_HDRLEN, sizeof(rgh));
				nla_parse(c->rx + pos + NLMSG_HDRLEN + GENL_HDRLEN,
					  mlen - NLMSG_HDRLEN - GENL_HDRLEN,
					  parsed, MAX_POLICY_ATTRS);
				err = cb(rgh.cmd, parsed, cb_arg);
				if (err) {
					if (nl_errno_out)
						*nl_errno_out = err;
					return -1;
				}
			}

			if (!(msg.nlmsg_flags & NLM_F_MULTI))
				done = true;

			if (step == 0 || pos + step > (size_t)n)
				break;
			pos += step;
		}
	}

	/* The dump was drained; its contents may skip or repeat entries. */
	if (dump_intr) {
		if (nl_errno_out)
			*nl_errno_out = EAGAIN;
		return -1;
	}
	return 0;
}

struct family_ctx {
	uint16_t id;
	bool found;
};

static int on_get_family(uint8_t cmd, const struct nla_view *attrs, void *arg)
{
	struct family_ctx *ctx = arg;

	(void)cmd;
	if (attr_has_len(&attrs[CTRL_ATTR_FAMILY_ID], sizeof(uint16_t))) {
		ctx->id = read_u16(&attrs[CTRL_ATTR_FAMILY_ID]);
		ctx->found = true;
	}
	return 0;
}

static int resolve_family_id(struct genl_client *c, uint16_t *fid_out)
{
	uint8_t scratch[128];
	struct nla_buf ab = { .data = scratch, .cap = sizeof(scratch), .len = 0 };
	struct family_ctx ctx = { 0 };
	int nl_err = 0;

	if (nla_put_string(&ab, CTRL_ATTR_FAMILY_NAME, PSNAT_GENL_NAME) != 0)
		return 1;

	if (genl_request(c, GENL_ID_CTRL, NLM_F_REQUEST, CTRL_CMD_GETFAMILY, 1,
			 ab.data, ab.len, on_get_family, &ctx, &nl_err) != 0) {
		if (nl_err == ENOENT) {
			fprintf(stderr, "ERROR: Generic Netlink family '%s' not loaded (%s)\n",
				PSNAT_GENL_NAME, strerror(nl_err));
			return 2;
		}
		fprintf(stderr, "ERROR: failed to resolve Generic Netlink family '%s': %s\n",
			PSNAT_GENL_NAME, nl_err ? strerror(nl_err) : "request error");
		return 1;
	}
	if (!ctx.found) {
		fprintf(stderr, "ERROR: Generic Netlink family '%s' not registered\n",
			PSNAT_GENL_NAME);
		return 2;
	}

	*fid_out = ctx.id;
	return 0;
}

static int parse_u16_decimal(const char *s, size_t len, uint16_t *out)
{
	unsigned long acc = 0;
	size_t i;

	if (len == 0 || len > 5)
		return -1;
	for (i = 0; i < len; i++) {
		if (s[i] < '0' || s[i] > '9')
			return -1;
		acc = acc * 10 + (unsigned long)(s[i] - '0');
	}
	if (acc < 1 || acc > 65535)
		return -1;
	*out = (uint16_t)acc;
	return 0;
}

static int mark_port_spec(const char *spec, uint8_t bits[PSNAT_BITMAP_BYTES])
{
	const char *p = spec;

	while (*p) {
		const char *tok_start;
		size_t tok_len;
		const char *sep = NULL;
		size_t i;
		uint16_t lo, hi;

		while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' || *p == ',')
			p++;
		if (!*p)
			break;

		tok_start = p;
		while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n' && *p != ',')
			p++;
		tok_len = (size_t)(p - tok_start);

		for (i = 0; i < tok_len; i++) {
			if (tok_start[i] == '-' || tok_start[i] == ':') {
				sep = tok_start + i;
				break;
			}
		}

		if (sep) {
			size_t left_len = (size_t)(sep - tok_start);
			size_t right_len = tok_len - left_len - 1;

			if (parse_u16_decimal(tok_start, left_len, &lo) != 0 ||
			    parse_u16_decimal(sep + 1, right_len, &hi) != 0 ||
			    lo > hi) {
				fprintf(stderr, "ERROR: invalid port range '%.*s'\n",
					(int)tok_len, tok_start);
				return -1;
			}
		} else {
			if (parse_u16_decimal(tok_start, tok_len, &lo) != 0) {
				fprintf(stderr, "ERROR: invalid port '%.*s'\n",
					(int)tok_len, tok_start);
				return -1;
			}
			hi = lo;
		}

		for (uint32_t port = lo; port <= hi; port++)
			psnat_port_set(bits, port);
	}
	return 0;
}

static int validate_ifname(const char *name)
{
	size_t len;

	if (!name)
		return -1;
	len = strlen(name);
	if (len == 0 || len >= IFNAMSIZ || !strcmp(name, ".") || !strcmp(name, "..") ||
	    strpbrk(name, "/: \t\r\n\v\f")) {
		fprintf(stderr, "ERROR: invalid interface name '%s'\n", name);
		return -1;
	}
	return 0;
}

static int pack_selector(struct nla_buf *ab, const char *iface, const char *ifname,
			 uint32_t *ifindex_out)
{
	if (iface && ifname) {
		fprintf(stderr, "ERROR: specify either --ifname or --iface, not both\n");
		return -1;
	}
	if (!iface && !ifname) {
		fprintf(stderr, "ERROR: missing --ifname or --iface\n");
		return -1;
	}

	if (ifname) {
		if (validate_ifname(ifname) != 0)
			return -1;
		if (nla_put_string(ab, PSNAT_ATTR_IFNAME, ifname) != 0)
			return -1;
		if (ifindex_out)
			*ifindex_out = 0;
		return 0;
	}

	unsigned int idx = if_nametoindex(iface);
	if (idx == 0) {
		fprintf(stderr, "ERROR: unknown interface '%s': %s\n", iface, strerror(errno));
		return -1;
	}
	if (nla_put_u32(ab, PSNAT_ATTR_IFINDEX, (uint32_t)idx) != 0)
		return -1;
	if (ifindex_out)
		*ifindex_out = (uint32_t)idx;
	return 0;
}

struct policy_list {
	struct policy_record *items;
	size_t count;
	size_t cap;
};

static int on_get_policy(uint8_t cmd, const struct nla_view *attrs, void *arg)
{
	struct policy_list *list = arg;
	struct policy_record rec = { 0 };
	bool detail = cmd == PSNAT_CMD_GET_POLICY_DETAIL;

	/* Module and client ship together: a missing field is a bad reply. */
	if (!attr_has_len(&attrs[PSNAT_ATTR_PUBLIC_IP], sizeof(uint32_t)) ||
	    !attr_has_len(&attrs[PSNAT_ATTR_PORT_COUNT], sizeof(uint32_t)) ||
	    !attr_has_len(&attrs[PSNAT_ATTR_BUDGET], sizeof(uint32_t)) ||
	    !attr_has_len(&attrs[PSNAT_ATTR_STRIDE], sizeof(uint32_t)) ||
	    !attr_has_len(&attrs[PSNAT_ATTR_FLAGS], sizeof(uint32_t)) ||
	    (detail && !attr_has_len(&attrs[PSNAT_ATTR_PORT_BITMAP], PSNAT_BITMAP_BYTES)))
		return EBADMSG;

	if (attrs[PSNAT_ATTR_IFNAME].present) {
		rec.has_ifname = true;
		read_str(&attrs[PSNAT_ATTR_IFNAME], rec.ifname, sizeof(rec.ifname));
	} else if (attr_has_len(&attrs[PSNAT_ATTR_IFINDEX], sizeof(uint32_t))) {
		rec.ifindex = read_u32(&attrs[PSNAT_ATTR_IFINDEX]);
		if (!if_indextoname(rec.ifindex, rec.ifname))
			snprintf(rec.ifname, sizeof(rec.ifname), "ifindex:%u", rec.ifindex);
	} else {
		return EBADMSG;
	}

	rec.public_ip = read_u32(&attrs[PSNAT_ATTR_PUBLIC_IP]);
	rec.port_count = read_u32(&attrs[PSNAT_ATTR_PORT_COUNT]);
	rec.budget = read_u32(&attrs[PSNAT_ATTR_BUDGET]);
	rec.stride = read_u32(&attrs[PSNAT_ATTR_STRIDE]);
	rec.flags = read_u32(&attrs[PSNAT_ATTR_FLAGS]);
	if (attrs[PSNAT_ATTR_INGRESS_IFNAME].present) {
		if (attrs[PSNAT_ATTR_INGRESS_IFNAME].len < 2 ||
		    attrs[PSNAT_ATTR_INGRESS_IFNAME].len > IFNAMSIZ ||
		    attrs[PSNAT_ATTR_INGRESS_IFNAME].data[attrs[PSNAT_ATTR_INGRESS_IFNAME].len - 1] != '\0')
			return EBADMSG;
		rec.has_ingress = true;
		read_str(&attrs[PSNAT_ATTR_INGRESS_IFNAME], rec.ingress_ifname,
			 sizeof(rec.ingress_ifname));
	}
	if (attrs[PSNAT_ATTR_EIF_CGROUPS].present) {
		const struct nla_view *v = &attrs[PSNAT_ATTR_EIF_CGROUPS];

		if (v->len < 2 || v->len > sizeof(rec.eif_cgroups) || v->data[v->len - 1] != '\0')
			return EBADMSG;
		read_str(v, rec.eif_cgroups, sizeof(rec.eif_cgroups));
	}
	if (detail)
		rec.bits = attrs[PSNAT_ATTR_PORT_BITMAP].data;

	if (list->count == list->cap) {
		size_t next_cap = list->cap ? list->cap * 2 : 8;
		struct policy_record *tmp = realloc(list->items, next_cap * sizeof(*tmp));

		if (!tmp)
			return ENOMEM;
		list->items = tmp;
		list->cap = next_cap;
	}
	list->items[list->count++] = rec;
	return 0;
}

static void print_ranges(const uint8_t *bits)
{
	bool first = true;

	for (unsigned int p = 1; p <= 65535; p++) {
		if (!psnat_port_test(bits, p))
			continue;
		unsigned int lo = p;

		while (p < 65535 && psnat_port_test(bits, p + 1))
			p++;
		printf("%s%u", first ? "" : ",", lo);
		if (p > lo)
			printf("-%u", p);
		first = false;
	}
}

/* Print the comma-separated cgroup list as a JSON array. */
static void print_eif_cgroups_json(const char *list)
{
	char entry[PSNAT_EIF_CGROUPS_LEN];

	printf(",\"eif_cgroups\":[");
	for (const char *p = list; *p; ) {
		size_t len = strcspn(p, ",");

		snprintf(entry, sizeof(entry), "%.*s", (int)len, p);
		if (p != list)
			putchar(',');
		print_json_string(entry);
		p += len;
		if (*p)
			p++;
	}
	putchar(']');
}

static void print_policy_json(const struct policy_record *rec)
{
	struct in_addr in = { .s_addr = rec->public_ip };
	char ip_buf[INET_ADDRSTRLEN];

	if (!inet_ntop(AF_INET, &in, ip_buf, sizeof(ip_buf)))
		snprintf(ip_buf, sizeof(ip_buf), "0.0.0.0");

	putchar('{');
	if (rec->has_ifname) {
		printf("\"ifname\":");
		print_json_string(rec->ifname);
	} else {
		printf("\"ifindex\":%u,\"iface\":", rec->ifindex);
		print_json_string(rec->ifname);
	}
	printf(",\"public_ip\":");
	print_json_string(ip_buf);
	printf(",\"port_count\":%u,\"budget\":%u,\"stride\":%u,\"eim_udp\":%s,\"ecmp\":%s,\"masquerade\":%s,\"gateway_only\":%s",
	       rec->port_count, rec->budget, rec->stride,
	       (rec->flags & PSNAT_POLICY_F_EIM_UDP) ? "true" : "false",
	       (rec->flags & PSNAT_POLICY_F_ECMP) ? "true" : "false",
	       (rec->flags & PSNAT_POLICY_F_MASQUERADE) ? "true" : "false",
	       (rec->flags & PSNAT_POLICY_F_GATEWAY_ONLY) ? "true" : "false");
	printf(",\"eif_udp\":%s", (rec->flags & PSNAT_POLICY_F_EIF_UDP) ? "true" : "false");
	if (rec->eif_cgroups[0])
		print_eif_cgroups_json(rec->eif_cgroups);
	if (rec->has_ingress) {
		printf(",\"ingress_dev\":");
		print_json_string(rec->ingress_ifname);
	}
	if (rec->bits) {
		printf(",\"port_ranges\":\"");
		print_ranges(rec->bits);
		putchar('"');
	}
	putchar('}');
}

static void print_policy_text(const struct policy_record *rec)
{
	struct in_addr in = { .s_addr = rec->public_ip };
	char ip_buf[INET_ADDRSTRLEN];
	const char *ip_disp;

	if (rec->flags & PSNAT_POLICY_F_MASQUERADE) {
		ip_disp = "masquerade";
	} else {
		if (!inet_ntop(AF_INET, &in, ip_buf, sizeof(ip_buf)))
			snprintf(ip_buf, sizeof(ip_buf), "0.0.0.0");
		ip_disp = ip_buf;
	}

	if (rec->has_ifname) {
		printf("%s (ifname): ip=%s ports=%u budget=%u stride=%u eim=%s ecmp=%s",
		       rec->ifname, ip_disp, rec->port_count, rec->budget, rec->stride,
		       (rec->flags & PSNAT_POLICY_F_EIM_UDP) ? "udp" : "off",
		       (rec->flags & PSNAT_POLICY_F_ECMP) ? "on" : "off");
	} else {
		printf("%s (ifindex=%u): ip=%s ports=%u budget=%u stride=%u eim=%s ecmp=%s",
		       rec->ifname, rec->ifindex, ip_disp,
		       rec->port_count, rec->budget, rec->stride,
		       (rec->flags & PSNAT_POLICY_F_EIM_UDP) ? "udp" : "off",
		       (rec->flags & PSNAT_POLICY_F_ECMP) ? "on" : "off");
	}
	if (rec->flags & PSNAT_POLICY_F_EIF_UDP)
		printf(" eif=udp");
	if (rec->eif_cgroups[0])
		printf(" eif_cgroups=%s", rec->eif_cgroups);
	if (rec->flags & PSNAT_POLICY_F_GATEWAY_ONLY)
		printf(" gateway=only");
	if (rec->has_ingress)
		printf(" ingress=%s", rec->ingress_ifname);
	putchar('\n');
	if (rec->bits) {
		printf("port_ranges=");
		print_ranges(rec->bits);
		putchar('\n');
	}
}

struct stats_ctx {
	uint64_t values[STAT_COUNT];
	bool received;
};

static int on_get_stats(uint8_t cmd, const struct nla_view *attrs, void *arg)
{
	struct stats_ctx *ctx = arg;

	(void)cmd;
	for (size_t i = 0; i < STAT_COUNT; i++) {
		const struct nla_view *v = &attrs[stat_defs[i].attr];

		if (!attr_has_len(v, sizeof(uint64_t)))
			return EBADMSG;
		ctx->values[i] = read_u64(v);
	}
	ctx->received = true;
	return 0;
}

/* Paths such as services/foo, relative to the cgroup v2 root. */
static bool eif_cgroups_valid(const char *s)
{
	size_t len = strlen(s);

	return len > 0 && len < PSNAT_EIF_CGROUPS_LEN &&
	       !strchr("/,", s[0]) && !strchr("/,", s[len - 1]) &&
	       !strstr(s, "//") && !strstr(s, ",,") && !strstr(s, "/,") && !strstr(s, ",/");
}

static int cmd_set(struct genl_client *ctl, uint16_t fid, bool json,
		   const char *iface, const char *ifname, const char *ip_str,
		   const char *ports_spec, const char *reserve_spec,
		   const char *ingress_dev, const char *eif_cgroups,
		   uint32_t budget, uint32_t flags)
{
	uint8_t ports[PSNAT_BITMAP_BYTES] = { 0 };
	uint8_t reserved[PSNAT_BITMAP_BYTES] = { 0 };
	uint8_t ab_buf[PSNAT_BITMAP_BYTES + PSNAT_EIF_CGROUPS_LEN + 256];
	struct nla_buf ab = { .data = ab_buf, .cap = sizeof(ab_buf), .len = 0 };
	struct in_addr addr = { 0 };
	unsigned int count = 0;
	uint32_t ifindex = 0;
	bool is_masq = (flags & PSNAT_POLICY_F_MASQUERADE) != 0;
	bool send_bitmap = true;
	int nl_err = 0;

	if (is_masq) {
		if (ip_str) {
			fprintf(stderr, "ERROR: --masquerade cannot be combined with --ip\n");
			return 1;
		}
	} else {
		if (!ip_str || !ports_spec) {
			fprintf(stderr, "ERROR: set requires --ip and --ports (or --masquerade)\n");
			return 1;
		}
		if (inet_pton(AF_INET, ip_str, &addr) != 1 || addr.s_addr == 0) {
			fprintf(stderr, "ERROR: invalid public IPv4 address '%s'\n", ip_str);
			return 1;
		}
	}

	if (ingress_dev && validate_ifname(ingress_dev) != 0)
		return 1;
	if (eif_cgroups && !eif_cgroups_valid(eif_cgroups)) {
		fprintf(stderr, "ERROR: invalid --eif-cgroups '%s'\n", eif_cgroups);
		return 1;
	}

	if (!ports_spec) {
		if (reserve_spec) {
			for (uint32_t port = PSNAT_DEFAULT_PORT_MIN;
			     port <= PSNAT_DEFAULT_PORT_MAX; port++)
				psnat_port_set(ports, port);
		} else {
			send_bitmap = false;
			count = PSNAT_DEFAULT_PORT_MAX - PSNAT_DEFAULT_PORT_MIN + 1;
		}
	} else {
		if (mark_port_spec(ports_spec, ports) != 0)
			return 1;
	}

	if (send_bitmap) {
		if (reserve_spec && mark_port_spec(reserve_spec, reserved) != 0)
			return 1;
		for (size_t i = 0; i < sizeof(ports); i++) {
			ports[i] &= (uint8_t)~reserved[i];
			for (unsigned int b = ports[i]; b; b &= b - 1)
				count++;
		}
		if (count == 0) {
			fprintf(stderr, "ERROR: no usable ports left after reservations\n");
			return 1;
		}
	}

	if (pack_selector(&ab, iface, ifname, &ifindex) != 0 ||
	    (!is_masq && nla_put(&ab, PSNAT_ATTR_PUBLIC_IP, &addr.s_addr, sizeof(addr.s_addr)) != 0) ||
	    (send_bitmap && nla_put(&ab, PSNAT_ATTR_PORT_BITMAP, ports, sizeof(ports)) != 0) ||
	    (ingress_dev && nla_put_string(&ab, PSNAT_ATTR_INGRESS_IFNAME, ingress_dev) != 0) ||
	    (eif_cgroups && nla_put_string(&ab, PSNAT_ATTR_EIF_CGROUPS, eif_cgroups) != 0) ||
	    (budget > 0 && nla_put_u32(&ab, PSNAT_ATTR_BUDGET, budget) != 0) ||
	    (flags && nla_put_u32(&ab, PSNAT_ATTR_FLAGS, flags) != 0))
		return 1;

	if (genl_request(ctl, fid, NLM_F_REQUEST | NLM_F_ACK, PSNAT_CMD_SET_POLICY,
			 PSNAT_GENL_VERSION, ab.data, ab.len, NULL, NULL, &nl_err) != 0) {
		fprintf(stderr, "ERROR: SET_POLICY failed: %s\n",
			nl_err ? strerror(nl_err) : "netlink error");
		return 1;
	}

	if (json) {
		putchar('{');
		printf("\"ok\":true,");
		if (ifname) {
			printf("\"ifname\":");
			print_json_string(ifname);
		} else {
			printf("\"iface\":");
			print_json_string(iface);
			printf(",\"ifindex\":%u", ifindex);
		}
		printf(",\"public_ip\":");
		print_json_string(is_masq ? "0.0.0.0" : ip_str);
		printf(",\"port_count\":%u,\"eim_udp\":%s,\"ecmp\":%s,\"masquerade\":%s,\"gateway_only\":%s",
		       count,
		       (flags & PSNAT_POLICY_F_EIM_UDP) ? "true" : "false",
		       (flags & PSNAT_POLICY_F_ECMP) ? "true" : "false",
		       is_masq ? "true" : "false",
		       (flags & PSNAT_POLICY_F_GATEWAY_ONLY) ? "true" : "false");
		printf(",\"eif_udp\":%s", (flags & PSNAT_POLICY_F_EIF_UDP) ? "true" : "false");
		if (eif_cgroups)
			print_eif_cgroups_json(eif_cgroups);
		if (ingress_dev) {
			printf(",\"ingress_dev\":");
			print_json_string(ingress_dev);
		}
		printf("}\n");
	} else {
		const char *ip_disp = is_masq ? "masquerade" : ip_str;

		if (ifname)
			printf("set %s (ifname) ip=%s ports=%u", ifname, ip_disp, count);
		else
			printf("set %s (ifindex=%u) ip=%s ports=%u", iface, ifindex, ip_disp, count);
		if (flags & PSNAT_POLICY_F_EIM_UDP)
			printf(" eim=udp");
		if (flags & PSNAT_POLICY_F_EIF_UDP)
			printf(" eif=udp");
		if (eif_cgroups)
			printf(" eif_cgroups=%s", eif_cgroups);
		if (flags & PSNAT_POLICY_F_ECMP)
			printf(" ecmp=on");
		if (flags & PSNAT_POLICY_F_GATEWAY_ONLY)
			printf(" gateway=only");
		if (ingress_dev)
			printf(" ingress=%s", ingress_dev);
		putchar('\n');
	}
	return 0;
}

static int cmd_del(struct genl_client *ctl, uint16_t fid, bool json,
		   const char *iface, const char *ifname)
{
	uint8_t scratch[128];
	struct nla_buf ab = { .data = scratch, .cap = sizeof(scratch), .len = 0 };
	uint32_t ifindex = 0;
	int nl_err = 0;

	if (pack_selector(&ab, iface, ifname, &ifindex) != 0)
		return 1;

	if (genl_request(ctl, fid, NLM_F_REQUEST | NLM_F_ACK, PSNAT_CMD_DEL_POLICY,
			 PSNAT_GENL_VERSION, ab.data, ab.len, NULL, NULL, &nl_err) != 0) {
		fprintf(stderr, "ERROR: DEL_POLICY failed: %s\n",
			nl_err ? strerror(nl_err) : "netlink error");
		return 1;
	}

	if (json) {
		putchar('{');
		printf("\"ok\":true,");
		if (ifname) {
			printf("\"ifname\":");
			print_json_string(ifname);
		} else {
			printf("\"iface\":");
			print_json_string(iface);
			printf(",\"ifindex\":%u", ifindex);
		}
		printf("}\n");
	} else if (ifname) {
		printf("deleted %s (ifname)\n", ifname);
	} else {
		printf("deleted %s (ifindex=%u)\n", iface, ifindex);
	}
	return 0;
}

static int cmd_get(struct genl_client *ctl, uint16_t fid, bool json,
		   const char *iface, const char *ifname, bool show_ports)
{
	uint8_t scratch[128];
	struct nla_buf ab = { .data = scratch, .cap = sizeof(scratch), .len = 0 };
	struct policy_list list = { 0 };
	int nl_err = 0;
	bool single = (iface != NULL || ifname != NULL);
	uint16_t flags = NLM_F_REQUEST;

	if (single) {
		if (pack_selector(&ab, iface, ifname, NULL) != 0)
			return 1;
	} else {
		flags |= NLM_F_DUMP;
	}

	uint8_t cmd = show_ports ? PSNAT_CMD_GET_POLICY_DETAIL : PSNAT_CMD_GET_POLICY;

	for (int attempt = 0;; attempt++) {
		if (genl_request(ctl, fid, flags, cmd,
				 PSNAT_GENL_VERSION, ab.data, ab.len,
				 on_get_policy, &list, &nl_err) == 0)
			break;
		/* Policies changed mid-dump: discard the partial list and retry. */
		if (!single && nl_err == EAGAIN && attempt + 1 < DUMP_RETRIES) {
			free(list.items);
			memset(&list, 0, sizeof(list));
			continue;
		}
		fprintf(stderr, "ERROR: GET_POLICY failed: %s\n",
			nl_err == EAGAIN && !single ?
			"policy list kept changing during dump" :
			nl_err ? strerror(nl_err) : "netlink error");
		free(list.items);
		return 1;
	}

	if (single) {
		if (list.count != 1) {
			fprintf(stderr, "ERROR: GET_POLICY returned %zu policies\n", list.count);
			free(list.items);
			return 1;
		}
		if (json) {
			print_policy_json(&list.items[0]);
			putchar('\n');
		} else {
			print_policy_text(&list.items[0]);
		}
	} else if (json) {
		putchar('[');
		for (size_t i = 0; i < list.count; i++) {
			if (i > 0)
				putchar(',');
			print_policy_json(&list.items[i]);
		}
		printf("]\n");
	} else if (list.count == 0) {
		printf("(no policies)\n");
	} else {
		for (size_t i = 0; i < list.count; i++)
			print_policy_text(&list.items[i]);
	}

	free(list.items);
	return 0;
}

static int cmd_stats(struct genl_client *ctl, uint16_t fid, bool json)
{
	struct stats_ctx ctx = { 0 };
	int nl_err = 0;

	if (genl_request(ctl, fid, NLM_F_REQUEST, PSNAT_CMD_GET_STATS,
			 PSNAT_GENL_VERSION, NULL, 0,
			 on_get_stats, &ctx, &nl_err) != 0 || !ctx.received) {
		fprintf(stderr, "ERROR: GET_STATS failed: %s\n",
			nl_err ? strerror(nl_err) : "netlink error");
		return 1;
	}

	for (size_t i = 0; i < STAT_COUNT; i++) {
		if (json)
			printf("%s\"%s\":%" PRIu64, i ? "," : "{", stat_defs[i].name, ctx.values[i]);
		else
			printf("%s=%" PRIu64 "\n", stat_defs[i].name, ctx.values[i]);
	}
	if (json)
		printf("}\n");
	return 0;
}

struct ecmp_record {
	uint8_t proto;
	uint32_t dst_ip;
	uint32_t public_ip;
	uint16_t dst_port;
	uint32_t baseline_us;
	uint32_t best_us;
	uint16_t best_port;
	uint32_t port_count;
	uint64_t hits;
};

static const char *ecmp_proto_name(uint8_t proto)
{
	if (proto == IPPROTO_TCP)
		return "tcp";
	if (proto == IPPROTO_UDP)
		return "udp";
	return "other";
}

struct ecmp_list {
	struct ecmp_record *items;
	size_t count;
	size_t cap;
};

static int on_dump_ecmp(uint8_t cmd, const struct nla_view *attrs, void *arg)
{
	struct ecmp_list *list = arg;
	struct ecmp_record rec = { 0 };

	(void)cmd;
	if (!attr_has_len(&attrs[PSNAT_ATTR_ECMP_PROTO], sizeof(uint8_t)) ||
	    !attr_has_len(&attrs[PSNAT_ATTR_ECMP_DST_IP], sizeof(uint32_t)) ||
	    !attr_has_len(&attrs[PSNAT_ATTR_ECMP_PUBLIC_IP], sizeof(uint32_t)) ||
	    !attr_has_len(&attrs[PSNAT_ATTR_ECMP_DST_PORT], sizeof(uint16_t)) ||
	    !attr_has_len(&attrs[PSNAT_ATTR_ECMP_BASELINE_US], sizeof(uint32_t)) ||
	    !attr_has_len(&attrs[PSNAT_ATTR_ECMP_BEST_US], sizeof(uint32_t)) ||
	    !attr_has_len(&attrs[PSNAT_ATTR_ECMP_BEST_PORT], sizeof(uint16_t)) ||
	    !attr_has_len(&attrs[PSNAT_ATTR_ECMP_PORT_COUNT], sizeof(uint32_t)) ||
	    !attr_has_len(&attrs[PSNAT_ATTR_ECMP_HITS], sizeof(uint64_t)))
		return EBADMSG;

	rec.proto = read_u8(&attrs[PSNAT_ATTR_ECMP_PROTO]);
	rec.dst_ip = read_u32(&attrs[PSNAT_ATTR_ECMP_DST_IP]);
	rec.public_ip = read_u32(&attrs[PSNAT_ATTR_ECMP_PUBLIC_IP]);
	rec.dst_port = read_u16(&attrs[PSNAT_ATTR_ECMP_DST_PORT]);
	rec.baseline_us = read_u32(&attrs[PSNAT_ATTR_ECMP_BASELINE_US]);
	rec.best_us = read_u32(&attrs[PSNAT_ATTR_ECMP_BEST_US]);
	rec.best_port = read_u16(&attrs[PSNAT_ATTR_ECMP_BEST_PORT]);
	rec.port_count = read_u32(&attrs[PSNAT_ATTR_ECMP_PORT_COUNT]);
	rec.hits = read_u64(&attrs[PSNAT_ATTR_ECMP_HITS]);

	if (list->count == list->cap) {
		size_t next_cap = list->cap ? list->cap * 2 : 16;
		struct ecmp_record *tmp = realloc(list->items, next_cap * sizeof(*tmp));

		if (!tmp)
			return ENOMEM;
		list->items = tmp;
		list->cap = next_cap;
	}
	list->items[list->count++] = rec;
	return 0;
}

static int cmp_ecmp_record(const void *a, const void *b)
{
	const struct ecmp_record *ra = a;
	const struct ecmp_record *rb = b;

	if (rb->hits != ra->hits)
		return rb->hits > ra->hits ? 1 : -1;
	if (rb->port_count != ra->port_count)
		return rb->port_count > ra->port_count ? 1 : -1;
	if (ra->best_us != rb->best_us)
		return ra->best_us < rb->best_us ? -1 : 1;
	return 0;
}

static int cmp_ecmp_key(const void *a, const void *b)
{
	const struct ecmp_record *ra = a;
	const struct ecmp_record *rb = b;

	if (ra->dst_ip != rb->dst_ip)
		return ra->dst_ip < rb->dst_ip ? -1 : 1;
	if (ra->public_ip != rb->public_ip)
		return ra->public_ip < rb->public_ip ? -1 : 1;
	if (ra->dst_port != rb->dst_port)
		return ra->dst_port < rb->dst_port ? -1 : 1;
	return (int)ra->proto - (int)rb->proto;
}

static int cmd_ecmp(struct genl_client *ctl, uint16_t fid, bool json, uint32_t limit)
{
	struct ecmp_list list = { 0 };
	int nl_err = 0;

	for (int attempt = 0;; attempt++) {
		if (genl_request(ctl, fid, NLM_F_REQUEST | NLM_F_DUMP, PSNAT_CMD_DUMP_ECMP,
				 PSNAT_GENL_VERSION, NULL, 0,
				 on_dump_ecmp, &list, &nl_err) == 0)
			break;
		if (nl_err == EAGAIN && attempt + 1 < ECMP_DUMP_RETRIES) {
			free(list.items);
			memset(&list, 0, sizeof(list));
			continue;
		}
		if (nl_err == EAGAIN) {
			/* A large table hardly ever stands still. These are only
			 * statistics, so take the last list without its repetitions.
			 */
			size_t kept = 0;

			fprintf(stderr, "WARNING: ECMP table kept changing during dump, "
				"some destinations may be missing\n");
			if (list.count)
				qsort(list.items, list.count, sizeof(*list.items), cmp_ecmp_key);
			for (size_t i = 0; i < list.count; i++) {
				if (!kept || cmp_ecmp_key(&list.items[kept - 1], &list.items[i]))
					list.items[kept++] = list.items[i];
			}
			list.count = kept;
			break;
		}
		fprintf(stderr, "ERROR: DUMP_ECMP failed: %s\n",
			nl_err ? strerror(nl_err) : "netlink error");
		free(list.items);
		return 1;
	}

	size_t out_count = list.count;

	if (limit > 0 && list.count > limit) {
		qsort(list.items, list.count, sizeof(*list.items), cmp_ecmp_record);
		out_count = limit;
	}

	if (json) {
		putchar('[');
		for (size_t i = 0; i < out_count; i++) {
			struct ecmp_record *r = &list.items[i];
			struct in_addr in = { .s_addr = r->dst_ip };
			struct in_addr pin = { .s_addr = r->public_ip };
			char ip_buf[INET_ADDRSTRLEN];
			char pub_buf[INET_ADDRSTRLEN];

			if (!inet_ntop(AF_INET, &in, ip_buf, sizeof(ip_buf)))
				snprintf(ip_buf, sizeof(ip_buf), "0.0.0.0");
			if (!inet_ntop(AF_INET, &pin, pub_buf, sizeof(pub_buf)))
				snprintf(pub_buf, sizeof(pub_buf), "0.0.0.0");
			if (i > 0)
				putchar(',');
			printf("{\"proto\":\"%s\",\"dst_ip\":", ecmp_proto_name(r->proto));
			print_json_string(ip_buf);
			printf(",\"dst_port\":%u,\"public_ip\":", r->dst_port);
			print_json_string(pub_buf);
			printf(",\"baseline_us\":%u,\"best_us\":%u,"
			       "\"best_port\":%u,\"port_count\":%u,\"hits\":%" PRIu64 "}",
			       r->baseline_us, r->best_us,
			       r->best_port, r->port_count, r->hits);
		}
		printf("]\n");
	} else if (out_count == 0) {
		printf("(no tracked ECMP targets)\n");
	} else {
		for (size_t i = 0; i < out_count; i++) {
			struct ecmp_record *r = &list.items[i];
			struct in_addr in = { .s_addr = r->dst_ip };
			struct in_addr pin = { .s_addr = r->public_ip };
			char ip_buf[INET_ADDRSTRLEN];
			char pub_buf[INET_ADDRSTRLEN];

			if (!inet_ntop(AF_INET, &in, ip_buf, sizeof(ip_buf)))
				snprintf(ip_buf, sizeof(ip_buf), "0.0.0.0");
			if (!inet_ntop(AF_INET, &pin, pub_buf, sizeof(pub_buf)))
				snprintf(pub_buf, sizeof(pub_buf), "0.0.0.0");
			if (r->best_port)
				printf("%s %s:%u src=%s baseline=%.1fms best=%.1fms best_port=%u ports=%u hits=%" PRIu64 "\n",
				       ecmp_proto_name(r->proto), ip_buf, r->dst_port, pub_buf,
				       r->baseline_us / 1000.0, r->best_us / 1000.0,
				       r->best_port, r->port_count, r->hits);
			else
				printf("%s %s:%u src=%s baseline=%.1fms best=- best_port=0 ports=%u hits=%" PRIu64 "\n",
				       ecmp_proto_name(r->proto), ip_buf, r->dst_port, pub_buf,
				       r->baseline_us / 1000.0, r->port_count, r->hits);
		}
	}

	free(list.items);
	return 0;
}

static void usage(FILE *fp)
{
	fprintf(fp,
		"Usage:\n"
		"  psnat-ctl [--json] set (--ifname NAME | --iface NAME) (--ip IP --ports RANGES | --masquerade [--ports RANGES]) [--reserve RANGES] [--budget N] [--ingress-dev NAME] [--eim [--eif [--eif-cgroups PATH,...]]] [--ecmp] [--gateway-only]\n"
		"  psnat-ctl [--json] del (--ifname NAME | --iface NAME)\n"
		"  psnat-ctl [--json] get [--ifname NAME | --iface NAME] [--show-ports]\n"
		"  psnat-ctl [--json] stats\n"
		"  psnat-ctl [--json] ecmp [--limit N]\n");
}

static const char *next_arg(int argc, char **argv, int *i, const char *opt)
{
	if (*i + 1 >= argc) {
		fprintf(stderr, "ERROR: %s requires an argument\n", opt);
		return NULL;
	}
	(*i)++;
	return argv[*i];
}

int main(int argc, char **argv)
{
	bool json = false, show_ports = false, eim = false, eif = false, ecmp = false;
	bool masquerade = false, gateway_only = false;
	const char *cmd = NULL;
	const char *iface = NULL;
	const char *ifname = NULL;
	const char *ip = NULL;
	const char *ports = NULL;
	const char *reserve = NULL;
	const char *ingress_dev = NULL;
	const char *eif_cgroups = NULL;
	uint32_t budget = 0, limit = 0;
	int i = 1;

	while (i < argc) {
		if (strcmp(argv[i], "--json") == 0) {
			json = true;
			i++;
		} else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
			usage(stdout);
			return 0;
		} else if (!cmd) {
			cmd = argv[i++];
			break;
		}
	}

	if (!cmd) {
		usage(stderr);
		return 1;
	}

	for (; i < argc; i++) {
		const char *a = argv[i];

		if (strcmp(a, "--json") == 0) {
			json = true;
		} else if (strcmp(a, "--show-ports") == 0) {
			show_ports = true;
		} else if (strcmp(a, "--eim") == 0) {
			eim = true;
		} else if (strcmp(a, "--eif") == 0) {
			eif = true;
		} else if (strcmp(a, "--ecmp") == 0) {
			ecmp = true;
		} else if (strcmp(a, "--masquerade") == 0) {
			masquerade = true;
		} else if (strcmp(a, "--gateway-only") == 0) {
			gateway_only = true;
		} else if (strcmp(a, "--iface") == 0) {
			iface = next_arg(argc, argv, &i, a);
			if (!iface)
				return 1;
		} else if (strcmp(a, "--ifname") == 0) {
			ifname = next_arg(argc, argv, &i, a);
			if (!ifname)
				return 1;
		} else if (strcmp(a, "--ip") == 0) {
			ip = next_arg(argc, argv, &i, a);
			if (!ip)
				return 1;
		} else if (strcmp(a, "--ports") == 0) {
			ports = next_arg(argc, argv, &i, a);
			if (!ports)
				return 1;
		} else if (strcmp(a, "--reserve") == 0) {
			reserve = next_arg(argc, argv, &i, a);
			if (!reserve)
				return 1;
		} else if (strcmp(a, "--ingress-dev") == 0) {
			ingress_dev = next_arg(argc, argv, &i, a);
			if (!ingress_dev)
				return 1;
		} else if (strcmp(a, "--eif-cgroups") == 0) {
			eif_cgroups = next_arg(argc, argv, &i, a);
			if (!eif_cgroups)
				return 1;
		} else if (strcmp(a, "--budget") == 0) {
			const char *val = next_arg(argc, argv, &i, a);
			char *end = NULL;
			unsigned long parsed;

			if (!val)
				return 1;
			errno = 0;
			parsed = strtoul(val, &end, 10);
			if (errno || !*val || strspn(val, "0123456789") != strlen(val) ||
			    *end || parsed > UINT32_MAX) {
				fprintf(stderr, "ERROR: invalid --budget '%s'\n", val);
				return 1;
			}
			budget = (uint32_t)parsed;
		} else if (strcmp(a, "--limit") == 0) {
			const char *val = next_arg(argc, argv, &i, a);
			char *end = NULL;
			unsigned long parsed;

			if (!val)
				return 1;
			errno = 0;
			parsed = strtoul(val, &end, 10);
			if (errno || !*val || strspn(val, "0123456789") != strlen(val) ||
			    *end || parsed > UINT32_MAX) {
				fprintf(stderr, "ERROR: invalid --limit '%s'\n", val);
				return 1;
			}
			limit = (uint32_t)parsed;
		} else if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
			usage(stdout);
			return 0;
		} else {
			fprintf(stderr, "ERROR: unknown argument '%s'\n", a);
			return 1;
		}
	}

	if (show_ports && (strcmp(cmd, "get") != 0 || (!iface && !ifname))) {
		fprintf(stderr, "ERROR: --show-ports requires get with a single selector\n");
		return 1;
	}
	if (limit > 0 && strcmp(cmd, "ecmp") != 0) {
		fprintf(stderr, "ERROR: --limit is only valid with ecmp\n");
		return 1;
	}
	if (eif && !eim) {
		fprintf(stderr, "--eif requires --eim\n");
		return 1;
	}
	if (eif_cgroups && !eif) {
		fprintf(stderr, "ERROR: --eif-cgroups requires --eif\n");
		return 1;
	}
	if ((eim || eif || ecmp || masquerade || gateway_only || ingress_dev ||
	     ip || ports || reserve || budget > 0) &&
	    strcmp(cmd, "set") != 0) {
		fprintf(stderr, "ERROR: policy options are only valid with set\n");
		return 1;
	}
	if (ingress_dev && !ecmp) {
		fprintf(stderr, "ERROR: --ingress-dev requires --ecmp\n");
		return 1;
	}

	struct genl_client ctl;
	uint16_t fid = 0;
	int rc;

	if (genl_open(&ctl) != 0)
		return 1;

	rc = resolve_family_id(&ctl, &fid);
	if (rc != 0) {
		genl_close(&ctl);
		return rc;
	}

	if (strcmp(cmd, "set") == 0) {
		uint32_t flags = (eim ? PSNAT_POLICY_F_EIM_UDP : 0) |
				 (eif ? PSNAT_POLICY_F_EIF_UDP : 0) |
				 (ecmp ? PSNAT_POLICY_F_ECMP : 0) |
				 (masquerade ? PSNAT_POLICY_F_MASQUERADE : 0) |
				 (gateway_only ? PSNAT_POLICY_F_GATEWAY_ONLY : 0);

		rc = cmd_set(&ctl, fid, json, iface, ifname, ip, ports, reserve,
			     ingress_dev, eif_cgroups, budget, flags);
	} else if (strcmp(cmd, "del") == 0)
		rc = cmd_del(&ctl, fid, json, iface, ifname);
	else if (strcmp(cmd, "get") == 0)
		rc = cmd_get(&ctl, fid, json, iface, ifname, show_ports);
	else if (strcmp(cmd, "stats") == 0)
		rc = cmd_stats(&ctl, fid, json);
	else if (strcmp(cmd, "ecmp") == 0)
		rc = cmd_ecmp(&ctl, fid, json, limit);
	else {
		fprintf(stderr, "ERROR: unknown command '%s'\n", cmd);
		usage(stderr);
		rc = 1;
	}

	genl_close(&ctl);
	return rc;
}
