// SPDX-License-Identifier: GPL-2.0-only
/*
 * Policy dump handling in the C psnat-ctl, driven by scripted Netlink
 * replies: NLMSG_DONE errors, NLM_F_DUMP_INTR retry and retry exhaustion.
 */
#define _DEFAULT_SOURCE

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <net/if.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

static ssize_t mock_sendto(int fd, const void *buf, size_t len, int flags,
			   const struct sockaddr *addr, socklen_t alen);
static ssize_t mock_recv(int fd, void *buf, size_t len, int flags);

/* features.h redefined it as 1; the client defines it empty. */
#undef _DEFAULT_SOURCE
#define sendto mock_sendto
#define recv mock_recv
#define main ctl_main
#include "../tools/psnat-ctl.c"
#undef main
#undef recv
#undef sendto

enum scenario {
	CLEAN, CLEAN_EIM, CLEAN_ECMP, CLEAN_MASQ_GW, NO_FLAGS, SHORT_BUDGET, DONE_EIO, INTR_ONCE, INTR_ALWAYS,
	TRUNCATED, MALFORMED, ECMP_INTR_ALWAYS,
};

static enum scenario scenario;
static uint32_t last_seq;
static int sends;
static int recvs;

static ssize_t mock_sendto(int fd, const void *buf, size_t len, int flags,
			   const struct sockaddr *addr, socklen_t alen)
{
	struct nlmsghdr h;

	(void)fd;
	(void)flags;
	(void)addr;
	(void)alen;
	memcpy(&h, buf, sizeof(h));
	assert(h.nlmsg_flags & NLM_F_DUMP);
	last_seq = h.nlmsg_seq;
	sends++;
	return (ssize_t)len;
}

static size_t put_msg(uint8_t *out, uint16_t type, uint16_t flags,
		      const void *payload, size_t plen)
{
	struct nlmsghdr h = {
		.nlmsg_len = (uint32_t)(NLMSG_HDRLEN + plen),
		.nlmsg_type = type,
		.nlmsg_flags = flags,
		.nlmsg_seq = last_seq,
	};

	memset(out, 0, NLMSG_ALIGN(h.nlmsg_len));
	memcpy(out, &h, sizeof(h));
	memcpy(out + NLMSG_HDRLEN, payload, plen);
	return NLMSG_ALIGN(h.nlmsg_len);
}

/* Three destinations, the last of them twice, in a dump that was interrupted. */
static ssize_t put_ecmp_dump(uint8_t *out)
{
	static const uint16_t ports[] = { 443, 80, 8443, 8443 };
	int32_t done_err = 0;
	size_t n = 0;

	for (size_t i = 0; i < sizeof(ports) / sizeof(ports[0]); i++) {
		uint8_t msg[256], proto = IPPROTO_TCP;
		struct nla_buf ab = { .data = msg + GENL_HDRLEN, .cap = sizeof(msg) - GENL_HDRLEN };
		struct genlmsghdr gh = { .cmd = PSNAT_CMD_DUMP_ECMP, .version = PSNAT_GENL_VERSION };
		uint16_t best_port = 7000;
		uint64_t hits = i;

		memcpy(msg, &gh, sizeof(gh));
		assert(nla_put(&ab, PSNAT_ATTR_ECMP_PROTO, &proto, sizeof(proto)) == 0);
		assert(nla_put_u32(&ab, PSNAT_ATTR_ECMP_DST_IP, htonl(0xc6336401)) == 0);
		assert(nla_put_u32(&ab, PSNAT_ATTR_ECMP_PUBLIC_IP, htonl(0xc0000201)) == 0);
		assert(nla_put(&ab, PSNAT_ATTR_ECMP_DST_PORT, &ports[i], sizeof(ports[i])) == 0);
		assert(nla_put_u32(&ab, PSNAT_ATTR_ECMP_BASELINE_US, 90000) == 0);
		assert(nla_put_u32(&ab, PSNAT_ATTR_ECMP_BEST_US, 60000) == 0);
		assert(nla_put(&ab, PSNAT_ATTR_ECMP_BEST_PORT, &best_port, sizeof(best_port)) == 0);
		assert(nla_put_u32(&ab, PSNAT_ATTR_ECMP_PORT_COUNT, 8) == 0);
		assert(nla_put(&ab, PSNAT_ATTR_ECMP_HITS, &hits, sizeof(hits)) == 0);
		n += put_msg(out + n, 0x20, NLM_F_MULTI | NLM_F_DUMP_INTR, msg, GENL_HDRLEN + ab.len);
	}
	n += put_msg(out + n, NLMSG_DONE, NLM_F_MULTI | NLM_F_DUMP_INTR, &done_err, sizeof(done_err));
	return (ssize_t)n;
}

/* One whole dump per recv: a "wan" policy, then NLMSG_DONE. */
static ssize_t mock_recv(int fd, void *buf, size_t len, int flags)
{
	uint8_t pol[256];
	struct nla_buf ab = { .data = pol + GENL_HDRLEN, .cap = sizeof(pol) - GENL_HDRLEN };
	struct genlmsghdr gh = { .cmd = PSNAT_CMD_GET_POLICY, .version = PSNAT_GENL_VERSION };
	uint16_t intr = 0;
	int32_t done_err = 0;
	size_t n = 0;

	(void)fd;
	assert(len >= 512);
	assert(flags & MSG_TRUNC);
	/* A client that keeps reading after a bad datagram would spin here. */
	assert(++recvs < 16);
	/* With MSG_TRUNC the kernel reports the length of the whole datagram. */
	if (scenario == TRUNCATED)
		return (ssize_t)len + 1;
	if (scenario == ECMP_INTR_ALWAYS)
		return put_ecmp_dump(buf);
	if (scenario == INTR_ALWAYS || (scenario == INTR_ONCE && sends == 1))
		intr = NLM_F_DUMP_INTR;
	if (scenario == DONE_EIO)
		done_err = -EIO;

	memcpy(pol, &gh, sizeof(gh));
	assert(nla_put_string(&ab, PSNAT_ATTR_IFNAME, "wan") == 0);
	assert(nla_put_u32(&ab, PSNAT_ATTR_PUBLIC_IP, htonl(0xc0000201)) == 0);
	assert(nla_put_u32(&ab, PSNAT_ATTR_PORT_COUNT, 2) == 0);
	if (scenario == SHORT_BUDGET) {
		uint16_t budget = 2;

		assert(nla_put(&ab, PSNAT_ATTR_BUDGET, &budget, sizeof(budget)) == 0);
	} else {
		assert(nla_put_u32(&ab, PSNAT_ATTR_BUDGET, 2) == 0);
	}
	assert(nla_put_u32(&ab, PSNAT_ATTR_STRIDE, 1) == 0);
	if (scenario != NO_FLAGS) {
		uint32_t f = scenario == CLEAN_EIM ? PSNAT_POLICY_F_EIM_UDP :
			     scenario == CLEAN_ECMP ? (PSNAT_POLICY_F_EIM_UDP | PSNAT_POLICY_F_ECMP) :
			     scenario == CLEAN_MASQ_GW ? (PSNAT_POLICY_F_ECMP | PSNAT_POLICY_F_MASQUERADE | PSNAT_POLICY_F_GATEWAY_ONLY) : 0;

		assert(nla_put_u32(&ab, PSNAT_ATTR_FLAGS, f) == 0);
	}
	if (scenario == CLEAN_MASQ_GW) {
		assert(nla_put_string(&ab, PSNAT_ATTR_INGRESS_IFNAME, "eth0") == 0);
		assert(nla_put_string(&ab, PSNAT_ATTR_EIF_CGROUPS, "services/a,services/b") == 0);
	}

	n += put_msg((uint8_t *)buf + n, 0x20, NLM_F_MULTI | intr, pol, GENL_HDRLEN + ab.len);
	n += put_msg((uint8_t *)buf + n, NLMSG_DONE, NLM_F_MULTI | intr,
		     &done_err, sizeof(done_err));
	if (scenario == MALFORMED) {
		struct nlmsghdr h;

		/* The first message claims more bytes than the datagram holds. */
		memcpy(&h, buf, sizeof(h));
		h.nlmsg_len = (uint32_t)n + 64;
		memcpy(buf, &h, sizeof(h));
	}
	return (ssize_t)n;
}

/* Run `get` (dump, JSON); return its exit code and how many policies it printed. */
static int run_get(enum scenario s, int *printed, bool *saw_eim_true, bool *saw_eim_false,
		   bool *saw_ecmp_true, bool *saw_ecmp_false, char *text_out, size_t text_cap)
{
	struct genl_client c = { .fd = -1, .pid = 1 };
	FILE *out = tmpfile();
	int saved_out = dup(STDOUT_FILENO);
	int saved_err = dup(STDERR_FILENO);
	int devnull = open("/dev/null", O_WRONLY);
	char text[4096] = { 0 };
	const char *p;
	int rc;

	assert(out && saved_out >= 0 && saved_err >= 0 && devnull >= 0);
	c.tx = malloc(CTL_BUF_CAP);
	c.rx = malloc(CTL_BUF_CAP);
	assert(c.tx && c.rx);
	scenario = s;
	sends = 0;
	recvs = 0;

	fflush(stdout);
	dup2(fileno(out), STDOUT_FILENO);
	dup2(devnull, STDERR_FILENO);
	rc = s == ECMP_INTR_ALWAYS ? cmd_ecmp(&c, 0x20, true, 0) :
	     cmd_get(&c, 0x20, true, NULL, NULL, false);
	fflush(stdout);
	dup2(saved_out, STDOUT_FILENO);
	dup2(saved_err, STDERR_FILENO);

	rewind(out);
	assert(fread(text, 1, sizeof(text) - 1, out) < sizeof(text) - 1);
	if (text_out && text_cap > 0)
		snprintf(text_out, text_cap, "%s", text);
	*printed = 0;
	for (p = text; (p = strstr(p, "\"ifname\":\"wan\"")); p++)
		(*printed)++;
	if (saw_eim_true)
		*saw_eim_true = strstr(text, "\"eim_udp\":true") != NULL;
	if (saw_eim_false)
		*saw_eim_false = strstr(text, "\"eim_udp\":false") != NULL;
	if (saw_ecmp_true)
		*saw_ecmp_true = strstr(text, "\"ecmp\":true") != NULL;
	if (saw_ecmp_false)
		*saw_ecmp_false = strstr(text, "\"ecmp\":false") != NULL;

	fclose(out);
	close(devnull);
	close(saved_out);
	close(saved_err);
	free(c.tx);
	free(c.rx);
	return rc;
}

int main(void)
{
	static const char *const bad[] = { "", "/a", "a/", "a//b", ",a", "a,", "a,,b", "a/,b", "a,/b" };
	int printed;
	bool eim_true = false, eim_false = false, ecmp_true = false, ecmp_false = false;
	char buf[4096];

	for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
		assert(!eif_cgroups_valid(bad[i]));
	assert(eif_cgroups_valid("services/a") && eif_cgroups_valid("a,services/b/c"));
	puts("PASS: --eif-cgroups rejects empty path components");

	assert(run_get(CLEAN, &printed, &eim_true, &eim_false, &ecmp_true, &ecmp_false, NULL, 0) == 0 &&
	       sends == 1 && printed == 1 && !eim_true && eim_false && !ecmp_true && ecmp_false);
	puts("PASS: clean dump with zero PSNAT_ATTR_FLAGS reports eim_udp false and ecmp false");

	assert(run_get(CLEAN_EIM, &printed, &eim_true, &eim_false, &ecmp_true, &ecmp_false, NULL, 0) == 0 &&
	       sends == 1 && printed == 1 && eim_true && !eim_false && !ecmp_true && ecmp_false);
	puts("PASS: clean dump with PSNAT_POLICY_F_EIM_UDP reports eim_udp true");

	assert(run_get(CLEAN_ECMP, &printed, &eim_true, &eim_false, &ecmp_true, &ecmp_false, NULL, 0) == 0 &&
	       sends == 1 && printed == 1 && eim_true && !eim_false && ecmp_true && !ecmp_false);
	puts("PASS: clean dump with PSNAT_POLICY_F_EIM_UDP|ECMP reports both true");

	assert(run_get(CLEAN_MASQ_GW, &printed, &eim_true, &eim_false, &ecmp_true, &ecmp_false, buf, sizeof(buf)) == 0 &&
	       sends == 1 && printed == 1 && ecmp_true &&
	       strstr(buf, "\"masquerade\":true") != NULL &&
	       strstr(buf, "\"gateway_only\":true") != NULL &&
	       strstr(buf, "\"eif_cgroups\":[\"services/a\",\"services/b\"]") != NULL &&
	       strstr(buf, "\"ingress_dev\":\"eth0\"") != NULL);
	puts("PASS: clean dump reports masquerade, gateway_only, eif_cgroups and ingress_dev");

	assert(run_get(NO_FLAGS, &printed, NULL, NULL, NULL, NULL, NULL, 0) != 0 && sends == 1 && printed == 0);
	assert(run_get(SHORT_BUDGET, &printed, NULL, NULL, NULL, NULL, NULL, 0) != 0 && sends == 1 && printed == 0);
	puts("PASS: a policy with a missing or short attribute fails the dump, not skipped");

	assert(run_get(DONE_EIO, &printed, NULL, NULL, NULL, NULL, NULL, 0) != 0 && sends == 1 && printed == 0);
	puts("PASS: NLMSG_DONE carrying -EIO fails the dump instead of printing it");

	assert(run_get(INTR_ONCE, &printed, NULL, NULL, NULL, NULL, NULL, 0) == 0 && sends == 2 && printed == 1);
	puts("PASS: NLM_F_DUMP_INTR discards the listing and the retry prints it once");

	assert(run_get(INTR_ALWAYS, &printed, NULL, NULL, NULL, NULL, NULL, 0) != 0 && sends == DUMP_RETRIES && printed == 0);
	puts("PASS: persistent NLM_F_DUMP_INTR fails after the retry limit");

	assert(run_get(ECMP_INTR_ALWAYS, &printed, NULL, NULL, NULL, NULL, buf, sizeof(buf)) == 0 &&
	       sends == ECMP_DUMP_RETRIES);
	assert(strstr(buf, "\"dst_port\":443") && strstr(buf, "\"dst_port\":80") &&
	       strstr(buf, "\"dst_port\":8443"));
	for (const char *p = buf; (p = strstr(p, "\"dst_port\":")); p++)
		printed++;
	assert(printed == 3);
	puts("PASS: an ECMP table that keeps changing is listed without repetitions");

	assert(run_get(TRUNCATED, &printed, NULL, NULL, NULL, NULL, NULL, 0) != 0 && sends == 1 && recvs == 1 &&
	       printed == 0);
	puts("PASS: a datagram larger than the buffer fails instead of waiting for the rest");

	assert(run_get(MALFORMED, &printed, NULL, NULL, NULL, NULL, NULL, 0) != 0 && sends == 1 && recvs == 1 &&
	       printed == 0);
	puts("PASS: a message overrunning its datagram fails instead of waiting for the rest");
	return 0;
}
