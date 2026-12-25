# SPDX-License-Identifier: GPL-2.0-only
KDIR ?= /lib/modules/$(shell uname -r)/build
OUT := $(CURDIR)/build
PROBE := $(OUT)/probe

.PHONY: test ctl netns kmod-netns vm-test coverage probe kmod clean
test: $(OUT)/selector-test $(OUT)/concurrent $(OUT)/claim-lifecycle $(OUT)/eim-lifecycle $(OUT)/eim-flows $(OUT)/ecmp-learning $(OUT)/psnat-ctl $(OUT)/ctl-dump
	$(OUT)/selector-test
	$(OUT)/concurrent
	$(OUT)/claim-lifecycle
	$(OUT)/eim-lifecycle
	$(OUT)/eim-flows
	$(OUT)/ecmp-learning
	$(OUT)/ctl-dump
	python3 tests/ctl_dump.py
	sh tests/psnat-sync.sh

ctl: $(OUT)/psnat-ctl

$(OUT)/ctl-dump: tests/ctl_dump.c tools/psnat-ctl.c kernel/psnat_uapi.h
	mkdir -p $(OUT)
	$(CC) $(CFLAGS) -std=c11 -O2 -Wall -Wextra -Werror -UNDEBUG -Ikernel $< -o $@

$(OUT)/psnat-ctl: tools/psnat-ctl.c kernel/psnat_uapi.h
	mkdir -p $(OUT)
	$(CC) $(CFLAGS) -std=c11 -O2 -Wall -Wextra -Werror -Ikernel $< -o $@

$(OUT)/claim-lifecycle: tests/claim_lifecycle.c kernel/selector.h
	mkdir -p $(OUT)
	$(CC) $(CFLAGS) -std=c11 -O2 -Wall -Wextra -Werror -UNDEBUG -pthread -Ikernel $< -o $@

$(OUT)/eim-lifecycle: tests/eim_lifecycle.c kernel/selector.h kernel/psnat_uapi.h
	mkdir -p $(OUT)
	$(CC) $(CFLAGS) -std=c11 -O2 -Wall -Wextra -Werror -UNDEBUG -pthread -Ikernel $< -o $@

# This test compiles the kernel code itself, not a model of it.
$(OUT)/eim-flows: tests/eim_flows.c tests/kernel_shim.h kernel/psnat.c kernel/psnat_uapi.h kernel/selector.h
	mkdir -p $(OUT)
	awk '/^#define PSNAT_(EIM|EIF|FLOW|REAP)_/ && !/LABEL/ { print } \
		/^struct psnat_eim_key \{/ { p = 1 } \
		/^struct psnat_ecmp_inflight_key \{/ { p = 0 } \
		/^static inline u32 psnat_eim_hash\(/ { p = 1 } \
		/^static void psnat_maybe_drain_eim_locked\(/ { p = 0 } \
		/^\/\* The reaper ends idle bindings/ { p = 1 } \
		/^static inline u32 psnat_ecmp_inflight_hash\(/ { p = 0 } \
		/^\/\* Each public endpoint has one owner/ { p = 1 } \
		/^\/\* The socket on this router that would/ { p = 0 } \
		/^static void psnat_eif_track_inbound_locked\(/ { p = 1 } \
		/^\/\* Reserved by the fw4 rules/ { p = 0 } \
		p' kernel/psnat.c > $(OUT)/eim_flows.h
	$(CC) $(CFLAGS) -std=c11 -O2 -Wall -Wextra -Werror -UNDEBUG -Ikernel -Itests -I$(OUT) $< -o $@

# So does this one.
$(OUT)/ecmp-learning: tests/ecmp_learning.c tests/kernel_shim.h kernel/psnat.c
	mkdir -p $(OUT)
	awk '/^#define PSNAT_ECMP_/ { print } \
		/^struct psnat_ecmp_inflight_key \{/ { p = 1 } \
		/^static inline u32 psnat_ecmp_inflight_hash\(/ { p = 1 } \
		/^static void psnat_ecmp_sweep\(/ { p = 1 } \
		/^static u16 psnat_ecmp_claim_candidate\(/ { p = 1 } \
		/^static unsigned int psnat_hook\(/ { p = 0 } \
		/^#ifdef CONFIG_NETFILTER_INGRESS/ { p = 0 } \
		/^static void psnat_maybe_disable_ecmp_locked\(/ { p = 0 } \
		p' kernel/psnat.c > $(OUT)/ecmp_learning.h
	$(CC) $(CFLAGS) -std=c11 -O2 -Wall -Wextra -Werror -UNDEBUG -Itests -I$(OUT) $< -o $@

$(OUT)/concurrent: tests/concurrent.c kernel/selector.h
	mkdir -p $(OUT)
	$(CC) $(CFLAGS) -std=c11 -O2 -Wall -Wextra -Werror -UNDEBUG -pthread -Ikernel $< -o $@

$(OUT)/selector-test: tests/selector.c kernel/selector.h kernel/psnat_uapi.h
	mkdir -p $(OUT)
	$(CC) $(CFLAGS) -std=c11 -O2 -Wall -Wextra -Werror -UNDEBUG -Ikernel $< -o $@

coverage: $(OUT)/coverage
	@$<

$(OUT)/coverage: benchmarks/coverage.c kernel/selector.h
	@mkdir -p $(OUT)
	@$(CC) $(CFLAGS) -std=c11 -O2 -Wall -Wextra -Werror -Ikernel $< -o $@

netns:
	python3 tests/netns.py

kmod-netns:
	python3 tests/kmod_netns.py

vm-test:
	sh tools/run-vm-test.sh

kmod: probe

probe:
	mkdir -p $(PROBE)
	cp kernel/Kbuild kernel/psnat_probe.c kernel/psnat.c kernel/psnat_uapi.h kernel/selector.h $(PROBE)/
	$(MAKE) -C "$(KDIR)" M="$(PROBE)" modules
	@for symbol in nf_conntrack_tuple_taken nf_nat_setup_info; do \
		$(CROSS_COMPILE)nm -u $(PROBE)/psnat_probe.ko | grep -w "$$symbol" || exit 1; \
	done
	@for symbol in nf_conntrack_tuple_taken nf_nat_setup_info nf_nat_ipv4_register_fn nf_nat_ipv4_unregister_fn nf_register_net_hook nf_unregister_net_hook nf_ct_netns_get nf_ct_netns_put genl_register_family register_pernet_subsys; do \
		$(CROSS_COMPILE)nm -u $(PROBE)/psnat.ko | grep -w "$$symbol" || exit 1; \
	done

clean:
	rm -rf -- "$(OUT)"
