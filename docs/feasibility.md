# Feasibility: preselect, then set up NAT exactly once

## The allocation boundary

A single `nf_nat_range2` describes a contiguous interval, not an arbitrary
port set. Its endpoints must never span a reserved gap. In both upstream
[Linux 6.12](https://github.com/torvalds/linux/blob/v6.12/net/netfilter/nf_nat_core.c#L707-L849)
and [stable 6.18.67](https://github.com/gregkh/linux/blob/v6.18.67/net/netfilter/nf_nat_core.c#L689-L832),
`get_unique_tuple()` and the protocol-specific search are internal.
`nf_nat_setup_info()` checks for a prior NAT mapping, can alter the reply
tuple and marks setup done. It is **not** a try-and-undo allocator. Calling it
again for the next block on the same connection is not a fallback strategy.

A prospective GPL component can instead:

1. Match only new eligible IPv4 TCP/UDP source-NAT traffic in a dedicated
   policy. Take an immutable snapshot of assigned ports minus reservations.
2. Copy the current reply tuple, retaining the remote endpoint after any DNAT.
   For each allowed candidate, substitute the public IPv4 and network-order
   port in the reply destination. Ask `nf_conntrack_tuple_taken()` with the
   current connection as the ignored entry. Never use a global busy-port
   bitmap: remote endpoint, protocol, namespace and conntrack zone matter.
3. On a free candidate, call `nf_nat_setup_info()` **once** with the public
   IPv4 and one exact port. Never expose an unassigned or reserved port, even
   on failure. No unbounded retry loop on a packet path.

This only checks a snapshot of the conntrack table. The
[confirmation path](https://github.com/gregkh/linux/blob/v6.18.67/net/netfilter/nf_conntrack_core.c#L1175-L1372)
can encounter clashes after lookup. Two CPUs can select the same free tuple
before either flow confirms. Lookup is not atomic reservation and does not
replicate all private NAT collision/eviction logic. A module-local lock
around lookup and setup would not cover later confirmation or other writers.

## Evidence

- **Stock kernel:** WSL Linux 7.3.8, nftables 1.1.6. In a private network
  namespace, prefill UDP port 1250, then start a two-slot `numgen inc` vmap
  selecting 1250 and 1252. With a different source but the same destination,
  the first send returned EPERM. The next flow reached the receiver on 1252.
  The original flow still used 1250 and another destination could reuse it.
  This is a deliberately constructed equal-weight case, not a loss rate.
- **Selector model:** 63 blocks starting at 1248, step 1024, width 16.
  Remove 1248, 1249, 1251 and 1253. A serial full scan can fill all 1,004
  legal slots, but two lookups before marking the first one used tie.
  A budget of 32 can miss the only free candidate at index 32.
- **Compile probe:** WSL x86-64 7.3.8 headers and Module.symvers exposed
  `nf_conntrack_tuple_taken` (GPL) and `nf_nat_setup_info`. Modpost and the
  final undefined-symbol checks passed. The kernel was built with Clang 23;
  local Clang 21 needed a temporary compiler wrapper substituting
  `-fms-extensions` for the unsupported `-fms-anonymous-structs`. BTF was
  skipped without vmlinux. This is a source/interface check only, **not**
  proof of binary compatibility or target OpenWrt exports. No module loaded.

### Cost of linear search

`make coverage` uses a fixed snapshot for each row, one search from each
possible start. With 904 of 1,004 slots occupied:

| Placement | Budget | Misses out of 1,004 | Mean probes |
|---|---:|---:|---:|
| Contiguous occupied indices | 32 | 873 | 28.45 |
| Contiguous occupied indices | 1,004 | 0 | 408.43 |
| Evenly spread occupancy | 32 | 0 | 5.52 |

This is not a traffic trace or a comparison against the weighted backend.
The initial 32-candidate budget is a counterexample, not a recommendation.
### Dispersed vs. interleaved walks

`make coverage` enumerates the same starts for all four policies. Linear
uses step 1. Dispersed uses a coprime step near 0.618 times the set size
(619 for 1,004). Mixed chooses one of 16 coprime steps by start index.
Hybrid interleaves offsets 0..15 with the dispersed order, omitting
duplicates. Every order is checked to be a permutation. The kernel now
uses the precomputed hybrid order; these benchmark results are simulations.

Misses after 32 probes with 904 occupied slots, out of 1,004 starts:

| Occupancy pattern | Linear | Dispersed | Mixed | Hybrid |
|---|---:|---:|---:|---:|
| Contiguous | 873 | 0 | 0 | 0 |
| Spread | 0 | 0 | 79 | 0 |
| Contiguous in step-619 order | 0 | 873 | 57 | 0 |

Hybrid consumed 10.13, 7.49 and 11.21 mean probes respectively. With only
10 slots free it **missed** 819, 708 and 837 starts. A fixed 32-probe
budget cannot guarantee success. These are search misses, not packet drops.
With a single free slot and 1,004 starts, 940 need more than 64 probes.
The selector regression verifies that all 940 succeed when allowed to resume
at probe 65. This is not a guarantee under sustained overload.

### Simultaneous lookups

`tests/concurrent.c` starts 16 pthreads behind a barrier. They see a frozen
confirmed set and retain any pending claims until all threads finish. It
models one reply-tuple domain, **not** Linux conntrack internals. With slots
`(i * 619) % 1004` occupied for `i = 0..12`, ticket 0 and ticket 15 both
reach index 15 because `13 * 619 % 1004 == 15`.

| Policy | Unique choices | Duplicate choices |
|---|---:|---:|
| Identical start | 1 | 15 |
| Atomic ticket for start only | 15 | 1 |
| Ticket + atomic pending claim | 16 | 0 |
| Random start + atomic pending claim | 16 | 0 |

The module uses the last row. The claim, not distinct starts, prevents
duplicates, so the start can be random. A sequential ticket would let
anyone who sees one mapping predict the next public port (RFC 6056).

A temporary claim protects only cooperating writers. A production design
needs bounded memory, keys including namespace, zone, protocol, remote
endpoint and translated endpoint, and a release point after confirmation
or abort. A per-port global lock would block legal reuse for unrelated peers;
releasing on return from NAT setup reopens the race. A timer alone cannot
prove confirmation. Until that lifecycle is demonstrated, do not treat the
model as an atomic conntrack allocator.

### Kernel module prototype (`mape_snat.ko`)

`kernel/mape_snat.c` implements a per-netns prototype using:

- **NAT hook integration:** Registers via `nf_nat_ipv4_register_fn` on
  `NF_INET_POST_ROUTING` at priority `NF_IP_PRI_NAT_SRC - 10` (ahead of `fw4`
  `srcnat`). Policies match by `ifindex` first, then by name. Unmatched interfaces return
  `NF_ACCEPT` untouched so `pppoe-wan` / other interfaces fall through to `fw4`.
  TCP, UDP and ID-bearing ICMP requests (echo, timestamp, info, address)
  select an available assigned port via `mape_build_hybrid_order()` /
  `mape_select_order()` and call `nf_nat_setup_info()` once with an exact
  single-port `nf_nat_range2`.
  With no explicit positive budget, searches still busy after 64 probes
  may resume up to 1,024 total probes, limited to 16 extensions per policy
  per `HZ / 8` ticks. A throttled search fails closed with `budget_miss`.
  Positive budgets bypass this extension logic and apply as supplied, capped
  at the number of ports.
- **Bounded pending-claim lifecycle:** A per-netns 128-bucket × 8-way table
  (`kvzalloc`, per-bucket spinlock) keyed by `(netns/table, zone_id, proto,
  remote_ip, remote_port, public_ip, public_port)` prevents concurrent flows
  from selecting the same unconfirmed port for the same endpoint. Each active
  slot holds a `nf_conn` reference (`nf_conntrack_get`) and retires lazily on
  bucket access or via a bounded `delayed_work` reaper whenever
  `nf_ct_is_confirmed(ct)`, `nf_ct_is_dying(ct)` or `ct->ct_general.use <= 1`
  (dropped before confirm). Time alone cannot prove a queued flow is dead.
  Live claims can therefore occupy slots until their owner releases the packet.
  A full bucket skips that candidate instead of proceeding without a claim.
  References are dropped with `nf_ct_put()` **outside** the bucket spinlock.
- **Confirm-vs-retire recheck:** `mape_try_claim_port()`
  checks `nf_conntrack_tuple_taken()`, acquires a pending claim, and immediately
  rechecks `nf_conntrack_tuple_taken()` before accepting the candidate. If a
  racing CPU confirmed the tuple after the initial lookup and its stale claim
  was retired, the post-claim recheck catches the confirmed entry, releases the
  new claim and advances to the next port. This guarantee relies on conntrack
  inserting the tuple into its hash table *before* setting `IPS_CONFIRMED`
  (Linux 6.18 and patched 6.6/6.12 stable releases; earlier 6.6/6.12 point
  releases set `IPS_CONFIRMED` first and leave a narrow window whose worst case
  is a confirm-time clash drop). The module itself requires **Linux 6.2+** to
  compile (`get_random_u32_below()`).
- **Control plane & teardown:** Port sets cross Generic Netlink only as an
  8,192-byte bitmap: bit `p % 8` of byte `p / 8` represents port `p`, and bit
  zero is forbidden. SET expands the bitmap in ascending order. Both clients
  support compact dumps and an admin-only `GET_POLICY_DETAIL` query, which
  returns metadata and the bitmap from one RCU snapshot. A dump resumes by list
  position, so a policy change between batches sets `NLM_F_DUMP_INTR`; both
  clients then discard the listing and retry up to five times. The device lookup and publication share a mutex with `NETDEV_UNREGISTER`.
  When the last ifindex policy disappears, a worker rechecks the policy count
  before removing the hook outside RTNL. The reaper retains live pending claims
  across policy reinstalls. Namespace teardown cancels the unhook worker,
  unregisters the hook, waits for RCU, cancels the reaper and drains all claims.
- **Opt-in soft UDP Endpoint-Independent Mapping (`--eim`):** Policies with
  `MAPE_POLICY_F_EIM_UDP` maintain a per-netns hash table
  keyed by `(orig_zone_id, proto, src_ip, src_port, public_ip)` alongside an
  O(1) netns-wide per-port `port_use` reference counter and a policy-local
  `port_bits` bitmap. Inbound filtering remains address- and port-dependent
  (Port-Restricted Cone NAT via `fw4`, no EIF). On UDP `IP_CT_NEW`, a cached
  port still present in `port_bits` is probed first; on miss (or reservation
  invalidation), Pass 1 prefers ports with `port_use[p] == 0` (including matching
  `orig_port` if legal and unowned) and Pass 2 falls back to normal hybrid sharing
  if all ports already have active EIM entries, preserving full 240-port v6plus /
  1,008-port OCN capacity. Concurrent first-flow misses publish before
  `nf_nat_setup_info()` so racing CPUs converge on the winner's port. A binding
  holds a reference to every `nf_conn` that uses it. The 120s idle TTL starts
  when the last of them ends or expires, so a binding never expires under a
  live flow (RFC 4787 REQ-1, REQ-6) and lasts at least two minutes after its last
  outbound packet (REQ-5). The number of references has no fixed limit. An ended
  flow counts towards `nf_conntrack_max` until its reference is dropped, so every
  new flow also checks the four flows of its binding that were not checked for
  the longest time. The reaper checks all of them every 500 ms, 256 of a binding
  per lock hold. In a flood, the excess is about what arrives in that time. The
  lifetime has these exceptions: a failed atomic allocation leaves a flow
  untracked, a changed port set or an EIF port that belongs to another endpoint
  moves the binding, losing the public address ends it, and the table holds
  65,536 bindings. A new one then replaces
  the longest idle binding of its bucket or, failing that, one with a single
  unanswered flow. If there is none either, the new endpoint gets no binding.
  Unconfirmed flows expire after a 2s grace window so aborted packets do not
  deadlock with `mape_claim_table`. EIF mappings track outbound and answered
  inbound flows the same way, but at most 64 inbound flows without an answer,
  because remote hosts can create those at will. One that 64 newer flows push out
  before the internal host answers stays untracked. The flowtable does not mark
  the answer to an inbound flow that it took over before. Such a flow only counts
  as answered with `nf_conntrack_acct` and a flowtable with `counter`. Disabling or removing
  the last `--eim` policy drains cached entries after `synchronize_rcu()`, and
  netns teardown drains and frees the EIM table before `nf_ct_netns_put()`.

### Userspace lifecycle verification (`claim-lifecycle`)

`tests/claim_lifecycle.c` verifies the exact pending-claim state machine under
pthreads (`-std=c11 -Wall -Wextra -Werror -UNDEBUG`):

- 16-thread claim storm with delayed confirm produces zero duplicate tuples and
  zero leaked `ct` references.
- Deterministic confirm-vs-retire race test forces a racing thread past Step 1
  before confirmation and verifies the Step 3 recheck catches the newly
  confirmed tuple and selects an alternate port.
- Immediate reclamation on `refcount <= 1` (aborted unconfirmed flow) or
  `dying == 1`, no expiry for delayed live flows, fallback
  to a different bucket on overflow, and complete cleanup on teardown.

### Live disposable KVM VM verification (`make vm-test`)

`tools/run-vm-test.sh` builds `mape_probe.ko` and `mape_snat.ko` against a
disposable 4-vCPU KVM Linux **6.18.67** kernel (`CONFIG_PROVE_LOCKING=y`,
`CONFIG_LOCKDEP=y`, `CONFIG_PROVE_RCU=y`, `CONFIG_DEBUG_ATOMIC_SLEEP=y`,
`CONFIG_DEBUG_LIST=y`) and executes `tests/kmod_netns.py` across three isolated
network namespaces (`ns_lan` → `ns_router` → `ns_wan`):

- `insmod mape_probe.ko` fails with `-EOPNOTSUPP` as designed; `insmod mape_snat.ko`
  succeeds.
- **Coexistence & preemption:** An nftables `srcnat` rule on `veth-mape`
  (`192.0.2.254`) is preempted cleanly by `mape_snat` (`192.0.2.1` + allowed port
  set), while `veth-bypass` falls through untouched to nftables (`203.0.113.99`).
- **Concurrency & hot policy replacement:** 32-way concurrent UDP flows and
  16-way concurrent TCP connections all receive distinct legal ports; atomically
  replacing the policy (`1250-1252` minus reserved `1251`) keeps established TCP
  connections working unchanged.
- **ICMP, exhaustion & reuse:** 4 ICMP Echo requests pass end-to-end with
  SNAT'd IDs inside the legal pool and restored original IDs on reply; after
  filling `{1250, 1252}` to one destination, a 3rd flow drops cleanly without
  leaking `1251` or falling through to nftables, while a 4th flow to another
  destination reuses `{1250, 1252}`.
- **Control and search boundaries:** Both clients round-trip a two-port set
  left by a reservation, a sparse large set and all 65,535 ports. With all 65 ports towards one
  endpoint occupied, a search without a positive budget continues past
  probe 64 and reports exhaustion, whatever its random start. An explicit
  budget of 64 then causes the expected budget drop.
- **Cleanup & reload:** Racing a replacement with link deletion leaves no
  policy or hook. The reaper drains `active_claims` to `0`
  (`selected: 122, extended: 1, exhausted: 1, budget_miss: 1, claims_reaped: 122`).
  Two back-to-back multi-netns runs and `rmmod` → `insmod` → `rmmod` complete with
  **zero** `dmesg` warnings, LOCKDEP splats, RCU stalls or refcount errors.

### Target status

- **Filogic 6.18.67 SDK (GCC 15.3.0, AArch64 ELF)** and **WSL Linux 7.3.8
  (Clang 21 wrapper, x86-64 ELF):** `mape_probe.ko` and `mape_snat.ko` compile
  and pass modpost undefined-symbol checks (`nf_conntrack_tuple_taken`,
  `nf_nat_setup_info`, `nf_nat_ipv4_register_fn`, `nf_nat_ipv4_unregister_fn`,
  `nf_ct_netns_get`, `nf_ct_netns_put`, `genl_register_family`,
  `register_pernet_subsys`).
- **Field report (prior build):** One router snapshot showed `selected=53486`,
  `claims_reaped=53486`, `active_claims=0`, and zero budget misses, overflow,
  exhaustion and NAT failures. This is not a load test or verification of
  the revised module. Measure throughput, CPU, flow offloading and MAP-E
  encapsulation on the target with the updated build.
