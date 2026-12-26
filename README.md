# openwrt-psnat

Policy & ECMP-aware IPv4 source NAT kernel module (`kmod-psnat`), zero-dependency
Generic Netlink CLI (`psnat-ctl`), UCI/hotplug service (`psnat`), and LuCI web
interface (`luci-app-psnat`) for OpenWrt (Linux 6.2+).

Works standalone on **PPPoE**, **DHCP**, **static IPv4 WAN**, and **single-arm
bypass routers** (`br-lan`), as well as the optional high-performance SNAT
backend for [luci-app-jp-ipoe](https://github.com/JohnsonRan/luci-app-jp-ipoe)
(Japanese NTT MAP-E).

## Capabilities

- **Cross-block port pools (MAP-E / restricted SNAT)**: searches across
  arbitrary disjoint port bitmaps with bounded pending-claim concurrency tracking
  (`--ip <IP> --ports <RANGES> [--reserve <RANGES>]`).
- **Dynamic IPv4 Masquerade (PPPoE / DHCP / bypass router)**: resolves a
  primary IPv4 address strictly belonging to the egress device (never borrowing
  another interface's address; drops if none is present), sets `masq_index` with
  Linux's `nf_nat_masquerade` notifiers (requires `CONFIG_NF_NAT_MASQUERADE`) so
  stale conntrack mappings are cleaned up on link/IPv4 loss, defaults to ports
  `1024-65535` when `--ports` is omitted, passes ICMP and `0.0.0.0` DHCP client
  packets through to `fw4`, and flushes stale ECMP/EIM entries via
  `inetaddr_notifier` on PPPoE reconnect or DHCP renewal.
- **Single-arm bypass router mode (`--gateway-only`)**: processes only
  gateway-routed global IPv4 destinations (`rt_uses_gateway`, skipping
  same-subnet LAN, RFC1918, RFC6598 CGNAT, link-local, loopback, and multicast)
  and automatically attaches UDP ECMP ingress hooks to bridge slave devices.
- **Passive TCP+UDP ECMP RTT-aware port selection (`--ecmp`)**: passively times
  TCP handshakes (`SYN` → `SYN-ACK`) and initial UDP replies to high-latency
  destinations (`>= 50 ms`) per `(proto, public_ip, dst_ip, dst_port)` over a
  30-minute sliding window with adaptive 80% exploit / 20% explore selection,
  up to 65,536 destinations and up to 512 learned ports each, allocated on
  demand (at most about 17 MiB on 64-bit), zero extra probe traffic, and `NF_NETDEV_INGRESS` software-flowtable
  support for plain IPv4, 802.1Q/802.1AD VLAN, 4-in-6 (`IPPROTO_IPIP`), and
  PPPoE (`ETH_P_PPP_SES`, via `--ingress-dev`). DNS over UDP (port 53) is left
  out: its first reply times the resolver, not the path.
- **UDP Endpoint-Independent Mapping (`--eim`)**: RFC 4787-style
  outbound port affinity per `(orig_zone, src_ip, src_port)` with safe fallback
  under port saturation. A binding keeps its public port while any flow uses it
  and for two minutes after the last one ends. Up to 65,536 bindings exist per
  network namespace. In a full table, a new one replaces a binding that is idle or
  has a single unanswered flow.
- **UDP Endpoint-Independent Filtering (`--eim --eif`, default off)**: allow a
  new remote IP and port to reach a live, confirmed forwarded UDP mapping.
  PSNAT still selects TCP and UDP ports, including with `--ecmp`. The reverse
  lookup uses the WAN interface, conntrack zone, public IPv4 and UDP port.
  Explicit fw4 DNAT rules take precedence. The OpenWrt package ships a
  [forwarding rule](openwrt/README.md) for EIF using conntrack label 127.
  Ports with a local UDP socket are skipped, and a router service started later
  keeps its own inbound traffic. Reserve the ports of fixed forwards.
  UDP sent by the router itself stays closed unless `--eif-cgroups` lists the
  cgroup v2 path of the service, `services/<name>`. This gives LAN devices
  behind a transparent proxy Full Cone for the traffic the proxy sends directly.
  Each public port has one owner, and any tracked outbound or answered inbound
  flow keeps the mapping open. When no exclusive port is left, new flows fall
  back to ordinary SNAT without inbound access. Removing EIF stops new lookups, while
  established conntrack translations continue until expiry. Losing the public
  address ends them. `--eif` needs a kernel with `CONFIG_NF_CONNTRACK_LABELS`.

## CLI examples

```sh
# PPPoE WAN with ECMP and software flow offload ingress measurement
psnat-ctl set --ifname pppoe-wan --masquerade --ecmp --ingress-dev eth0

# DHCP WAN behind ONT / modem
psnat-ctl set --ifname eth0 --masquerade --ecmp

# Single-arm bypass router on br-lan
psnat-ctl set --ifname br-lan --masquerade --gateway-only --ecmp

# UDP Full Cone, also for what a proxy on this router sends directly
psnat-ctl set --ifname pppoe-wan --masquerade --eim --eif --eif-cgroups services/my-proxy

# MAP-E static shared IPv4 with disjoint PSID port ranges + EIM + ECMP
psnat-ctl set --ifname map-wan --ip 192.0.2.1 --ports 1250-1252,2048-2063 --eim --ecmp

# Diagnostics
psnat-ctl --json get
psnat-ctl stats
psnat-ctl ecmp
psnat-ctl --json ecmp
```

## Run on a Linux test host

| Command | Requirements | What runs |
|---|---|---|
| `make test` | make, C11 compiler and pthreads | Selector, hybrid order, reservations, exhaustion, 16-thread storm, EIM/claim lifecycle, EIM/EIF flow tracking, and Netlink dump tests |
| `make coverage` | same | Compare linear, dispersed, mixed and hybrid orders at all 1,004 starts |
| `sudo make netns` | Python 3, util-linux, iproute2, nftables, namespace privileges | Stock Linux SNAT conflict, control and destination reuse |
| `sudo make kmod-netns` | Same + loaded `psnat.ko` (skips cleanly if absent) | 3-netns live data-plane suite: TCP/UDP/ICMP, EIM, ECMP, Masquerade, `--gateway-only`, `ETH_P_PPP_SES` ingress, `inetaddr` flush |
| `sh tools/build-vm-kernel.sh` | `virtme-ng`, curl, kernel build dependencies | Build the Linux 6.18.67 VM kernel (`virtme-ng` defaults + `tools/vm-kernel.config`) |
| `make vm-test` | `virtme-ng`, QEMU/KVM and built Linux 6.18.67 VM kernel | Disposable 4-vCPU KVM run (`LOCKDEP` + `PROVE_RCU`) loading `psnat_probe.ko` / `psnat.ko`, running `kmod_netns.py` twice next to the two-minute `eim_lifetime_netns.py` + `dmesg` check; with `JP_IPOE_DIR=<luci-app-jp-ipoe>`, also runs live `nft` ↔ `kmod` backend switching |
| `make probe` | Matching kernel build tree, toolchain, nm | Compile and modpost-verify `psnat_probe.ko` and `psnat.ko`; no insertion |
| `make clean` | make | Remove local build outputs |

See [OpenWrt packaging & UCI guide](openwrt/README.md) and [evidence and limits](docs/feasibility.md).
