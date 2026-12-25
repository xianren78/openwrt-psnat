#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Live test of the UDP EIM binding and EIF mapping lifetime (RFC 4787 REQ-1,
REQ-5, REQ-6).

It has to outlast the two-minute idle timer, so tools/run-vm-test.sh runs it
next to kmod_netns.py. It uses namespaces of its own.
"""
import contextlib
import os
import subprocess
import sys
import time

from kmod_netns import check, ctl_argv, netns_exec, run_cmd, run_ctl, udp

IDLE_TTL = 120
ONE_WAY_S = 60
PROBES = 200
# The source ports are not in the pool, so a new binding gets a random port.
POOL = "31300-31399"
LAN, WAN = "10.0.0.2", "198.51.100.2"


def exchange(client, remote):
    """Send a datagram, answer it and return the public endpoint it came from."""
    client.sendto(b"ping", remote.getsockname())
    data, public = remote.recvfrom(64)
    check(data == b"ping", data)
    remote.sendto(b"pong", public)
    check(client.recvfrom(64) == (b"pong", remote.getsockname()), "answer lost")
    return public


def send(client, remote):
    client.sendto(b"data", remote.getsockname())
    data, public = remote.recvfrom(64)
    check(data == b"data", data)
    return public


def setup():
    for ns in ("ns_lan", "ns_router", "ns_wan"):
        run_cmd(["ip", "netns", "add", ns])
        netns_exec(ns, ["ip", "link", "set", "lo", "up"])
    for dev, peer, ns, addr, peer_addr in (
            ("veth-r-lan", "veth-lan", "ns_lan", "10.0.0.1/24", LAN + "/24"),
            ("veth-wan", "veth-w", "ns_wan", "100.64.0.2/24", "100.64.0.1/24")):
        netns_exec("ns_router", ["ip", "link", "add", dev, "type", "veth",
                                 "peer", "name", peer, "netns", ns])
        netns_exec("ns_router", ["ip", "addr", "add", addr, "dev", dev])
        netns_exec("ns_router", ["ip", "link", "set", dev, "up"])
        netns_exec(ns, ["ip", "addr", "add", peer_addr, "dev", peer])
        netns_exec(ns, ["ip", "link", "set", peer, "up"])
    netns_exec("ns_lan", ["ip", "route", "add", "default", "via", "10.0.0.1"])
    netns_exec("ns_router", ["ip", "route", "add", "198.51.100.0/24", "via", "100.64.0.1"])
    netns_exec("ns_wan", ["ip", "addr", "add", WAN + "/32", "dev", "lo"])
    for key, value in (("net.ipv4.ip_forward", 1),
                       ("net.netfilter.nf_conntrack_udp_timeout", 2),
                       ("net.netfilter.nf_conntrack_udp_timeout_stream", 10)):
        netns_exec("ns_router", ["sysctl", "-q", "-w", f"{key}={value}"])
    rc, _, err = run_ctl("ns_router", "set", "--ifname", "veth-wan", "--masquerade",
                         "--ports", POOL, "--eim", "--eif")
    check(rc == 0, err)


def test_lifetime():
    with contextlib.ExitStack() as stack:
        def wan(port):
            return open_udp("ns_wan", (WAN, port))

        def open_udp(ns, addr):
            sock = stack.enter_context(udp(ns, addr))
            sock.settimeout(5)
            return sock

        client = open_udp("ns_lan", (LAN, 41641))
        one_way = open_udp("ns_lan", (LAN, 41642))
        late = open_udp("ns_lan", (LAN, 41643))
        keeper, sink, late_keeper = wan(9500), wan(9501), wan(9502)
        probes = [wan(10000 + i) for i in range(PROBES)]

        # Probe many servers at once, then keep talking to the first one only.
        public = exchange(client, keeper)
        check({exchange(client, p) for p in probes} == {public}, "one endpoint, many ports")
        one_way_public = send(one_way, sink)
        # Here the lasting flow comes last.
        late_public = exchange(late, probes[0])
        check({exchange(late, p) for p in probes[1:] + [late_keeper]} == {late_public},
              "one endpoint, many ports")

        start = time.monotonic()
        while (elapsed := time.monotonic() - start) < IDLE_TTL + 5:
            check(exchange(client, keeper) == public, "live flow changed its port")
            check(exchange(late, late_keeper) == late_public, "live flow changed its port")
            if elapsed < ONE_WAY_S:
                check(send(one_way, sink) == one_way_public, "one-way flow changed its port")
            time.sleep(0.5)

        # REQ-1: the flow to keeper still uses the binding.
        now = exchange(client, wan(9520))
        check(now == public, f"binding lost under a live flow: {public} -> {now}")
        # REQ-5 and REQ-6: the last outbound packet was about a minute ago.
        now = send(one_way, wan(9521))
        check(now == one_way_public,
              f"binding expired within two minutes of its last packet: {one_way_public} -> {now}")
        # The flow to late_keeper still holds the port open for other remotes.
        stranger = wan(9522)
        stranger.sendto(b"hello", late_public)
        check(late.recvfrom(64) == (b"hello", stranger.getsockname()), "mapping closed")


def main():
    if sys.argv[1:] != ["--isolated"]:
        if subprocess.run(ctl_argv("stats"), capture_output=True).returncode == 2:
            print("SKIP: psnat Generic Netlink family is not loaded on this kernel")
            return 0
        os.execvp("unshare", ["unshare", "--net", "--mount",
                              sys.executable, __file__, "--isolated"])
    check(os.readlink("/proc/self/ns/net") != os.readlink("/proc/1/ns/net"),
          "refusing to run in initial netns")
    os.makedirs("/run/netns", exist_ok=True)
    run_cmd(["mount", "-t", "tmpfs", "tmpfs", "/run/netns"])
    try:
        setup()
        test_lifetime()
    finally:
        for ns in ("ns_lan", "ns_router", "ns_wan"):
            run_cmd(["ip", "netns", "del", ns], check_rc=False)
        run_cmd(["umount", "/run/netns"], check_rc=False)
    print("PASS: UDP bindings and mappings last as long as any flow does (RFC 4787)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
