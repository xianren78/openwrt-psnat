#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""3-namespace (lan -> router -> wan) live kernel test for psnat.ko."""
from concurrent.futures import ThreadPoolExecutor
import contextlib
import json
import os
import pathlib
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

CTL_BIN = os.environ.get("PSNAT_CTL")
CTL = str(pathlib.Path(__file__).resolve().parent.parent / "tools" / "psnat-ctl.py")


def ctl_argv(*args):
    base = [CTL_BIN] if CTL_BIN else [sys.executable, CTL]
    return [*base, "--json", *args]


def check(cond, msg):
    if not cond:
        raise RuntimeError(msg)


def run_cmd(cmd, *, input_bytes=None, check_rc=True):
    return subprocess.run(cmd, input=input_bytes, capture_output=True, check=check_rc)


def netns_exec(ns, cmd, *, input_bytes=None, check_rc=True):
    return run_cmd(["ip", "netns", "exec", ns, *cmd],
                   input_bytes=input_bytes, check_rc=check_rc)


def run_ctl(ns, *args):
    res = netns_exec(ns, ctl_argv(*args), check_rc=False)
    return res.returncode, res.stdout.decode(), res.stderr.decode()


WAN_SERVER = r'''
import json, selectors, socket, struct, sys, threading, time

def checksum(data):
    if len(data) % 2:
        data += b"\0"
    acc = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while acc >> 16:
        acc = (acc & 0xffff) + (acc >> 16)
    return (~acc) & 0xffff

def tcp_checksum(src_ip, dst_ip, seg):
    pseudo = socket.inet_aton(src_ip) + socket.inet_aton(dst_ip) + struct.pack("!BBH", 0, 6, len(seg))
    return checksum(pseudo + seg)

sel = selectors.DefaultSelector()
sockets = []

tcp_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
tcp_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
tcp_srv.bind(("198.51.100.1", 9200))
tcp_srv.listen(64)
tcp_srv.setblocking(False)
sel.register(tcp_srv, selectors.EVENT_READ, ("tcp_accept", None))
sockets.append(tcp_srv)

# Raw TCP responder on port 9210: injects deterministic per-source-port SYN-ACK
# latency so kmod_netns can verify passive TCP ECMP convergence without netem.
ecmp_raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
ecmp_raw.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, 0x42)
ecmp_raw.bind(("198.51.100.1", 0))
ecmp_raw.setblocking(False)
sel.register(ecmp_raw, selectors.EVENT_READ, ("ecmp_tcp", None))
sockets.append(ecmp_raw)

def send_delayed_synack(dst_ip, dst_port, src_ip, src_port, client_seq, delay_s):
    time.sleep(delay_s)
    # Build minimal 20-byte TCP SYN|ACK segment
    seq = 0x10203040
    ack = (client_seq + 1) & 0xffffffff
    hdr0 = struct.pack("!HHIIBBHHH", src_port, dst_port, seq, ack, (5 << 4), 0x12, 65535, 0, 0)
    csum = tcp_checksum(src_ip, dst_ip, hdr0)
    seg = struct.pack("!HHIIBBHHH", src_port, dst_port, seq, ack, (5 << 4), 0x12, 65535, csum, 0)
    try:
        ecmp_raw.sendto(seg, (dst_ip, 0))
    except OSError:
        pass

for ip, port in [
    ("198.51.100.1", 9200),
    ("198.51.100.1", 9201),
    ("198.51.100.1", 9202),
    ("198.51.100.1", 9203),
    ("198.51.100.1", 9204),
    ("198.51.100.1", 9205),
    ("198.51.100.2", 9201),
    ("203.0.113.1", 9201),
]:
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.setsockopt(socket.IPPROTO_IP, socket.IP_PKTINFO, 1)
    u.bind((ip, port))
    u.setblocking(False)
    sel.register(u, selectors.EVENT_READ, ("udp", (ip, port)))
    sockets.append(u)

# Delayed UDP responder on 198.51.100.1:9210 with a DIFFERENT fast port tier
# {7020..7027}=15ms vs slow=90ms (opposite of TCP 9210's {7000..7007}) to prove
# TCP and UDP ECMP tables stay strictly isolated on the same dst_ip:dst_port.
ecmp_udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
ecmp_udp.setsockopt(socket.IPPROTO_IP, socket.IP_PKTINFO, 1)
ecmp_udp.bind(("198.51.100.1", 9210))
ecmp_udp.setblocking(False)
sel.register(ecmp_udp, selectors.EVENT_READ, ("ecmp_udp", None))
sockets.append(ecmp_udp)

# Hysteresis UDP responder on 198.51.100.1:9211: replies slowly (65ms) only when
# payload starts with "slow", and fast (2ms) otherwise, to verify transient
# spike admission followed by automatic low-RTT de-admission (<25ms). Port 53
# stands for a resolver, which ECMP leaves out.
for port in (9211, 53):
    ecmp_hyst = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ecmp_hyst.setsockopt(socket.IPPROTO_IP, socket.IP_PKTINFO, 1)
    ecmp_hyst.bind(("198.51.100.1", port))
    ecmp_hyst.setblocking(False)
    sel.register(ecmp_hyst, selectors.EVENT_READ, ("ecmp_hyst", None))
    sockets.append(ecmp_hyst)

# Raw IPv6 socket (IPPROTO_IPIP = 4) to emit 4-in-6 encapsulated UDP replies
# for verifying psnat_ecmp_ingress_hook's outer IPv6 + inner IPv4/UDP path.
ecmp_4in6 = socket.socket(socket.AF_INET6, socket.SOCK_RAW, 4)
sockets.append(ecmp_4in6)

def send_delayed_4in6_udp(dst_ip, dst_port, src_ip, src_port, payload, delay_s):
    time.sleep(delay_s)
    udp_len = 8 + len(payload)
    ip_len = 20 + udp_len
    ip_hdr0 = struct.pack("!BBHHHBBH4s4s",
                          0x45, 0, ip_len, 0x1234, 0, 64, 17, 0,
                          socket.inet_aton(src_ip), socket.inet_aton(dst_ip))
    ip_hdr = ip_hdr0[:10] + struct.pack("!H", checksum(ip_hdr0)) + ip_hdr0[12:]
    udp_hdr = struct.pack("!HHHH", src_port, dst_port, udp_len, 0)
    try:
        ecmp_4in6.sendto(ip_hdr + udp_hdr + payload, ("fd00:4106::2", 0))
    except OSError:
        pass

def send_delayed_pppoe_udp(ifname, dst_ip, dst_port, src_ip, src_port, payload, delay_s):
    time.sleep(delay_s)
    udp_len = 8 + len(payload)
    ip_len = 20 + udp_len
    ip_hdr0 = struct.pack("!BBHHHBBH4s4s",
                          0x45, 0, ip_len, 0x2345, 0, 64, 17, 0,
                          socket.inet_aton(src_ip), socket.inet_aton(dst_ip))
    ip_hdr = ip_hdr0[:10] + struct.pack("!H", checksum(ip_hdr0)) + ip_hdr0[12:]
    udp_hdr = struct.pack("!HHHH", src_port, dst_port, udp_len, 0)
    ppp_ip = struct.pack("!H", 0x0021) + ip_hdr + udp_hdr + payload
    pppoe_hdr = struct.pack("!BBHH", 0x11, 0x00, 1, len(ppp_ip))
    eth_hdr = struct.pack("!6s6sH", b"\xff\xff\xff\xff\xff\xff", b"\x02\x00\x00\x00\x00\x01", 0x8864)
    try:
        pkt_sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
        pkt_sock.bind((ifname, 0))
        pkt_sock.send(eth_hdr + pppoe_hdr + ppp_ip)
        pkt_sock.close()
    except OSError:
        pass

def send_delayed_udp(sock, reply, ancdata, peer, delay_s):
    time.sleep(delay_s)
    try:
        sock.sendmsg([reply], ancdata, 0, peer)
    except OSError:
        pass

icmp_raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
icmp_raw.setsockopt(socket.IPPROTO_IP, socket.IP_PKTINFO, 1)
icmp_raw.setblocking(False)
sel.register(icmp_raw, selectors.EVENT_READ, ("icmp", None))
sockets.append(icmp_raw)

print("READY", flush=True)
while True:
    for key, _ in sel.select():
        kind, meta = key.data
        s = key.fileobj
        if kind == "tcp_accept":
            conn, peer = s.accept()
            conn.setblocking(False)
            conn.sendall(f"{peer[0]}:{peer[1]}\n".encode())
            sel.register(conn, selectors.EVENT_READ, ("tcp_conn", peer))
        elif kind == "tcp_conn":
            data = s.recv(1024)
            if not data:
                sel.unregister(s)
                s.close()
            else:
                s.sendall(f"{meta[0]}:{meta[1]}:{data.decode(errors='replace')}".encode())
        elif kind == "udp":
            data, ancdata, _, peer = s.recvmsg(2048, 256)
            reply = f"{peer[0]}:{peer[1]}:{data.decode(errors='replace')}".encode()
            s.sendmsg([reply], ancdata, 0, peer)
        elif kind == "ecmp_udp":
            data, ancdata, _, peer = s.recvmsg(2048, 256)
            sport = peer[1]
            if sport == 7030:
                continue
            delay = 0.015 if 7020 <= sport <= 7027 else 0.090
            reply = f"{peer[0]}:{peer[1]}:{data.decode(errors='replace')}".encode()
            if data.startswith(b"4in6"):
                threading.Thread(
                    target=send_delayed_4in6_udp,
                    args=(peer[0], peer[1], "198.51.100.1", 9210, reply, 0.065),
                    daemon=True,
                ).start()
            elif data.startswith(b"pppoe"):
                threading.Thread(
                    target=send_delayed_pppoe_udp,
                    args=("veth-w-pppoe", peer[0], peer[1], "198.51.100.1", 9210, reply, 0.065),
                    daemon=True,
                ).start()
            else:
                threading.Thread(
                    target=send_delayed_udp,
                    args=(s, reply, ancdata, peer, delay),
                    daemon=True,
                ).start()
        elif kind == "ecmp_hyst":
            data, ancdata, _, peer = s.recvmsg(2048, 256)
            delay = 0.065 if data.startswith(b"slow") else 0.002
            reply = f"{peer[0]}:{peer[1]}:{data.decode(errors='replace')}".encode()
            threading.Thread(
                target=send_delayed_udp,
                args=(s, reply, ancdata, peer, delay),
                daemon=True,
            ).start()
        elif kind == "ecmp_tcp":
            pkt, _ = s.recvfrom(2048)
            ihl = (pkt[0] & 0x0f) * 4
            if len(pkt) < ihl + 20:
                continue
            src_ip = socket.inet_ntoa(pkt[12:16])
            dst_ip = socket.inet_ntoa(pkt[16:20])
            sport, dport, cseq, _, off_r, flags = struct.unpack("!HHIIBB", pkt[ihl:ihl + 14])
            if dst_ip != "198.51.100.1" or dport != 9210 or (flags & 0x17) != 0x02:
                continue
            # Fast tier {7000..7007}: 15ms; slow tier {7008..7029}: 90ms; 7030: blackhole
            if sport == 7030:
                continue
            delay = 0.015 if 7000 <= sport <= 7007 else 0.090
            threading.Thread(
                target=send_delayed_synack,
                args=(src_ip, sport, dst_ip, dport, cseq, delay),
                daemon=True,
            ).start()
        elif kind == "icmp":
            pkt, ancdata, _, peer = s.recvmsg(2048, 256)
            ihl = (pkt[0] & 0x0f) * 4
            src_ip = socket.inet_ntoa(pkt[12:16])
            icmp_pkt = pkt[ihl:]
            if len(icmp_pkt) < 8 or icmp_pkt[0] not in (8, 13):
                continue
            itype, _, _, ident, seq = struct.unpack("!BBHHH", icmp_pkt[:8])
            print(json.dumps({"icmp": {"type": itype, "src_ip": src_ip, "id": ident, "seq": seq}}), flush=True)
            if itype == 8:
                reply = struct.pack("!BBHHH", 0, 0, 0, ident, seq) + icmp_pkt[8:]
                reply = reply[:2] + struct.pack("!H", checksum(reply)) + reply[4:]
                s.sendmsg([reply], ancdata, 0, (src_ip, 0))
'''

LAN_WORKER = r'''
from concurrent.futures import ThreadPoolExecutor
import errno, json, socket, struct, sys, threading, time

def checksum(data):
    if len(data) % 2:
        data += b"\0"
    acc = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while acc >> 16:
        acc = (acc & 0xffff) + (acc >> 16)
    return (~acc) & 0xffff

open_tcp = []
open_udp = None

def recv_line(sock):
    buf = bytearray()
    while True:
        ch = sock.recv(1)
        if not ch:
            raise EOFError("unexpected EOF")
        if ch == b"\n":
            return buf.decode()
        buf.extend(ch)

for line in sys.stdin:
    req = json.loads(line)
    op = req["op"]
    if op == "tcp_open":
        n, host, port = req["n"], req["host"], req["port"]
        bar = threading.Barrier(n)
        def worker(i):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(2.0)
            bar.wait()
            s.connect((host, port))
            peer_info = recv_line(s)
            ip_str, p_str = peer_info.split(":")
            return s, [ip_str, int(p_str)]
        with ThreadPoolExecutor(max_workers=n) as pool:
            results = list(pool.map(worker, range(n)))
        for s, _ in results:
            open_tcp.append(s)
        print(json.dumps([r[1] for r in results]), flush=True)
    elif op == "tcp_ping":
        idx = req["idx"]
        s = open_tcp[idx]
        s.sendall(b"keepalive\n")
        resp = recv_line(s).strip()
        ip_str, p_str, msg = resp.split(":", 2)
        print(json.dumps({"ip": ip_str, "port": int(p_str), "msg": msg}), flush=True)
    elif op == "tcp_close_all":
        for s in open_tcp:
            s.close()
        open_tcp.clear()
        print(json.dumps({"closed": True}), flush=True)
    elif op == "udp_burst":
        n, host, port, timeout = req["n"], req["host"], req["port"], req.get("timeout", 0.6)
        bar = threading.Barrier(n)
        def uwork(i):
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            u.settimeout(timeout)
            try:
                if "source" in req:
                    u.bind(("", req["source"] + i))
                bar.wait()
                u.sendto(f"u{i}".encode(), (host, port))
                data, _ = u.recvfrom(512)
                ip_str, p_str, msg = data.decode().split(":", 2)
                return {"ok": True, "ip": ip_str, "port": int(p_str), "msg": msg}
            except TimeoutError:
                return {"ok": False, "err": "TIMEOUT"}
            except PermissionError as exc:
                return {"ok": False, "err": f"EPERM:{exc.errno}"}
            finally:
                u.close()
        with ThreadPoolExecutor(max_workers=n) as pool:
            out = list(pool.map(uwork, range(n)))
        print(json.dumps(out), flush=True)
    elif op == "udp_eim":
        targets = req["targets"]
        timeout = req.get("timeout", 0.6)
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.settimeout(timeout)
        results = []
        try:
            if "source" in req:
                u.bind(("", req["source"]))
            for idx, (host, port) in enumerate(targets):
                try:
                    u.sendto(f"e{idx}".encode(), (host, port))
                    data, _ = u.recvfrom(512)
                    ip_str, p_str, msg = data.decode().split(":", 2)
                    results.append({"ok": True, "ip": ip_str, "port": int(p_str), "msg": msg})
                except TimeoutError:
                    results.append({"ok": False, "err": "TIMEOUT"})
                except PermissionError as exc:
                    results.append({"ok": False, "err": f"EPERM:{exc.errno}"})
        finally:
            u.close()
        print(json.dumps(results), flush=True)
    elif op == "udp_open_one":
        if open_udp is not None:
            open_udp.close()
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.settimeout(req.get("timeout", 0.6))
        u.bind(("", req["source"]))
        u.sendto(b"open", (req["host"], req["port"]))
        data, _ = u.recvfrom(512)
        ip_str, p_str, msg = data.decode().split(":", 2)
        open_udp = u
        print(json.dumps({"ok": True, "ip": ip_str, "port": int(p_str), "msg": msg}), flush=True)
    elif op == "udp_recv_check":
        open_udp.settimeout(req.get("timeout", 0.25))
        try:
            data, peer = open_udp.recvfrom(512)
            res = {"received": True, "peer": list(peer), "len": len(data)}
        except TimeoutError:
            res = {"received": False}
        finally:
            open_udp.close()
            open_udp = None
        print(json.dumps(res), flush=True)
    elif op == "icmp_echo":
        host, ids = req["host"], req["ids"]
        req_type = req.get("type", 8)
        rep_type = req.get("reply_type", 0)
        raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        raw.settimeout(1.0)
        got = []
        try:
            for seq, ident in enumerate(ids, 1):
                body = struct.pack("!III", 0, 0, 0) if req_type == 13 else f"ping-{ident}".encode()
                pkt = struct.pack("!BBHHH", req_type, 0, 0, ident, seq) + body
                pkt = pkt[:2] + struct.pack("!H", checksum(pkt)) + pkt[4:]
                raw.sendto(pkt, (host, 0))
                deadline = time.monotonic() + 1.0
                while time.monotonic() < deadline:
                    rx, _ = raw.recvfrom(2048)
                    ihl = (rx[0] & 0x0f) * 4
                    icmp_rx = rx[ihl:]
                    if len(icmp_rx) >= 8 and icmp_rx[0] == rep_type:
                        _, _, _, rid, rseq = struct.unpack("!BBHHH", icmp_rx[:8])
                        if rid == ident and rseq == seq:
                            got.append(rid)
                            break
        finally:
            raw.close()
        print(json.dumps(got), flush=True)
    elif op == "tcp_probe_once":
        host, port, timeout = req["host"], req["port"], req.get("timeout", 1.5)
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        s.settimeout(timeout)
        t0 = time.monotonic()
        try:
            s.connect((host, port))
            dt_ms = round((time.monotonic() - t0) * 1000.0, 2)
            res = {"ok": True, "rtt_ms": dt_ms}
        except OSError as exc:
            res = {"ok": False, "err": type(exc).__name__}
        finally:
            s.close()
        print(json.dumps(res), flush=True)
    elif op == "udp_probe_once":
        host, port, timeout = req["host"], req["port"], req.get("timeout", 1.5)
        payload = req.get("payload", "uprobe").encode()
        count = req.get("count", 1)
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.settimeout(timeout)
        if "source" in req:
            u.bind(("", req["source"]))
        t0 = time.monotonic()
        try:
            for idx in range(count):
                if idx > 0:
                    time.sleep(0.005)
                u.sendto(payload, (host, port))
            data, _ = u.recvfrom(512)
            dt_ms = round((time.monotonic() - t0) * 1000.0, 2)
            ip_str, p_str, _ = data.decode().split(":", 2)
            res = {"ok": True, "ip": ip_str, "port": int(p_str), "rtt_ms": dt_ms}
        except OSError as exc:
            res = {"ok": False, "err": type(exc).__name__}
        finally:
            u.close()
        print(json.dumps(res), flush=True)
    elif op == "quit":
        print(json.dumps({"quit": True}), flush=True)
        break
'''


DUMP_PROBE = r'''
import importlib.util, json, struct, subprocess, sys

spec = importlib.util.spec_from_file_location("ctl", sys.argv[1])
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
mutate = json.loads(sys.argv[2])

fid = m.GenlClient().get_family_id()
# A fresh socket: an earlier large recv would grow the first batch to 32 KiB.
c = m.GenlClient()
seq = 1
genl = struct.pack("=BBH", m.PSNAT_CMD_GET_POLICY, m.PSNAT_GENL_VERSION, 0)
c.sock.sendall(struct.pack("=IHHII", 20, fid, m.NLM_F_REQUEST | m.NLM_F_DUMP,
                           seq, c.pid) + genl)
names, intr, done, first = [], False, False, True
while not done:
    data = c.sock.recv(65536)
    pos = 0
    while pos + 16 <= len(data):
        ln, typ, flags, s, _ = struct.unpack_from("=IHHII", data, pos)
        body = data[pos + 16:pos + ln]
        pos += m.nla_align(ln)
        if s != seq:
            continue
        intr |= bool(flags & m.NLM_F_DUMP_INTR)
        if typ in (m.NLMSG_DONE, m.NLMSG_ERROR):
            done = True
            break
        name = m.parse_nlas(body[4:]).get(m.PSNAT_ATTR_IFNAME, b"")
        names.append(name.rstrip(b"\0").decode())
    # The first batch (~4 KiB) is built at sendmsg; later batches and DONE
    # are built on recv, so a change here lands mid-dump.
    if first and mutate:
        subprocess.run(mutate, check=True, capture_output=True)
    first = False
print(json.dumps({"count": len(names), "unique": len(set(names)), "intr": intr}))
'''


def udp(ns, addr):
    # A socket stays in its creation namespace after restoring the caller.
    with open("/proc/self/ns/net", "rb") as current, open("/run/netns/" + ns, "rb") as target:
        os.setns(target.fileno(), 0)
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.bind(addr)
            sock.settimeout(0.5)
            return sock
        finally:
            os.setns(current.fileno(), 0)


def expect_timeout(sock):
    try:
        packet = sock.recvfrom(1024)
    except socket.timeout:
        return
    raise RuntimeError(f"unexpected inbound datagram {packet}")


def test_udp_eif():
    """Send a first packet from an unrelated WAN IP and port to a live binding."""
    policy = ("set", "--ifname", "veth-mape", "--masquerade", "--ports", "31100-31101")
    check(run_ctl("ns_router", *policy, "--eif")[0] != 0, "EIF requires EIM")
    with udp("ns_wan", ("198.51.100.1", 9370)) as primary, \
         udp("ns_wan", ("198.51.100.2", 9371)) as alternate, \
         udp("ns_wan", ("198.51.100.2", 9372)) as other:
        for enabled in (False, True):
            flags = ["--eim", "--ecmp"]
            if enabled:
                flags.append("--eif")
            rc, out, err = run_ctl("ns_router", *policy, *flags)
            check(rc == 0 and json.loads(out)["eif_udp"] == enabled, (rc, out, err))
            with udp("ns_lan", ("10.0.0.2", 31100 + int(enabled))) as client:
                client.sendto(b"out", primary.getsockname())
                data, public = primary.recvfrom(1024)
                check(data == b"out" and public == ("100.64.0.2", 31100 + int(enabled)), public)
                alternate.sendto(b"new", public)
                if not enabled:
                    expect_timeout(client)
                    continue
                check(client.recvfrom(1024) == (b"new", alternate.getsockname()), "EIF failed")
                client.sendto(b"same", other.getsockname())
                check(other.recvfrom(1024) == (b"same", public), "EIM changed")
                # A second LAN host uses the same port towards a different peer.
                # Ordinary SNAT can share it, but an EIF reverse lookup cannot.
                netns_exec("ns_lan", ["ip", "addr", "add", "10.0.0.3/24", "dev", "veth-lan"])
                try:
                    with udp("ns_lan", ("10.0.0.3", 31101)) as second, \
                         udp("ns_wan", ("198.51.100.2", 9374)) as third, \
                         udp("ns_wan", ("198.51.100.1", 9375)) as distinct:
                        second.sendto(b"second", distinct.getsockname())
                        data, public2 = distinct.recvfrom(1024)
                        check(data == b"second" and public2 != public, "ambiguous public port")
                        third.sendto(b"one", public)
                        third.sendto(b"two", public2)
                        check(client.recv(64) == b"one" and second.recv(64) == b"two", "wrong owner")
                        # Both ports are owned. A third endpoint still gets ordinary
                        # SNAT, and new inbound traffic stays with the owner.
                        with udp("ns_lan", ("10.0.0.2", 31105)) as shared, \
                             udp("ns_wan", ("198.51.100.2", 9376)) as unknown:
                            shared.sendto(b"shared", other.getsockname())
                            check(other.recvfrom(1024) == (b"shared", public2), "no shared port")
                            other.sendto(b"reply", public2)
                            check(shared.recvfrom(1024) == (b"reply", other.getsockname()), "shared reply")
                            unknown.sendto(b"owner", public2)
                            check(second.recvfrom(1024) == (b"owner", unknown.getsockname()), "owner lost")
                            expect_timeout(shared)
                finally:
                    netns_exec("ns_lan", ["ip", "addr", "del", "10.0.0.3/24", "dev", "veth-lan"])
                check(run_ctl("ns_router", *policy, "--eim")[0] == 0, "disable EIF")
                with udp("ns_wan", ("198.51.100.2", 9373)) as fresh:
                    fresh.sendto(b"closed", public)
                    expect_timeout(client)
    check(run_ctl("ns_router", "del", "--ifname", "veth-mape")[0] == 0, "cleanup EIF")
    print("PASS: UDP EIM + ECMP, optional EIF, new source IP and port, policy revocation")


def test_udp_eif_lifetime():
    """Mapping lifetime, router-owned ports and loss of the public address."""
    policy = ("set", "--ifname", "veth-mape", "--masquerade", "--ports", "31200-31231",
              "--eim", "--eif")
    timeout = "net.netfilter.nf_conntrack_udp_timeout"
    old_ip, new_ip = "100.64.0.2", "100.64.0.3"

    def wan(port):
        return udp("ns_wan", ("198.51.100.2", port))

    def lan(port):
        return udp("ns_lan", ("10.0.0.2", port))

    def readdress(old, new):
        netns_exec("ns_router", ["ip", "addr", "del", old + "/24", "dev", "veth-mape"])
        netns_exec("ns_router", ["ip", "addr", "add", new + "/24", "dev", "veth-mape"])
        netns_exec("ns_router", ["ip", "route", "replace", "198.51.100.0/24",
                                 "via", "100.64.0.1", "dev", "veth-mape"])

    def opened(client, remote):
        client.sendto(b"open", remote.getsockname())
        data, public = remote.recvfrom(1024)
        check(data == b"open", data)
        return public

    saved = netns_exec("ns_router", ["sysctl", "-n", timeout]).stdout.decode().strip()
    # Unreplied outbound flows now expire after one second.
    netns_exec("ns_router", ["sysctl", "-q", "-w", timeout + "=1"])
    try:
        rc, _, err = run_ctl("ns_router", *policy)
        check(rc == 0, err)

        # 1. An answered inbound flow outlives the outbound flow that opened the
        #    mapping. A remote host that nobody answers must not have that effect.
        with lan(31200) as client, lan(31201) as silent, wan(9380) as stun, \
             wan(9381) as peer, wan(9382) as flood, wan(9383) as late:
            public, quiet = opened(client, stun), opened(silent, stun)
            check(public == (old_ip, 31200) and quiet == (old_ip, 31201), (public, quiet))
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                peer.sendto(b"in", public)
                check(client.recvfrom(1024) == (b"in", peer.getsockname()), "inbound flow lost")
                client.sendto(b"answer", peer.getsockname())
                check(peer.recvfrom(1024) == (b"answer", public), "answer not translated")
                flood.sendto(b"flood", quiet)
                time.sleep(0.2)
            late.sendto(b"late", public)
            check(client.recvfrom(1024) == (b"late", late.getsockname()),
                  "mapping expired under a live inbound flow")
            silent.setblocking(False)
            try:
                while silent.recv(64) == b"flood":
                    pass
            except BlockingIOError:
                pass
            silent.settimeout(0.5)
            late.sendto(b"late", quiet)
            expect_timeout(silent)

            # 2. Address loss retires inbound flows too. The next packet must use
            #    the new address instead of the translation of the old one.
            readdress(old_ip, new_ip)
            try:
                client.sendto(b"moved", peer.getsockname())
                data, moved = peer.recvfrom(1024)
                check(data == b"moved" and moved[0] == new_ip, moved)
            finally:
                readdress(new_ip, old_ip)

        # 3. Ports of router services are neither mapped nor redirected, whether
        #    the service was there first or started after the mapping.
        with udp("ns_router", (old_ip, 31210)) as service, lan(31210) as client, \
             lan(31211) as early, wan(9384) as remote, wan(9385) as visitor:
            # Open 31211 first: client gets a random port, which could be this one.
            check(opened(early, remote) == (old_ip, 31211), "source port not preserved")
            check(opened(client, remote)[1] != 31210, "mapped a router service port")
            visitor.sendto(b"service", (old_ip, 31210))
            check(service.recvfrom(1024) == (b"service", visitor.getsockname()), "service lost traffic")
            with udp("ns_router", ("0.0.0.0", 31211)) as started:
                visitor.sendto(b"started", (old_ip, 31211))
                check(started.recvfrom(1024) == (b"started", visitor.getsockname()),
                      "mapping kept traffic of a new service")
                expect_timeout(early)

                # 4. Once its flows are gone, the endpoint has to leave that port
                #    and must use one new port for all destinations.
                time.sleep(2)
                with wan(9386) as r1, wan(9387) as r2, wan(9388) as r3:
                    seen = {opened(early, r) for r in (r1, r2, r3)}
                check(len(seen) == 1 and seen.pop()[1] != 31211, "binding did not move as one")
    finally:
        netns_exec("ns_router", ["sysctl", "-q", "-w", f"{timeout}={saved}"])
    check(run_ctl("ns_router", "del", "--ifname", "veth-mape")[0] == 0, "cleanup EIF lifetime")
    print("PASS: UDP EIF mapping lifetime, address change, router services, port rebinding")


@contextlib.contextmanager
def in_cgroup(root, path):
    """Sockets keep the cgroup of the process that creates them."""
    with open("/proc/self/cgroup") as f:
        home = next(line[3:].strip() for line in f if line.startswith("0::"))
    pid = str(os.getpid())
    (root / path / "cgroup.procs").write_text(pid)
    try:
        yield
    finally:
        (root / home.lstrip("/") / "cgroup.procs").write_text(pid)


def test_udp_eif_services(root):
    """EIF for the sockets of listed router services, and for no others."""
    base = ("set", "--ifname", "veth-mape", "--masquerade", "--ports", "31300-31331",
            "--eim", "--ecmp")
    wan_ip = "100.64.0.2"
    # In a container, the kernel sees more in front of the path than the test does.
    prefix = os.environ.get("PSNAT_TEST_CGROUP_PREFIX", "") + "services/"
    listed = f"{prefix}foo,{prefix}proxy"
    longest = "x" * (255 - len(prefix))
    for path in ("proxy/instance1", "proxy2/instance1",
                 f"{longest}/instance1", f"{longest}y/instance1"):
        # An earlier run in the same VM leaves its cgroups behind.
        (root / "services" / path).mkdir(parents=True, exist_ok=True)

    def wan(port):
        return udp("ns_wan", ("198.51.100.2", port))

    def service(name, port):
        with in_cgroup(root, f"services/{name}/instance1"):
            return udp("ns_router", ("0.0.0.0", port))

    def opened(sock, remote):
        sock.sendto(b"open", remote.getsockname())
        data, public = remote.recvfrom(1024)
        check(data == b"open" and public[0] == wan_ip, (data, public))
        return public

    check(run_ctl("ns_router", *base, "--eif-cgroups", listed)[0] != 0, "services require EIF")
    for bad in ("", "/services/proxy", "services//proxy", "services/proxy,", "a" * 256):
        check(run_ctl("ns_router", *base, "--eif", "--eif-cgroups", bad)[0] != 0, bad)
    rc, out, err = run_ctl("ns_router", *base, "--eif", "--eif-cgroups", listed)
    check(rc == 0 and json.loads(out)["eif_cgroups"] == listed.split(","), (rc, out, err))
    rc, out, err = run_ctl("ns_router", "get", "--ifname", "veth-mape")
    check(rc == 0 and json.loads(out)["eif_cgroups"] == listed.split(","), (rc, out, err))

    with wan(9400) as stun, wan(53) as dns:
        # 1. A free source port is kept. One outside the pool is translated. Both
        #    receive from any remote host and answer from the public endpoint.
        for number, port in enumerate((31300, 40000)):
            with service("proxy", port) as proxy, wan(9401 + number) as visitor:
                public = opened(proxy, stun)
                check((public[1] == port) == (port == 31300), public)
                check(31300 <= public[1] <= 31331, public)
                for data in (b"new", b"again"):
                    visitor.sendto(data, public)
                    check(proxy.recvfrom(1024) == (data, visitor.getsockname()), "service EIF failed")
                proxy.sendto(b"answer", visitor.getsockname())
                check(visitor.recvfrom(1024) == (b"answer", public), "answer not translated")
                visitor.sendto(b"more", public)
                check(proxy.recvfrom(1024) == (b"more", visitor.getsockname()), "answered flow failed")

        # 2. Other router sockets stay closed, also when the names share a prefix.
        #    A socket that only sent DNS queries stays closed too.
        with service("proxy2", 31303) as other, udp("ns_router", ("0.0.0.0", 31304)) as plain, \
             service("proxy", 31305) as resolver, wan(9403) as visitor:
            for sock, remote in ((other, stun), (plain, stun), (resolver, dns)):
                visitor.sendto(b"closed", opened(sock, remote))
                expect_timeout(sock)

        # 3. A program that takes over the port of a service gets none of its
        #    traffic, whether or not the port was translated. That includes remote
        #    hosts that have a conntrack entry from the time of the service.
        for number, port in enumerate((31306, 40001)):
            with wan(9410 + number) as fresh, wan(9420 + number) as known, \
                 wan(9430 + number) as answered:
                with service("proxy", port) as proxy:
                    public = opened(proxy, stun)
                    for remote in (known, answered):
                        remote.sendto(b"early", public)
                        check(proxy.recvfrom(1024) == (b"early", remote.getsockname()), "early packet")
                    proxy.sendto(b"answer", answered.getsockname())
                    check(answered.recvfrom(1024) == (b"answer", public), "early answer")
                with udp("ns_router", ("0.0.0.0", port)) as heir:
                    # The first packet drops the entry, the second starts a new one.
                    for remote in (fresh, known, answered) * 2:
                        remote.sendto(b"stale", public)
                    expect_timeout(heir)

        # 4. A later socket of the same service has to open the port itself. One
        #    that only sends DNS queries does not. Any other packet is enough, even
        #    in a flow that conntrack still has from the previous socket.
        with wan(9440) as visitor:
            with service("proxy", 31308) as proxy:
                public = opened(proxy, stun)
                visitor.sendto(b"early", public)
                check(proxy.recvfrom(1024)[0] == b"early", "early packet")
            with service("proxy", 31308) as resolver, wan(9441) as fresh:
                check(opened(resolver, dns) == public, "public endpoint changed")
                for remote in (visitor, fresh) * 2:
                    remote.sendto(b"closed", public)
                expect_timeout(resolver)
                check(opened(resolver, stun) == public, "public endpoint changed")
                visitor.sendto(b"open", public)
                check(resolver.recvfrom(1024) == (b"open", visitor.getsockname()), "port not reopened")

        # 5. Taking the service off the list closes its mapping at once, also for
        #    remote hosts that already got through.
        with service("proxy", 31307) as proxy, wan(9450) as known, wan(9451) as fresh:
            public = opened(proxy, stun)
            known.sendto(b"early", public)
            check(proxy.recvfrom(1024)[0] == b"early", "early packet")
            check(run_ctl("ns_router", *base, "--eif", "--eif-cgroups", f"{prefix}foo")[0] == 0, "update list")
            for remote in (known, fresh) * 2:
                remote.sendto(b"revoked", public)
            expect_timeout(proxy)

        # 6. The longest entry matches its service and not a longer name.
        check(run_ctl("ns_router", *base, "--eif", "--eif-cgroups", prefix + longest)[0] == 0, "longest entry")
        with service(longest, 31309) as proxy, service(longest + "y", 31311) as other, \
             wan(9460) as visitor:
            visitor.sendto(b"long", opened(proxy, stun))
            check(proxy.recvfrom(1024)[0] == b"long", "longest entry failed")
            visitor.sendto(b"closed", opened(other, stun))
            expect_timeout(other)

    # 7. A tunnel is not part of the service whose packet it carries, so it keeps
    #    the port it listens on. The pool is new, so nothing else holds that port.
    check(run_ctl("ns_router", "set", "--ifname", "veth-mape", "--masquerade", "--ports", "31340-31343",
                  "--eim", "--eif", "--eif-cgroups", listed)[0] == 0, "tunnel policy")
    if netns_exec("ns_router", ["ip", "link", "add", "vx-eif", "type", "vxlan", "id", "7",
                                "remote", "198.51.100.2", "dstport", "31340",
                                "srcport", "31340", "31341"], check_rc=False).returncode:
        print("SKIP: no VXLAN support, tunnel ports not tested")
    else:
        # Neighbor discovery would send the first outer packet instead.
        netns_exec("ns_router", ["sysctl", "-q", "-w", "net.ipv6.conf.vx-eif.disable_ipv6=1"], check_rc=False)
        netns_exec("ns_router", ["ip", "addr", "add", "192.0.2.1/24", "dev", "vx-eif"])
        netns_exec("ns_router", ["ip", "link", "set", "vx-eif", "up"])
        netns_exec("ns_router", ["ip", "neigh", "add", "192.0.2.2", "lladdr", "02:00:00:00:00:02",
                                 "dev", "vx-eif", "nud", "permanent"])
        with wan(31340) as peer, service("proxy", 31312) as proxy:
            proxy.sendto(b"inner", ("192.0.2.2", 9470))
            data, public = peer.recvfrom(2048)
            check(data.endswith(b"inner") and public == (wan_ip, 31340), (data, public))
        netns_exec("ns_router", ["ip", "link", "del", "vx-eif"])
    check(run_ctl("ns_router", "del", "--ifname", "veth-mape")[0] == 0, "cleanup EIF services")
    print("PASS: UDP EIF for listed router services, DNS exclusion, port takeover, revocation, tunnels")


def main():
    if sys.argv[1:] != ["--isolated"]:
        probe = subprocess.run(ctl_argv("stats"),
                               capture_output=True, text=True)
        if probe.returncode == 2:
            print("SKIP: psnat Generic Netlink family is not loaded on this kernel; "
                  "run on a disposable test VM/router kernel with psnat.ko inserted.")
            return 0
        os.execvp("unshare", ["unshare", "--net", "--mount", sys.executable, __file__, "--isolated"])

    check(os.readlink("/proc/self/ns/net") != os.readlink("/proc/1/ns/net"),
          "refusing to run in initial netns")

    os.makedirs("/run/netns", exist_ok=True)
    run_cmd(["mount", "-t", "tmpfs", "tmpfs", "/run/netns"])

    namespaces = ("ns_lan", "ns_router", "ns_wan")
    wan_proc = None
    lan_proc = None
    try:
        for ns in namespaces:
            run_cmd(["ip", "netns", "add", ns])
            netns_exec(ns, ["ip", "link", "set", "lo", "up"])

        # Wire ns_lan <-> ns_router <-> ns_wan.
        netns_exec("ns_router", ["ip", "link", "add", "veth-r-lan", "type", "veth", "peer", "name", "veth-lan"])
        netns_exec("ns_router", ["ip", "link", "set", "veth-lan", "netns", "ns_lan"])
        netns_exec("ns_router", ["ip", "link", "add", "veth-mape", "type", "veth", "peer", "name", "veth-w-mape"])
        netns_exec("ns_router", ["ip", "link", "set", "veth-w-mape", "netns", "ns_wan"])
        netns_exec("ns_router", ["ip", "link", "add", "veth-bypass", "type", "veth", "peer", "name", "veth-w-bp"])
        netns_exec("ns_router", ["ip", "link", "set", "veth-w-bp", "netns", "ns_wan"])

        netns_exec("ns_lan", ["ip", "addr", "add", "10.0.0.2/24", "dev", "veth-lan"])
        netns_exec("ns_lan", ["ip", "link", "set", "veth-lan", "up"])
        netns_exec("ns_lan", ["ip", "route", "add", "default", "via", "10.0.0.1"])

        netns_exec("ns_router", ["ip", "addr", "add", "10.0.0.1/24", "dev", "veth-r-lan"])
        netns_exec("ns_router", ["ip", "link", "set", "veth-r-lan", "up"])
        netns_exec("ns_router", ["ip", "addr", "add", "100.64.0.2/24", "dev", "veth-mape"])
        netns_exec("ns_router", ["ip", "link", "set", "veth-mape", "up"])
        netns_exec("ns_router", ["ip", "addr", "add", "100.64.1.2/24", "dev", "veth-bypass"])
        netns_exec("ns_router", ["ip", "link", "set", "veth-bypass", "up"])
        netns_exec("ns_router", ["ip", "route", "add", "198.51.100.0/24", "via", "100.64.0.1", "dev", "veth-mape"])
        netns_exec("ns_router", ["ip", "route", "add", "203.0.113.0/24", "via", "100.64.1.1", "dev", "veth-bypass"])
        netns_exec("ns_router", ["sysctl", "-q", "-w", "net.ipv4.ip_forward=1"])

        netns_exec("ns_wan", ["ip", "addr", "add", "100.64.0.1/24", "dev", "veth-w-mape"])
        netns_exec("ns_wan", ["ip", "link", "set", "veth-w-mape", "up"])
        netns_exec("ns_wan", ["ip", "addr", "add", "100.64.1.1/24", "dev", "veth-w-bp"])
        netns_exec("ns_wan", ["ip", "link", "set", "veth-w-bp", "up"])
        netns_exec("ns_wan", ["ip", "addr", "add", "198.51.100.1/32", "dev", "lo"])
        netns_exec("ns_wan", ["ip", "addr", "add", "198.51.100.2/32", "dev", "lo"])
        netns_exec("ns_wan", ["ip", "addr", "add", "203.0.113.1/32", "dev", "lo"])
        netns_exec("ns_wan", ["ip", "route", "add", "192.0.2.0/24", "via", "100.64.0.2", "dev", "veth-w-mape"])
        netns_exec("ns_wan", ["ip", "route", "add", "203.0.113.99/32", "via", "100.64.1.2", "dev", "veth-w-bp"])
        netns_exec("ns_wan", ["sysctl", "-q", "-w", "net.ipv4.icmp_echo_ignore_all=1"])
        netns_exec("ns_wan", ["nft", "-f", "-"], input_bytes=b"""
table ip wan_ecmp {
    chain output {
        type filter hook output priority filter; policy accept;
        tcp sport 9210 meta mark != 0x42 drop
    }
}
""")

        # fw4-equivalent nftables table: trap IP on veth-mape (must be preempted),
        # normal SNAT on veth-bypass (must pass through untouched).
        netns_exec("ns_router", ["nft", "-f", "-"], input_bytes=b"""
table ip fw4_sim {
    chain srcnat {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "veth-mape" snat to 192.0.2.254
        oifname "veth-bypass" snat to 203.0.113.99
    }
}
""")

        wan_proc = subprocess.Popen(
            ["ip", "netns", "exec", "ns_wan", sys.executable, "-u", "-c", WAN_SERVER],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        check(wan_proc.stdout.readline().strip() == "READY", "WAN server failed to start")

        lan_proc = subprocess.Popen(
            ["ip", "netns", "exec", "ns_lan", sys.executable, "-u", "-c", LAN_WORKER],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )

        def lan_call(payload):
            lan_proc.stdin.write(json.dumps(payload) + "\n")
            lan_proc.stdin.flush()
            return json.loads(lan_proc.stdout.readline())

        def read_stats():
            rc, out, err = run_ctl("ns_router", "stats")
            check(rc == 0, err)
            return json.loads(out)

        def wait_unhook():
            deadline = time.monotonic() + 3
            while read_stats()["hook_registered"]:
                check(time.monotonic() < deadline, "idle NAT hook still registered")
                time.sleep(0.02)

        # The port bitmap must round-trip the set left after reservations.
        for spec, reserve, expected, count in (
                ("1250-1252", "1251", "1250,1252", 2),
                ("1-65535", "2-7,32768", "1,8-32767,32769-65535", 65528),
                ("1-65535", "", "1-65535", 65535)):
            key = ("--ifname", "test-wide")
            rc, _, err = run_ctl("ns_router", "set", *key, "--ip", "192.0.2.1",
                                 "--ports", spec, "--reserve", reserve)
            check(rc == 0, err)
            rc, out, err = run_ctl("ns_router", "get", *key, "--show-ports")
            check(rc == 0, err)
            detail = json.loads(out)
            check(detail["port_ranges"] == expected and detail["port_count"] == count, detail)
            check(detail["budget"] == min(count, 1024), detail)
        rc, out, err = run_ctl("ns_router", "get")
        check(rc == 0 and "port_ranges" not in json.loads(out)[0], (out, err))
        rc, _, err = run_ctl("ns_router", "del", "--ifname", "test-wide")
        check(rc == 0, err)

        for bad in (["--ifname", "bad:name"], ["--ifname", ".", "--budget", "1"],
                    ["--ifname", "valid", "--budget", "-1"],
                    ["--ifname", "valid", "--budget", "4294967296"]):
            rc, _, err = run_ctl("ns_router", "set", "--ip", "192.0.2.1", "--ports", "1234", *bad)
            check(rc != 0 and "Traceback" not in err, (bad, err))

        # SET without CAP_NET_ADMIN is refused with a clean error.
        refused = subprocess.run(
            ["ip", "netns", "exec", "ns_router", "setpriv", "--bounding-set=-net_admin",
             *ctl_argv("set", "--ifname", "refused", "--ip", "192.0.2.1",
                       "--ports", "1024-33760")],
            capture_output=True, text=True, timeout=20)
        check(refused.returncode != 0 and "Operation not permitted" in refused.stderr and
              "Traceback" not in refused.stderr, refused.stderr)

        # Policy dump spans several batches; a change between them must set
        # NLM_F_DUMP_INTR so clients discard the skipped/repeated listing.
        dump_names = [f"dump{i:03d}" for i in range(120)]
        for name in dump_names:
            rc, _, err = run_ctl("ns_router", "set", "--ifname", name,
                                 "--ip", "192.0.2.1", "--ports", "1234")
            check(rc == 0, err)

        def dump_probe(mutate):
            res = netns_exec("ns_router", [sys.executable, "-c", DUMP_PROBE, CTL,
                                           json.dumps(mutate)])
            return json.loads(res.stdout)

        quiet = dump_probe([])
        check(quiet == {"count": 120, "unique": 120, "intr": False}, quiet)
        racy = dump_probe(ctl_argv("set", "--ifname", "dump120",
                                   "--ip", "192.0.2.1", "--ports", "1234"))
        check(racy["intr"], racy)
        dump_names.append("dump120")
        rc, out, err = run_ctl("ns_router", "get")
        check(rc == 0, err)
        listed = [p.get("ifname") for p in json.loads(out)]
        check(sorted(listed) == dump_names, listed)
        for name in dump_names:
            rc, _, err = run_ctl("ns_router", "del", "--ifname", name)
            check(rc == 0, err)
        wait_unhook()

        rc, out, err = run_ctl("ns_router", "set", "--iface", "veth-mape",
                               "--ip", "192.0.2.1", "--ports", "1250,1252,2000-2031",
                               "--reserve", "1251")
        check(rc == 0, err)
        allowed_pool = {1250, 1252, *range(2000, 2032)}

        # 1. Bypass interface passes through untouched to nftables.
        bp = lan_call({"op": "udp_burst", "n": 1, "host": "203.0.113.1", "port": 9201})[0]
        check(bp["ok"] and bp["ip"] == "203.0.113.99", bp)

        # 2. 32-way concurrent UDP storm on veth-mape.
        udp32 = lan_call({"op": "udp_burst", "n": 32, "host": "198.51.100.1", "port": 9201})
        check(all(r["ok"] and r["ip"] == "192.0.2.1" for r in udp32),
              (udp32, run_ctl("ns_router", "stats")))
        udp_ports = [r["port"] for r in udp32]
        check(len(set(udp_ports)) == 32 and set(udp_ports).issubset(allowed_pool), udp_ports)

        # 3. 16-way concurrent TCP connections; keep open across hot policy replacement.
        tcp16 = lan_call({"op": "tcp_open", "n": 16, "host": "198.51.100.1", "port": 9200})
        check(all(ip == "192.0.2.1" for ip, _ in tcp16), tcp16)
        tcp_ports = [p for _, p in tcp16]
        check(len(set(tcp_ports)) == 16 and set(tcp_ports).issubset(allowed_pool), tcp16)

        # 4. ICMP Echo and Timestamp end-to-end with raw WAN ID verification.
        orig_ids = [1111, 2222, 3333, 4444]
        replies = lan_call({"op": "icmp_echo", "host": "198.51.100.1", "ids": orig_ids})
        check(replies == orig_ids, (replies, orig_ids))
        icmp_seen = [json.loads(wan_proc.stdout.readline())["icmp"] for _ in orig_ids]
        check(all(ev["type"] == 8 and ev["src_ip"] == "192.0.2.1" and ev["id"] in allowed_pool
                  for ev in icmp_seen), icmp_seen)

        ts_ids = [5555, 6666]
        ts_replies = lan_call({"op": "icmp_echo", "host": "198.51.100.1", "ids": ts_ids,
                               "type": 13, "reply_type": 14})
        check(ts_replies == ts_ids, (ts_replies, ts_ids))
        ts_seen = [json.loads(wan_proc.stdout.readline())["icmp"] for _ in ts_ids]
        check(all(ev["type"] == 13 and ev["src_ip"] == "192.0.2.1" and ev["id"] in allowed_pool
                  for ev in ts_seen), ts_seen)

        # 5. Atomic hot policy replacement -> tighten to 2 ports {1250, 1252} (1251 reserved).
        rc, _, err = run_ctl("ns_router", "set", "--iface", "veth-mape",
                             "--ip", "192.0.2.1", "--ports", "1250-1252",
                             "--reserve", "1251", "--budget", "4")
        check(rc == 0, err)

        # Established TCP connections must keep their original mapped tuples!
        ping = lan_call({"op": "tcp_ping", "idx": 0})
        check(ping["ip"] == "192.0.2.1" and ping["port"] == tcp_ports[0] and ping["msg"] == "keepalive", ping)
        lan_call({"op": "tcp_close_all"})

        # 6. Cross-block failover, exhaustion drop (no leak to 1251 or 192.0.2.254), endpoint reuse.
        f1 = lan_call({"op": "udp_burst", "n": 1, "host": "198.51.100.1", "port": 9202})[0]
        f2 = lan_call({"op": "udp_burst", "n": 1, "host": "198.51.100.1", "port": 9202})[0]
        check(f1["ok"] and f2["ok"] and f1["ip"] == "192.0.2.1" and f2["ip"] == "192.0.2.1", (f1, f2))
        check({f1["port"], f2["port"]} == {1250, 1252}, (f1, f2))

        f3 = lan_call({"op": "udp_burst", "n": 1, "host": "198.51.100.1", "port": 9202, "timeout": 0.25})[0]
        check(not f3["ok"], f"expected exhaustion drop, got {f3}")

        f4 = lan_call({"op": "udp_burst", "n": 1, "host": "198.51.100.1", "port": 9203})[0]
        check(f4["ok"] and f4["ip"] == "192.0.2.1" and f4["port"] in {1250, 1252}, f4)

        # 7. GET single & dump + NETDEV_UNREGISTER cleanup + reaper drain.
        rc, out, err = run_ctl("ns_router", "get", "--iface", "veth-mape", "--show-ports")
        check(rc == 0, err)
        pol = json.loads(out)
        check(pol["public_ip"] == "192.0.2.1" and pol["port_count"] == 2 and pol["budget"] == 2, pol)
        check(pol["port_ranges"] == "1250,1252", pol)

        rc, out, err = run_ctl("ns_router", "get")
        check(rc == 0 and len(json.loads(out)) == 1, (rc, out, err))

        netns_exec("ns_router", ["ip", "link", "del", "veth-mape"])
        rc, out, err = run_ctl("ns_router", "get")
        check(rc == 0 and json.loads(out) == [], (rc, out, err))
        wait_unhook()

        # 8. --ifname policy: install BEFORE netdev exists & survive recreation.
        rc, out, err = run_ctl("ns_router", "set", "--ifname", "veth-mape",
                               "--ip", "192.0.2.1", "--ports", "3000-3002",
                               "--reserve", "3002")
        check(rc == 0, err)
        rc, out, err = run_ctl("ns_router", "get", "--ifname", "veth-mape")
        check(rc == 0, err)
        pol_name = json.loads(out)
        check(pol_name.get("ifname") == "veth-mape" and pol_name["port_count"] == 2, pol_name)

        def setup_psnat_link():
            netns_exec("ns_router", ["ip", "link", "add", "veth-mape", "type", "veth", "peer", "name", "veth-w-mape"])
            netns_exec("ns_router", ["ip", "link", "set", "veth-w-mape", "netns", "ns_wan"])
            netns_exec("ns_router", ["ip", "addr", "add", "100.64.0.2/24", "dev", "veth-mape"])
            netns_exec("ns_router", ["ip", "link", "set", "veth-mape", "up"])
            netns_exec("ns_router", ["ip", "route", "add", "198.51.100.0/24", "via", "100.64.0.1", "dev", "veth-mape"])
            netns_exec("ns_wan", ["ip", "addr", "add", "100.64.0.1/24", "dev", "veth-w-mape"])
            netns_exec("ns_wan", ["ip", "link", "set", "veth-w-mape", "up"])
            netns_exec("ns_wan", ["ip", "route", "replace", "192.0.2.0/24", "via", "100.64.0.2", "dev", "veth-w-mape"])

        setup_psnat_link()
        u1 = lan_call({"op": "udp_burst", "n": 1, "host": "198.51.100.1", "port": 9201})[0]
        check(u1["ok"] and u1["ip"] == "192.0.2.1" and u1["port"] in {3000, 3001}, u1)

        # Delete and recreate with a new ifindex: ifname policy must persist and match.
        netns_exec("ns_router", ["ip", "link", "del", "veth-mape"])
        rc, out, err = run_ctl("ns_router", "get", "--ifname", "veth-mape")
        check(rc == 0 and json.loads(out).get("ifname") == "veth-mape", (rc, out, err))

        setup_psnat_link()
        u2 = lan_call({"op": "udp_burst", "n": 1, "host": "198.51.100.1", "port": 9201})[0]
        check(u2["ok"] and u2["ip"] == "192.0.2.1" and u2["port"] in {3000, 3001}, u2)

        rc, out, err = run_ctl("ns_router", "del", "--ifname", "veth-mape")
        check(rc == 0, err)
        rc, out, err = run_ctl("ns_router", "get")
        check(rc == 0 and json.loads(out) == [], (rc, out, err))

        # 9. Fill all 65 ports towards one endpoint. Wherever the random start
        # lands, the first 64 probes are busy; without a positive budget the
        # throttled continuation walks the 65th and reports exhaustion, while
        # an explicit budget of 64 stops short and reports a budget miss.
        wait_unhook()
        policy = ("set", "--iface", "veth-mape", "--ip", "192.0.2.1", "--ports", "4000-4064")
        rc, _, err = run_ctl("ns_router", *policy)
        check(rc == 0, err)
        udp = {"op": "udp_burst", "host": "198.51.100.1", "port": 9204, "timeout": 2}
        filled = lan_call(dict(udp, n=65, source=15000))
        check({r["port"] for r in filled if r["ok"]} == set(range(4000, 4065)), filled)
        time.sleep(0.2)  # let the per-policy continuation rate limit refill
        before = read_stats()
        check(not lan_call(dict(udp, n=1, source=15100, timeout=0.25))[0]["ok"],
              "expected exhaustion drop after continuation")
        resumed = read_stats()
        check(resumed["extended"] == before["extended"] + 1 and
              resumed["exhausted"] == before["exhausted"] + 1 and
              resumed["budget_miss"] == before["budget_miss"], resumed)

        rc, _, err = run_ctl("ns_router", *policy, "--budget", "64")
        check(rc == 0, err)
        check(not lan_call(dict(udp, n=1, source=15101, timeout=0.25))[0]["ok"], "expected budget drop")
        after = read_stats()
        check(after["extended"] == resumed["extended"] and
              after["budget_miss"] == resumed["budget_miss"] + 1, after)

        # Compete with an ifindex replacement. Either SET result is valid;
        # the removed device must never leave a policy or hook behind.
        with ThreadPoolExecutor(max_workers=1) as pool:
            setter = pool.submit(run_ctl, "ns_router", *policy)
            netns_exec("ns_router", ["ip", "link", "del", "veth-mape"])
            setter.result()
        rc, out, err = run_ctl("ns_router", "get")
        check(rc == 0 and json.loads(out) == [], (rc, out, err))
        wait_unhook()
        time.sleep(0.8)
        stats = read_stats()
        check(stats["selected"] >= 57 and stats["icmp_mapped"] >= 4, stats)
        check(stats["exhausted"] >= 1, stats)
        check(stats["active_claims"] == 0 and stats["claims_reaped"] >= 1, stats)

        # 10. Opt-in UDP Endpoint-Independent Mapping (--eim): CLI round-trip,
        # multi-destination port reuse, hot reservation migration, saturation
        # fallback without artificial exhaustion, and non-UDP isolation.
        setup_psnat_link()
        # Emulate fw4 without its optional blanket DNAT accept rule.
        rule = pathlib.Path(__file__).resolve().parents[1] / "openwrt/psnat/files/psnat-eif.nft"
        netns_exec("ns_router", ["nft", "-f", "-"], input_bytes=b"""
table inet eif_test {
    chain forward {
        type filter hook forward priority filter; policy drop;
        oifname "veth-mape" accept
        ct state established,related accept
""" + rule.read_bytes() + b"""
    }
}
""")
        try:
            test_udp_eif()
            test_udp_eif_lifetime()
            # Emulate a WAN zone that rejects new packets to the router.
            netns_exec("ns_router", ["nft", "-f", "-"], input_bytes=b"""
table inet eif_input_test {
    chain input {
        type filter hook input priority filter; policy drop;
        iifname != "veth-mape" accept
        ct state established,related accept
""" + rule.with_name("psnat-eif-input.nft").read_bytes() + b"""
    }
}
""")
            with tempfile.TemporaryDirectory() as cgroups:
                run_cmd(["mount", "-t", "cgroup2", "none", cgroups])
                try:
                    test_udp_eif_services(pathlib.Path(cgroups))
                finally:
                    run_cmd(["umount", cgroups])
        finally:
            netns_exec("ns_router", ["nft", "delete", "table", "inet", "eif_test"])
            netns_exec("ns_router", ["nft", "delete", "table", "inet", "eif_input_test"], check_rc=False)
        rc, out, err = run_ctl("ns_router", "set", "--ifname", "veth-mape",
                               "--ip", "192.0.2.1", "--ports", "6000-6063", "--eim")
        check(rc == 0 and json.loads(out).get("eim_udp") is True, (rc, out, err))
        rc, out, err = run_ctl("ns_router", "get", "--ifname", "veth-mape")
        check(rc == 0 and json.loads(out).get("eim_udp") is True, (rc, out, err))
        rc, _, _ = run_ctl("ns_router", "del", "--ifname", "veth-mape", "--eim")
        check(rc != 0, "del must reject --eim")
        rc, _, err = run_ctl("ns_router", "set", "--ifname", "veth-mape",
                             "--ip", "192.0.2.1", "--ports", "6000-6063")
        check(rc == 0, err)
        rc, out, err = run_ctl("ns_router", "get", "--ifname", "veth-mape")
        check(rc == 0 and json.loads(out).get("eim_udp") is False, (rc, out, err))
        rc, _, err = run_ctl("ns_router", "set", "--ifname", "veth-mape",
                             "--ip", "192.0.2.1", "--ports", "6000-6063", "--eim")
        check(rc == 0, err)

        eim_before = read_stats()
        s1 = lan_call({
            "op": "udp_eim", "source": 30001,
            "targets": [["198.51.100.1", 9201], ["198.51.100.2", 9201], ["198.51.100.1", 9202]],
        })
        check(all(r["ok"] and r["ip"] == "192.0.2.1" for r in s1), s1)
        p1 = s1[0]["port"]
        check(p1 in range(6000, 6064) and all(r["port"] == p1 for r in s1), s1)

        s2 = lan_call({
            "op": "udp_eim", "source": 30002,
            "targets": [["198.51.100.1", 9201], ["198.51.100.2", 9201], ["198.51.100.1", 9202]],
        })
        check(all(r["ok"] and r["ip"] == "192.0.2.1" for r in s2), s2)
        p2 = s2[0]["port"]
        check(p2 in range(6000, 6064) and p2 != p1 and all(r["port"] == p2 for r in s2), s2)

        # Port-Restricted Cone (no EIF): unsolicited inbound from another WAN IP drops.
        opened = lan_call({"op": "udp_open_one", "source": 30005, "host": "198.51.100.1", "port": 9201})
        check(opened["ok"] and opened["port"] in range(6000, 6064), opened)
        netns_exec("ns_wan", [sys.executable, "-c",
                              f"import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); "
                              f"s.bind(('198.51.100.2', 9299)); s.sendto(b'unsolicited', ('192.0.2.1', {opened['port']}))"])
        rx_unsolicited = lan_call({"op": "udp_recv_check", "timeout": 0.25})
        check(rx_unsolicited == {"received": False}, rx_unsolicited)

        eim_mid = read_stats()
        check(eim_mid["eim_misses"] >= eim_before["eim_misses"] + 2, eim_mid)
        check(eim_mid["eim_hits"] >= eim_before["eim_hits"] + 4, eim_mid)
        check(eim_mid["eim_active"] >= 2, eim_mid)

        # Hot policy replacement reserves p1: socket 30001 must migrate safely.
        rc, _, err = run_ctl("ns_router", "set", "--ifname", "veth-mape",
                             "--ip", "192.0.2.1", "--ports", "6000-6063",
                             "--reserve", str(p1), "--eim")
        check(rc == 0, err)
        s1_mig = lan_call({
            "op": "udp_eim", "source": 30001,
            "targets": [["198.51.100.1", 9204], ["198.51.100.1", 9205]],
        })
        check(all(r["ok"] and r["ip"] == "192.0.2.1" for r in s1_mig), s1_mig)
        p1_new = s1_mig[0]["port"]
        check(p1_new != p1 and p1_new in range(6000, 6064) and s1_mig[1]["port"] == p1_new, s1_mig)

        # Saturation fallback on a 2-port pool {5000, 5002} (5001 reserved).
        rc, _, err = run_ctl("ns_router", "set", "--ifname", "veth-mape",
                             "--ip", "192.0.2.1", "--ports", "5000-5002",
                             "--reserve", "5001", "--eim")
        check(rc == 0, err)
        a = lan_call({"op": "udp_eim", "source": 31001, "targets": [["198.51.100.1", 9201]]})[0]
        b = lan_call({"op": "udp_eim", "source": 31002, "targets": [["198.51.100.1", 9201]]})[0]
        check(a["ok"] and b["ok"] and {a["port"], b["port"]} == {5000, 5002}, (a, b))

        # Third socket to a distinct destination shares one of {5000, 5002} (Pass 2).
        c_ok = lan_call({"op": "udp_eim", "source": 31003, "targets": [["198.51.100.1", 9202]]})[0]
        check(c_ok["ok"] and c_ok["ip"] == "192.0.2.1" and c_ok["port"] in {5000, 5002}, c_ok)

        # Same third socket to saturated 9201 drops cleanly with conflict + exhausted.
        sat_before = read_stats()
        c_drop = lan_call({"op": "udp_eim", "source": 31003, "targets": [["198.51.100.1", 9201]], "timeout": 0.25})[0]
        check(not c_drop["ok"], f"expected saturation drop on 9201, got {c_drop}")
        sat_after = read_stats()
        check(sat_after["eim_conflicts"] >= sat_before["eim_conflicts"] + 1, sat_after)
        check(sat_after["exhausted"] >= sat_before["exhausted"] + 1, sat_after)

        # Socket 31001 still hits its sticky EIM port a["port"] for a new destination.
        a_again = lan_call({"op": "udp_eim", "source": 31001, "targets": [["198.51.100.1", 9203]]})[0]
        check(a_again["ok"] and a_again["port"] == a["port"], (a, a_again))

        # Explicit --budget stays a hard cap under --eim: occupy a["port"] on
        # 9205 (keeping EIM enabled so 31001's cache survives), then restore
        # {5000, 5002} with --budget 1. 31001's cached conflict spends the sole
        # probe and must budget-miss instead of spilling into the other port.
        other_port = 5002 if a["port"] == 5000 else 5000
        rc, _, err = run_ctl("ns_router", "set", "--ifname", "veth-mape",
                             "--ip", "192.0.2.1", "--ports", str(a["port"]), "--eim")
        check(rc == 0, err)
        occ = lan_call({"op": "udp_eim", "source": 31002, "targets": [["198.51.100.1", 9205]]})[0]
        check(occ["ok"] and occ["port"] == a["port"], occ)
        rc, _, err = run_ctl("ns_router", "set", "--ifname", "veth-mape",
                             "--ip", "192.0.2.1", "--ports", "5000-5002",
                             "--reserve", "5001", "--eim", "--budget", "1")
        check(rc == 0, err)
        bcap_before = read_stats()
        bcap_drop = lan_call({"op": "udp_eim", "source": 31001, "targets": [["198.51.100.1", 9205]], "timeout": 0.25})[0]
        check(not bcap_drop["ok"], f"expected --eim --budget 1 drop on cached conflict, got {bcap_drop}")
        bcap_after = read_stats()
        check(bcap_after["eim_conflicts"] == bcap_before["eim_conflicts"] + 1 and
              bcap_after["budget_miss"] == bcap_before["budget_miss"] + 1 and
              bcap_after["exhausted"] == bcap_before["exhausted"], (bcap_before, bcap_after))
        rc, _, err = run_ctl("ns_router", "set", "--ifname", "veth-mape",
                             "--ip", "192.0.2.1", "--ports", "5000-5002",
                             "--reserve", "5001", "--eim", "--budget", "2")
        check(rc == 0, err)
        bcap_ok = lan_call({"op": "udp_eim", "source": 31001, "targets": [["198.51.100.1", 9205]]})[0]
        check(bcap_ok["ok"] and bcap_ok["port"] == other_port, (other_port, bcap_ok))

        # TCP stays unaffected by UDP EIM counters.
        tcp_before = read_stats()
        tcp_eim = lan_call({"op": "tcp_open", "n": 1, "host": "198.51.100.1", "port": 9200})
        check(len(tcp_eim) == 1 and tcp_eim[0][0] == "192.0.2.1" and tcp_eim[0][1] in {5000, 5002}, tcp_eim)
        lan_call({"op": "tcp_close_all"})
        tcp_after = read_stats()
        check(tcp_after["eim_hits"] == tcp_before["eim_hits"] and
              tcp_after["eim_misses"] == tcp_before["eim_misses"], tcp_after)

        # Disabling EIM on the last EIM policy drains cached entries to zero.
        rc, _, err = run_ctl("ns_router", "set", "--ifname", "veth-mape",
                             "--ip", "192.0.2.1", "--ports", "5000-5002", "--reserve", "5001")
        check(rc == 0, err)
        check(read_stats()["eim_active"] == 0, read_stats())

        # Deleting the last EIM policy also drains active EIM entries.
        rc, _, err = run_ctl("ns_router", "set", "--ifname", "veth-mape",
                             "--ip", "192.0.2.1", "--ports", "5000-5002", "--reserve", "5001", "--eim")
        check(rc == 0, err)
        repop = lan_call({"op": "udp_eim", "source": 31004, "targets": [["198.51.100.1", 9204]]})[0]
        check(repop["ok"], repop)
        check(read_stats()["eim_active"] >= 1, read_stats())

        rc, _, err = run_ctl("ns_router", "del", "--ifname", "veth-mape")
        check(rc == 0, err)
        wait_unhook()
        time.sleep(0.8)
        stats = read_stats()
        check(stats["active_claims"] == 0 and stats["eim_active"] == 0, stats)

        # Unregister the only EIM device while a non-EIM policy keeps the hook.
        rc, _, err = run_ctl("ns_router", "set", "--ifname", "keep-hook",
                             "--ip", "192.0.2.1", "--ports", "6000")
        check(rc == 0, err)
        rc, _, err = run_ctl("ns_router", "set", "--iface", "veth-mape",
                             "--ip", "192.0.2.1", "--ports", "6001-6010", "--eim")
        check(rc == 0, err)
        repop = lan_call({"op": "udp_eim", "source": 31005, "targets": [["198.51.100.1", 9204]]})[0]
        check(repop["ok"] and read_stats()["eim_active"] >= 1, repop)
        netns_exec("ns_router", ["ip", "link", "del", "veth-mape"])
        deadline = time.monotonic() + 3
        while read_stats()["eim_active"]:
            check(time.monotonic() < deadline, "EIM cache survived device unregister")
            time.sleep(0.02)
        check(read_stats()["hook_registered"], "non-EIM policy lost its hook")
        rc, _, err = run_ctl("ns_router", "del", "--ifname", "keep-hook")
        check(rc == 0, err)
        wait_unhook()

        # --- Passive TCP ECMP suite (re-create veth-mape pair) ---
        netns_exec("ns_router", ["ip", "link", "add", "veth-mape", "type", "veth", "peer", "name", "veth-w-mape"])
        netns_exec("ns_router", ["ip", "link", "set", "veth-w-mape", "netns", "ns_wan"])
        netns_exec("ns_router", ["ip", "addr", "add", "100.64.0.2/24", "dev", "veth-mape"])
        netns_exec("ns_router", ["ip", "link", "set", "veth-mape", "up"])
        netns_exec("ns_router", ["ip", "route", "add", "198.51.100.0/24", "via", "100.64.0.1", "dev", "veth-mape"])
        netns_exec("ns_wan", ["ip", "addr", "add", "100.64.0.1/24", "dev", "veth-w-mape"])
        netns_exec("ns_wan", ["ip", "link", "set", "veth-w-mape", "up"])
        netns_exec("ns_wan", ["ip", "route", "add", "192.0.2.0/24", "via", "100.64.0.2", "dev", "veth-w-mape"])
        # Shrink TCP CLOSE and UDP unreplied timeouts so fast ports recycle quickly in test.
        netns_exec("ns_router", ["sysctl", "-q", "-w", "net.netfilter.nf_conntrack_tcp_timeout_close=1"])
        netns_exec("ns_router", ["sysctl", "-q", "-w", "net.netfilter.nf_conntrack_udp_timeout=1"])
        netns_exec("ns_router", ["sysctl", "-q", "-w", "net.netfilter.nf_conntrack_udp_timeout_stream=2"])

        # Enable --ecmp alongside --eim; verify get reports both flags.
        rc, out, err = run_ctl("ns_router", "set", "--ifname", "veth-mape",
                               "--ip", "192.0.2.1", "--ports", "7000-7029", "--eim", "--ecmp")
        check(rc == 0, err)
        rc, out, err = run_ctl("ns_router", "get", "--ifname", "veth-mape")
        check(rc == 0, err)
        pol_ecmp = json.loads(out)
        check(pol_ecmp["eim_udp"] is True and pol_ecmp["ecmp"] is True, pol_ecmp)

        # Low-latency (<50ms) destination 9200 must NOT be admitted into ECMP table.
        for _ in range(5):
            r = lan_call({"op": "tcp_open", "n": 1, "host": "198.51.100.1", "port": 9200})
            check(len(r) == 1 and r[0][0] == "192.0.2.1", r)
            lan_call({"op": "tcp_close_all"})
        st0 = read_stats()
        check(st0["ecmp_dsts_active"] == 0, f"fast local dst was wrongly admitted: {st0}")

        # High-latency differential destination 9210: {7000..7007}=15ms (26.7%) vs {7008..7029}=90ms.
        # Deterministically warm up: admit on slow ports (>=50ms), observe all 8 fast ports
        # back-to-back while TCP CLOSE=1s prevents reuse so all 8 distinct ports are recorded,
        # then verify both >4-port burst absorption (zero fallbacks) and steady-state convergence.
        rc, _, err = run_ctl("ns_router", "set", "--ifname", "veth-mape",
                             "--ip", "192.0.2.1", "--ports", "7008-7029", "--eim", "--ecmp")
        check(rc == 0, err)
        warm_slow = [lan_call({"op": "tcp_probe_once", "host": "198.51.100.1", "port": 9210})
                     for _ in range(4)]
        check(all(x["ok"] and x["rtt_ms"] >= 50.0 for x in warm_slow), warm_slow)

        rc, _, err = run_ctl("ns_router", "set", "--ifname", "veth-mape",
                             "--ip", "192.0.2.1", "--ports", "7000-7007", "--eim", "--ecmp")
        check(rc == 0, err)
        warm_fast = [lan_call({"op": "tcp_probe_once", "host": "198.51.100.1", "port": 9210})
                     for _ in range(8)]
        check(all(x["ok"] and x["rtt_ms"] < 45.0 for x in warm_fast), warm_fast)

        rc, _, err = run_ctl("ns_router", "set", "--ifname", "veth-mape",
                             "--ip", "192.0.2.1", "--ports", "7000-7029", "--eim", "--ecmp")
        check(rc == 0, err)
        time.sleep(1.1)

        # Back-to-back 8-probe burst (<1s so earlier ports stay in TCP CLOSE): with
        # 8 warmed fast ports, probes #5..#8 step through candidates #5..#8 with zero fallbacks.
        st_pre_burst = read_stats()
        burst_probes = [lan_call({"op": "tcp_probe_once", "host": "198.51.100.1", "port": 9210})
                        for _ in range(8)]
        check(all(x["ok"] for x in burst_probes), burst_probes)
        st_post_burst = read_stats()
        check(st_post_burst["ecmp_fallbacks"] == st_pre_burst["ecmp_fallbacks"],
              f"unexpected ECMP fallback during 8-port burst: {st_pre_burst} -> {st_post_burst}")
        time.sleep(1.1)

        eval_probes = []
        for _ in range(20):
            eval_probes.append(lan_call({"op": "tcp_probe_once", "host": "198.51.100.1", "port": 9210}))
            time.sleep(0.30)
        check(all(x["ok"] for x in eval_probes), eval_probes)
        st_ecmp = read_stats()
        check(st_ecmp["ecmp_dsts_active"] == 1, st_ecmp)
        check(st_ecmp["ecmp_samples"] >= 40, st_ecmp)
        check(st_ecmp["ecmp_hits"] >= 14, f"expected ECMP hits on warm dst, got {st_ecmp}")

        rc, out, err = run_ctl("ns_router", "ecmp")
        check(rc == 0, err)
        ecmp_rows = json.loads(out)
        check(len(ecmp_rows) == 1 and ecmp_rows[0]["proto"] == "tcp" and
              ecmp_rows[0]["dst_ip"] == "198.51.100.1" and
              ecmp_rows[0]["dst_port"] == 9210, ecmp_rows)
        check(ecmp_rows[0]["best_port"] in range(7000, 7008), f"expected fast port as best: {ecmp_rows}")
        check(ecmp_rows[0]["best_us"] < ecmp_rows[0]["baseline_us"], f"best not faster than baseline: {ecmp_rows}")
        fast_eval = sum(1 for x in eval_probes if x["rtt_ms"] < 45.0)
        check(fast_eval >= 11, f"expected >=11/20 fast (<45ms) eval probes (random=5.3), got {fast_eval}: {eval_probes}")

        # UDP ECMP on the EXACT SAME 198.51.100.1:9210 with opposite fast tier {7020..7027}=15ms.
        # Warm without --eim so EIM's 120s idle TTL does not hold warmup ports busy during eval.
        rc, _, err = run_ctl("ns_router", "set", "--ifname", "veth-mape",
                             "--ip", "192.0.2.1", "--ports", "7000-7019", "--ecmp")
        check(rc == 0, err)
        udp_warm_slow = [lan_call({"op": "udp_probe_once", "host": "198.51.100.1", "port": 9210})
                         for _ in range(4)]
        check(all(x["ok"] and x["rtt_ms"] >= 50.0 for x in udp_warm_slow), udp_warm_slow)

        rc, _, err = run_ctl("ns_router", "set", "--ifname", "veth-mape",
                             "--ip", "192.0.2.1", "--ports", "7020-7027", "--ecmp")
        check(rc == 0, err)
        udp_warm_fast = [lan_call({"op": "udp_probe_once", "host": "198.51.100.1", "port": 9210})
                         for _ in range(8)]
        check(all(x["ok"] and x["rtt_ms"] < 45.0 for x in udp_warm_fast), udp_warm_fast)

        # Open full pool with --ecmp (no --eim) and verify UDP convergence + TCP/UDP isolation.
        rc, _, err = run_ctl("ns_router", "set", "--ifname", "veth-mape",
                             "--ip", "192.0.2.1", "--ports", "7000-7029", "--ecmp")
        check(rc == 0, err)
        time.sleep(1.2)
        udp_eval = []
        for _ in range(16):
            udp_eval.append(lan_call({"op": "udp_probe_once", "host": "198.51.100.1", "port": 9210}))
            time.sleep(0.20)
        check(all(x["ok"] for x in udp_eval), udp_eval)
        udp_fast_eval = sum(1 for x in udp_eval if x["rtt_ms"] < 45.0)
        check(udp_fast_eval >= 9, f"expected >=9/16 fast UDP probes, got {udp_fast_eval}: {udp_eval}")
        # Near-best top-tier rotation must spread hits across multiple fast ports
        # instead of starving cands[1..] to TTL expiry.
        udp_fast_ports = {x["port"] for x in udp_eval if x["port"] in range(7020, 7028)}
        check(len(udp_fast_ports) >= 2,
              f"expected top-tier rotation across >=2 fast UDP ports, got {udp_fast_ports}")

        # The list of learned ports grows on demand, up to 512 per destination. Each
        # burst gets a port range of its own, so that all its flows learn new ports.
        n_ports = 0
        for idx in range(8):
            rc, _, err = run_ctl("ns_router", "set", "--ifname", "veth-mape", "--ip", "192.0.2.1",
                                 "--ports", f"{2000 + idx * 200}-{2199 + idx * 200}", "--ecmp")
            check(rc == 0, err)
            burst = lan_call({"op": "udp_burst", "n": 100, "host": "198.51.100.1",
                              "port": 9210, "timeout": 2})
            check(sum(x["ok"] for x in burst) >= 80, burst)
            rows = json.loads(run_ctl("ns_router", "ecmp")[1])
            before, n_ports = n_ports, next(r["port_count"] for r in rows
                                            if r["proto"] == "udp" and r["dst_port"] == 9210)
            check(min(before + 80, 512) <= n_ports <= 512, (idx, before, n_ports))
        check(n_ports == 512, n_ports)

        # Low-RTT hysteresis de-admission: restrict policy to 3 ports (< MIN_PORTS=4)
        # so 9211 stays in 100% explore mode and deterministically decays from a 65ms
        # spike below 25ms within ~8 fast probes.
        rc, _, err = run_ctl("ns_router", "set", "--ifname", "veth-mape",
                             "--ip", "192.0.2.1", "--ports", "7000-7002", "--ecmp")
        check(rc == 0, err)
        dsts_pre_hyst = read_stats()["ecmp_dsts_active"]
        h_slow = lan_call({"op": "udp_probe_once", "host": "198.51.100.1", "port": 9211, "payload": "slow"})
        check(h_slow["ok"] and h_slow["rtt_ms"] >= 50.0, h_slow)
        check(read_stats()["ecmp_dsts_active"] == dsts_pre_hyst + 1,
              f"9211 spike was not admitted: {read_stats()}")
        for idx in range(12):
            if idx % 3 == 2:
                # Let the 3-port pool recycle past udp_timeout_stream (2s) so
                # the fast C client never exhausts 7000-7002 in <2s.
                time.sleep(2.1)
            h_fast = lan_call({"op": "udp_probe_once", "host": "198.51.100.1", "port": 9211, "payload": "fast"})
            check(h_fast["ok"] and h_fast["rtt_ms"] < 40.0, h_fast)
            if read_stats()["ecmp_dsts_active"] == dsts_pre_hyst:
                break
        check(read_stats()["ecmp_dsts_active"] == dsts_pre_hyst,
              f"low-RTT 9211 was not de-admitted after fast explores: {read_stats()}")

        # The same slow answer from a resolver does not get it tracked.
        dns = lan_call({"op": "udp_probe_once", "host": "198.51.100.1", "port": 53, "payload": "slow"})
        check(dns["ok"] and dns["ip"] == "192.0.2.1" and dns["rtt_ms"] >= 50.0, dns)
        rows = json.loads(run_ctl("ns_router", "ecmp")[1])
        check(rows and not any(r["dst_port"] == 53 for r in rows), rows)
        rc, _, err = run_ctl("ns_router", "set", "--ifname", "veth-mape",
                             "--ip", "192.0.2.1", "--ports", "7000-7029", "--ecmp")
        check(rc == 0, err)

        # Verify UDP ECMP NF_NETDEV_INGRESS hook (priority -1) times BOTH plain IPv4
        # and outer IPv6 + IPPROTO_IPIP (4-in-6) multi-packet UDP replies BEFORE
        # NF_INET_PRE_ROUTING, never triggers a 2.5s inflight timeout, and survives
        # --ifname device deletion + recreation via NETDEV_REGISTER.
        netns_exec("ns_router", ["ip", "-6", "addr", "add", "fd00:4106::2/64", "dev", "veth-mape", "nodad"])
        netns_exec("ns_wan", ["ip", "-6", "addr", "add", "fd00:4106::1/64", "dev", "veth-w-mape", "nodad"])
        netns_exec("ns_router", [
            "nft", "-f", "-",
        ], input_bytes=(
            b"table ip test_bypass {\n"
            b"  chain pre {\n"
            b"    type filter hook prerouting priority raw; policy accept;\n"
            b"    iifname \"veth-mape\" udp sport 9210 drop;\n"
            b"  }\n"
            b"}\n"
            b"table ip6 test_bypass6 {\n"
            b"  chain pre {\n"
            b"    type filter hook prerouting priority raw; policy accept;\n"
            b"    iifname \"veth-mape\" ip6 nexthdr 4 drop;\n"
            b"  }\n"
            b"}\n"
        ))
        try:
            samp_pre = read_stats()["ecmp_samples"]
            to_pre = read_stats()["ecmp_timeouts"]
            # Multi-packet (2 datagrams before reply) plain IPv4 reply dropped at raw prerouting.
            bp1 = lan_call({"op": "udp_probe_once", "host": "198.51.100.1", "port": 9210,
                            "count": 2, "timeout": 0.25})
            check(not bp1["ok"], f"prerouting raw drop did not block reply: {bp1}")
            check(read_stats()["ecmp_samples"] >= samp_pre + 1,
                  f"UDP ingress hook did not time multi-packet IPv4 reply: {read_stats()}")

            # Multi-packet 4-in-6 (outer IPv6 + IPPROTO_IPIP) reply dropped at ip6 raw prerouting.
            samp_4in6 = read_stats()["ecmp_samples"]
            bp4in6 = lan_call({"op": "udp_probe_once", "host": "198.51.100.1", "port": 9210,
                               "payload": "4in6", "count": 2, "timeout": 0.25})
            check(not bp4in6["ok"], f"ip6 prerouting raw drop did not block 4in6 reply: {bp4in6}")
            check(read_stats()["ecmp_samples"] >= samp_4in6 + 1,
                  f"UDP ingress hook did not time 4-in-6 IPv6+IPIP reply: {read_stats()}")

            # Wait past full 2.5s inflight timeout + reaper sweep: zero timeouts must occur.
            time.sleep(2.7)
            check(read_stats()["ecmp_timeouts"] == to_pre,
                  f"ingress-timed UDP flows falsely timed out: {read_stats()}")

            # Recreate veth-mape while --ifname policy stays active; NETDEV_REGISTER
            # must re-attach the ingress hook on the new net_device.
            netns_exec("ns_router", ["ip", "link", "del", "veth-mape"])
            run_cmd(["ip", "link", "add", "veth-mape", "type", "veth", "peer", "name", "veth-w-mape"])
            run_cmd(["ip", "link", "set", "veth-mape", "netns", "ns_router"])
            run_cmd(["ip", "link", "set", "veth-w-mape", "netns", "ns_wan"])
            netns_exec("ns_router", ["ip", "addr", "add", "100.64.0.2/24", "dev", "veth-mape"])
            netns_exec("ns_router", ["ip", "link", "set", "veth-mape", "up"])
            netns_exec("ns_router", ["ip", "route", "add", "198.51.100.0/24", "via", "100.64.0.1", "dev", "veth-mape"])
            netns_exec("ns_wan", ["ip", "addr", "add", "100.64.0.1/24", "dev", "veth-w-mape"])
            netns_exec("ns_wan", ["ip", "link", "set", "veth-w-mape", "up"])
            netns_exec("ns_wan", ["ip", "route", "add", "192.0.2.0/24", "via", "100.64.0.2", "dev", "veth-w-mape"])

            samp_pre2 = read_stats()["ecmp_samples"]
            bp2 = lan_call({"op": "udp_probe_once", "host": "198.51.100.1", "port": 9210,
                            "count": 2, "timeout": 0.25})
            check(not bp2["ok"], f"prerouting raw drop did not block reply after recreate: {bp2}")
            check(read_stats()["ecmp_samples"] >= samp_pre2 + 1,
                  f"UDP ingress hook not re-attached after device recreation: {read_stats()}")
        finally:
            netns_exec("ns_router", ["nft", "delete", "table", "ip", "test_bypass"], check_rc=False)
            netns_exec("ns_router", ["nft", "delete", "table", "ip6", "test_bypass6"], check_rc=False)

        rc, out, err = run_ctl("ns_router", "ecmp")
        check(rc == 0, err)
        both_rows = {(r["proto"], r["dst_ip"], r["dst_port"]): r for r in json.loads(out)}
        check(("tcp", "198.51.100.1", 9210) in both_rows and ("udp", "198.51.100.1", 9210) in both_rows, both_rows)
        check(both_rows[("tcp", "198.51.100.1", 9210)]["best_port"] in range(7000, 7008), both_rows)
        check(both_rows[("udp", "198.51.100.1", 9210)]["best_port"] in range(7020, 7028), both_rows)

        # Re-enable --eim alongside --ecmp (fresh EIM table, warmed ECMP table) and verify:
        # 1) Brand-new UDP sockets with --eim actually select fast ECMP ports {7020..7027}
        #    (ecmp_hits rises and >=4/8 hit fast tier) AND anchor the chosen port into EIM.
        # 2) An existing EIM socket bound to a slow port {7000..7019} keeps its EIM port even
        #    when talking to the warmed UDP ECMP dst 9210 (EIM priority over ECMP).
        rc, _, err = run_ctl("ns_router", "set", "--ifname", "veth-mape",
                             "--ip", "192.0.2.1", "--ports", "7000-7029", "--eim", "--ecmp")
        check(rc == 0, err)
        time.sleep(1.2)
        st_pre_eim_ecmp = read_stats()
        eim_ecmp_fast = 0
        for idx in range(8):
            res = lan_call({
                "op": "udp_eim", "source": 41240 + idx, "timeout": 1.0,
                "targets": [["198.51.100.1", 9210], ["198.51.100.1", 9201]],
            })
            check(all(x["ok"] for x in res) and res[0]["port"] == res[1]["port"],
                  f"new UDP socket did not anchor ECMP port into EIM: {res}")
            if res[0]["port"] in range(7020, 7028):
                eim_ecmp_fast += 1
        st_post_eim_ecmp = read_stats()
        check(st_post_eim_ecmp["ecmp_hits"] - st_pre_eim_ecmp["ecmp_hits"] >= 3,
              f"combined --eim --ecmp did not hit ECMP: {st_pre_eim_ecmp} -> {st_post_eim_ecmp}")
        check(eim_ecmp_fast >= 4,
              f"expected >=4/8 fast UDP ports under --eim --ecmp, got {eim_ecmp_fast}")

        # Bind an EIM socket strictly on slow ports {7000..7019}, then reopen {7000..7029}
        # and verify it keeps its slow EIM port when talking to warmed UDP ECMP dst 9210.
        rc, _, err = run_ctl("ns_router", "set", "--ifname", "veth-mape",
                             "--ip", "192.0.2.1", "--ports", "7000-7019", "--eim", "--ecmp")
        check(rc == 0, err)
        pre_bind = lan_call({
            "op": "udp_eim", "source": 41236, "timeout": 1.0,
            "targets": [["198.51.100.1", 9200]],
        })
        check(pre_bind[0]["ok"] and pre_bind[0]["port"] in range(7000, 7020), pre_bind)
        rc, _, err = run_ctl("ns_router", "set", "--ifname", "veth-mape",
                             "--ip", "192.0.2.1", "--ports", "7000-7029", "--eim", "--ecmp")
        check(rc == 0, err)
        eim_exist_res = lan_call({
            "op": "udp_eim", "source": 41236, "timeout": 1.0,
            "targets": [["198.51.100.1", 9210]],
        })
        check(eim_exist_res[0]["ok"] and eim_exist_res[0]["port"] == pre_bind[0]["port"],
              f"existing EIM binding was overridden by UDP ECMP: {pre_bind} -> {eim_exist_res}")

        # Hot policy reload reserving all fast TCP ports {7000..7007}: must never select reserved ports.
        rc, _, err = run_ctl("ns_router", "set", "--ifname", "veth-mape",
                             "--ip", "192.0.2.1", "--ports", "7000-7029",
                             "--reserve", "7000-7007", "--eim", "--ecmp")
        check(rc == 0, err)
        res_probes = [lan_call({"op": "tcp_probe_once", "host": "198.51.100.1", "port": 9210})
                      for _ in range(6)]
        check(all(x["ok"] and x["rtt_ms"] >= 50.0 for x in res_probes), f"reserved fast port leaked: {res_probes}")

        # Blackhole port 7030 triggers inflight timeout sweep (>2.5s) for both TCP and UDP,
        # and a one-way UDP timeout to a cold destination (9209) must NOT admit that destination.
        rc, _, err = run_ctl("ns_router", "set", "--ifname", "veth-mape",
                             "--ip", "192.0.2.1", "--ports", "7030", "--ecmp")
        check(rc == 0, err)
        to_before = read_stats()["ecmp_timeouts"]
        dsts_before = read_stats()["ecmp_dsts_active"]
        bh_tcp = lan_call({"op": "tcp_probe_once", "host": "198.51.100.1", "port": 9210, "timeout": 0.4})
        bh_udp = lan_call({"op": "udp_probe_once", "host": "198.51.100.1", "port": 9209, "timeout": 0.4})
        check(not bh_tcp["ok"] and not bh_udp["ok"], (bh_tcp, bh_udp))
        deadline = time.monotonic() + 4.5
        while read_stats()["ecmp_timeouts"] < to_before + 2:
            check(time.monotonic() < deadline, f"TCP+UDP ECMP inflight timeouts were not reaped: {read_stats()}")
            time.sleep(0.1)
        check(read_stats()["ecmp_dsts_active"] == dsts_before,
              f"one-way UDP timeout wrongly admitted cold dst: {read_stats()}")

        # Disabling --ecmp drains tracked destinations cleanly to zero.
        rc, _, err = run_ctl("ns_router", "set", "--ifname", "veth-mape",
                             "--ip", "192.0.2.1", "--ports", "7000-7029")
        check(rc == 0, err)
        check(read_stats()["ecmp_dsts_active"] == 0, read_stats())
        rc, out, err = run_ctl("ns_router", "ecmp")
        check(rc == 0 and json.loads(out) == [], (rc, out, err))

        # --- Masquerade (dynamic IPv4), --gateway-only, inetaddr flush, and PPPoE ingress ---
        # Create a dedicated ingress veth pair to verify explicit --ingress-dev + ETH_P_PPP_SES.
        run_cmd(["ip", "link", "add", "veth-pppoe-in", "type", "veth", "peer", "name", "veth-w-pppoe"])
        run_cmd(["ip", "link", "set", "veth-pppoe-in", "netns", "ns_router"])
        run_cmd(["ip", "link", "set", "veth-w-pppoe", "netns", "ns_wan"])
        netns_exec("ns_router", ["ip", "link", "set", "veth-pppoe-in", "up"])
        netns_exec("ns_wan", ["ip", "link", "set", "veth-w-pppoe", "up"])

        rc, out, err = run_ctl("ns_router", "set", "--ifname", "veth-mape",
                               "--masquerade", "--gateway-only", "--eim", "--ecmp",
                               "--ingress-dev", "veth-pppoe-in")
        check(rc == 0, err)
        rc, out, err = run_ctl("ns_router", "get", "--ifname", "veth-mape")
        check(rc == 0, err)
        mpol = json.loads(out)
        check(mpol["masquerade"] and mpol["gateway_only"] and mpol["eim_udp"] and
              mpol["ecmp"] and mpol["port_count"] == 64512 and
              mpol.get("ingress_dev") == "veth-pppoe-in", mpol)

        # 1) --gateway-only must skip on-link (100.64.0.1) AND gateway-routed RFC1918 (192.168.99.1).
        netns_exec("ns_router", ["ip", "route", "add", "192.168.99.0/24", "via", "100.64.0.1", "dev", "veth-mape"])
        sel_pre_gw = read_stats()["selected"]
        lan_call({"op": "udp_probe_once", "host": "100.64.0.1", "port": 9200, "timeout": 0.15})
        lan_call({"op": "udp_probe_once", "host": "192.168.99.1", "port": 9200, "timeout": 0.15})
        check(read_stats()["selected"] == sel_pre_gw,
              f"gateway_only wrongly matched non-gateway or RFC1918 destination: {read_stats()}")

        # 2) Routed public destination 198.51.100.1:9210 must SNAT dynamically to veth-mape's
        #    IPv4 (100.64.0.2), and a PPPoE-framed (ETH_P_PPP_SES) UDP reply arriving on
        #    --ingress-dev veth-pppoe-in must be measured and recorded under public_ip=100.64.0.2.
        samp_pppoe = read_stats()["ecmp_samples"]
        sel_pre_pub = read_stats()["selected"]
        lan_call({"op": "udp_probe_once", "host": "198.51.100.1", "port": 9210,
                  "payload": "pppoe", "count": 2, "timeout": 0.3})
        check(read_stats()["selected"] == sel_pre_pub + 1,
              f"masquerade+gateway_only did not map routed public UDP flow: {read_stats()}")
        check(read_stats()["ecmp_samples"] >= samp_pppoe + 1,
              f"PPPoE ETH_P_PPP_SES ingress hook did not time UDP reply: {read_stats()}")
        rc, out, err = run_ctl("ns_router", "ecmp")
        check(rc == 0, err)
        pppoe_rows = [r for r in json.loads(out)
                      if r["proto"] == "udp" and r["dst_ip"] == "198.51.100.1" and r["dst_port"] == 9210]
        check(len(pppoe_rows) == 1 and pppoe_rows[0]["public_ip"] == "100.64.0.2", pppoe_rows)

        # 3) Active UDP+EIM socket across IPv4 replacement:
        #    establish on 100.64.0.2 -> remove 100.64.0.2 (verify strict drop without borrowing
        #    LAN IP, plus ECMP/EIM/conntrack cleanup) -> add 100.64.0.3 -> same LAN UDP source
        #    port must re-map cleanly to 100.64.0.3 (not stay stuck on dead 100.64.0.2).
        pre_masq_udp = lan_call({
            "op": "udp_eim", "source": 42001, "timeout": 1.0,
            "targets": [["198.51.100.1", 9200]],
        })
        check(pre_masq_udp[0]["ok"] and pre_masq_udp[0]["ip"] == "100.64.0.2", pre_masq_udp)
        check(read_stats()["eim_active"] >= 1, read_stats())

        netns_exec("ns_router", ["ip", "addr", "del", "100.64.0.2/24", "dev", "veth-mape"])
        check(read_stats()["ecmp_dsts_active"] == 0,
              f"inetaddr NETDEV_DOWN did not flush masquerade ECMP entries: {read_stats()}")
        check(read_stats()["eim_active"] == 0,
              f"inetaddr NETDEV_DOWN did not flush masquerade EIM entries: {read_stats()}")

        # Wait for nf_nat_masquerade async conntrack cleanup work to retire the stale tuple.
        time.sleep(0.25)

        # Re-add route onlink while veth-mape has NO IPv4: must NF_DROP, never borrow veth-lan IP.
        netns_exec("ns_router", ["ip", "route", "replace", "198.51.100.0/24", "via", "100.64.0.1", "dev", "veth-mape", "onlink"])
        sel_no_ip = read_stats()["selected"]
        no_ip_res = lan_call({
            "op": "udp_eim", "source": 42002, "timeout": 0.25,
            "targets": [["198.51.100.1", 9200]],
        })
        check(not no_ip_res[0]["ok"] and read_stats()["selected"] == sel_no_ip,
              f"masquerade without egress IPv4 leaked or borrowed another IP: {no_ip_res}")

        # Assign new IPv4 100.64.0.3/24 and verify the SAME LAN UDP port (42001) recovers immediately.
        netns_exec("ns_router", ["ip", "addr", "add", "100.64.0.3/24", "dev", "veth-mape"])
        netns_exec("ns_router", ["ip", "route", "replace", "198.51.100.0/24", "via", "100.64.0.1", "dev", "veth-mape"])
        post_masq_udp = lan_call({
            "op": "udp_eim", "source": 42001, "timeout": 1.0,
            "targets": [["198.51.100.1", 9200]],
        })
        check(post_masq_udp[0]["ok"] and post_masq_udp[0]["ip"] == "100.64.0.3",
              f"active UDP socket stayed stuck on old IP after IPv4 replacement: {post_masq_udp}")

        rc, _, err = run_ctl("ns_router", "del", "--ifname", "veth-mape")
        check(rc == 0, err)
        wait_unhook()

        lan_call({"op": "quit"})
        print(f"PASS: 3-netns live data-plane suite ({st_ecmp})")
        return 0
    finally:
        if lan_proc is not None:
            lan_proc.kill()
            lan_proc.wait()
        if wan_proc is not None:
            wan_proc.kill()
            wan_proc.wait()
        for ns in namespaces:
            run_cmd(["ip", "netns", "del", ns], check_rc=False)
        run_cmd(["umount", "/run/netns"], check_rc=False)


if __name__ == "__main__":
    raise SystemExit(main())
