# worker/worker/netflow/testgen.py
"""Send made-up NetFlow v5 records to a collector, to check the path end to end
without waiting for real traffic.

    docker compose exec netflow-collector python -m worker.netflow.testgen
    docker compose exec netflow-collector python -m worker.netflow.testgen --ioc <an address on the IP blocklist> --minutes 2

The collector only keeps flows from a registered exporter: from inside the
netflow-collector container the packets come from 127.0.0.1, so register
127.0.0.1 under Log Sources -> Syslog devices first (and remove it afterwards).
--ioc adds conversations with that address, so a blocklisted address raises
a "[NetFlow] Threat-intel match" alert once its minute is written.
"""
from __future__ import annotations

import argparse
import ipaddress
import random
import socket
import struct
import time

# public addresses of well-known services, so the country and AS columns fill in
REMOTES = ["8.8.8.8", "1.1.1.1", "142.250.4.138", "13.107.42.14", "151.101.1.69", "104.16.132.229",
           "31.13.79.35", "52.95.110.1", "103.10.124.1", "202.158.3.7"]
SERVICES = [(6, 443), (6, 443), (6, 443), (6, 80), (17, 53), (6, 22), (17, 123), (6, 3389)]
MAX_RECORDS = 30   # per v5 packet


def v5_packet(records: list[tuple], seq: int, uptime_ms: int) -> bytes:
    now = time.time()
    head = struct.pack("!HHIIIIBBH", 5, len(records), uptime_ms, int(now), int((now % 1) * 1e9), seq, 0, 0, 0)
    body = b""
    for src, dst, sport, dport, proto, pkts, octets in records:
        body += struct.pack("!4s4s4sHHIIIIHHBBBBHHBBH",
                            ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed,
                            b"\0\0\0\0", 1, 2, pkts, octets, max(0, uptime_ms - 30_000), uptime_ms,
                            sport, dport, 0, 0x18 if proto == 6 else 0, proto, 0, 0, 0, 24, 0, 0)
    return head + body


def make_records(rng: random.Random, internal: str, n: int, ioc: str | None) -> list[tuple]:
    net = ipaddress.ip_network(internal, strict=False)
    hosts = [str(net.network_address + i) for i in range(10, min(net.num_addresses - 1, 40))]
    out = []
    for _ in range(n):
        host = rng.choice(hosts)
        proto, port = rng.choice(SERVICES)
        remote = rng.choice(REMOTES)
        sent = rng.randint(2_000, 900_000)
        eph = rng.randint(40_000, 65_000)
        out.append((host, remote, eph, port, proto, max(1, sent // 900), sent))                  # request
        out.append((remote, host, port, eph, proto, max(1, sent * 3 // 900), sent * 3))          # response
    if ioc:
        host = rng.choice(hosts)
        out.append((host, ioc, rng.randint(40_000, 65_000), 443, 6, 12, 9_400))
        out.append((ioc, host, 443, rng.randint(40_000, 65_000), 6, 10, 5_200))
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--host", default="127.0.0.1", help="collector address (default 127.0.0.1)")
    ap.add_argument("--port", type=int, default=2055)
    ap.add_argument("--internal", default="10.20.30.0/24", help="network the made-up internal hosts are in")
    ap.add_argument("--flows", type=int, default=40, help="conversations per second")
    ap.add_argument("--minutes", type=float, default=1.0, help="how long to send")
    ap.add_argument("--ioc", default=None, help="also talk to this address (e.g. one on the IP blocklist)")
    ap.add_argument("--seed", type=int, default=None)
    args = ap.parse_args(argv)
    rng = random.Random(args.seed)
    sock = socket.socket(socket.AF_INET6 if ":" in args.host else socket.AF_INET, socket.SOCK_DGRAM)
    start, seq, sent_packets, sent_flows = time.time(), 0, 0, 0
    end = start + args.minutes * 60
    while time.time() < end:
        records = make_records(rng, args.internal, args.flows, args.ioc)
        for i in range(0, len(records), MAX_RECORDS):
            chunk = records[i:i + MAX_RECORDS]
            sock.sendto(v5_packet(chunk, seq, int((time.time() - start) * 1000) + 60_000), (args.host, args.port))
            seq += len(chunk)
            sent_packets += 1
            sent_flows += len(chunk)
        time.sleep(1)
    print(f"sent {sent_flows} flows in {sent_packets} packets to {args.host}:{args.port}")
    print("They show on Network flows within about a minute, once their minute is written.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
