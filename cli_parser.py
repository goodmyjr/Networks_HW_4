import argparse
import ipaddress
import socket
from dataclasses import dataclass


@dataclass(frozen=True)
class TracerouteConfig:
    target_ip: str
    ip_version: int
    protocol: str
    timeout: float
    port: int | None
    max_hops: int
    show_asn: bool


def parse_config(argv=None):
    parser = argparse.ArgumentParser(prog="Traceroute")
    parser.add_argument("ip_address", type=str)
    parser.add_argument("protocol", type=str, choices=["tcp", "udp", "icmp"])
    parser.add_argument("-t", type=float, default=2.0)
    parser.add_argument("-p", type=int, default=None)
    parser.add_argument("-n", type=int, default=30)
    parser.add_argument("-v", action="store_true")

    args = parser.parse_args(argv)
    target_ip, target_version = _resolve_host(args.ip_address)

    return TracerouteConfig(
        target_ip=target_ip,
        ip_version=target_version,
        protocol=args.protocol,
        timeout=args.t,
        port=args.p,
        max_hops=max(1, min(args.n, 255)),
        show_asn=args.v,
    )


def _resolve_host(target_host):
    resolved_ip = socket.getaddrinfo(target_host, None)[0][4][0]
    ip_addr = ipaddress.ip_address(resolved_ip)

    return str(ip_addr), ip_addr.version