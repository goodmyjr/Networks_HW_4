import ipaddress
import logging
import os

from scapy.config import conf
from scapy.layers.inet import IP, ICMP, UDP, TCP
from scapy.layers.inet6 import IPv6, ICMPv6EchoRequest, ICMPv6TimeExceeded, ICMPv6DestUnreach
from scapy.sendrecv import sr1

logging.getLogger("scapy.runtime").setLevel(logging.ERROR)


def send_packet(target_ip, ip_version, protocol, port, hop, timeout):
    conf.verb = 0

    packet = _build_packet(target_ip, ip_version, protocol, port, hop)
    reply = sr1(packet, timeout=timeout, verbose=0)

    if reply is None:
        return None, None, False

    rtt_ms = (float(reply.time) - float(packet.sent_time)) * 1000
    is_reached = _is_target_reached(reply, target_ip, ip_version)

    return reply.src, rtt_ms, is_reached


def _resolve_dest_port(protocol, port, hop):
    if port is not None:
        return port
    if protocol == "tcp":
        return 80
    return 33434 + hop - 1


def _build_packet(target_ip, ip_version, protocol, port, hop):
    ip_header = IP(dst=target_ip, ttl=hop) if ip_version == 4 else IPv6(dst=target_ip, hlim=hop)

    id = os.getpid() & 0xFFFF
    source_port = 33434 + hop

    if protocol == "icmp":
        transport_header = ICMP(id=id, seq=hop) if ip_version == 4 else ICMPv6EchoRequest(id=id, seq=hop)
    elif protocol == "udp":
        transport_header = UDP(sport=source_port, dport=_resolve_dest_port(protocol, port, hop))
    else:
        transport_header = TCP(sport=source_port, dport=_resolve_dest_port(protocol, port, hop), flags="S", seq=hop)

    return ip_header / transport_header


def _is_target_reached(reply_packet, target_ip, ip_version):
    if ip_version == 4 and reply_packet.haslayer(ICMP):
        icmp_type = reply_packet[ICMP].type
        if icmp_type == 11:
            return False
        if icmp_type in (0, 3):
            return True

    if ip_version == 6:
        if reply_packet.haslayer(ICMPv6TimeExceeded):
            return False
        if reply_packet.haslayer(ICMPv6EchoRequest) or reply_packet.haslayer(ICMPv6DestUnreach):
            return True

    return ipaddress.ip_address(reply_packet.src) == ipaddress.ip_address(target_ip)