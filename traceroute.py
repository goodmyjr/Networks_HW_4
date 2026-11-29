from asn import get_asn
from network import send_packet

def start(config):
    for hop in range(1, config.max_hops + 1):
        responder_ip, rtt_ms, is_reached = send_packet(
            config.target_ip,
            config.ip_version,
            config.protocol,
            config.port,
            hop,
            config.timeout
    )

        asn = get_asn(responder_ip) if (config.show_asn and responder_ip is not None) else None

        print(_format_line(hop, responder_ip, rtt_ms, config.show_asn, asn))

        if is_reached:
            break

def _format_line(hop, responder_ip, rtt_ms, show_asn, asn):
    if responder_ip is None or rtt_ms is None:
        return f"{hop} *"
    if show_asn:
        return f"{hop} {responder_ip} {rtt_ms:.2f} {asn or '-'}"
    return f"{hop} {responder_ip} {rtt_ms:.2f}"