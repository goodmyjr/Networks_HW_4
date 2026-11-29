from ipwhois import IPWhois
from ipwhois.exceptions import BaseIpwhoisException
from ipaddress import ip_address


def get_asn(ip_str):
    if not ip_address(ip_str).is_global:
        return None

    try:
        result = IPWhois(ip_str).lookup_whois(asn_methods=["whois"])
    except (BaseIpwhoisException, OSError):
        return None

    asn = result.get("asn")

    return str(asn) if asn and asn != "NA" else None
