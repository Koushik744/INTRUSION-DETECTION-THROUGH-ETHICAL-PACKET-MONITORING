"""
filters.py
==========
Packet filtering functions for the Ethical Network Traffic Monitoring System.

Provides fine-grained control to monitor specific traffic by IP address,
protocol type (TCP/UDP/ICMP/Other), and port number.
"""

from scapy.layers.inet import IP, TCP, UDP, ICMP


def filter_by_ip(packet, ip: str) -> bool:
    """Return True if the packet's source OR destination IP matches *ip*."""
    if not ip:
        return True  # No filter active → pass everything
    if packet.haslayer(IP):
        src = packet[IP].src
        dst = packet[IP].dst
        return src == ip or dst == ip
    return False


def filter_by_protocol(packet, protocol: str) -> bool:
    """
    Return True if the packet matches the given protocol string.
    Supported values: 'TCP', 'UDP', 'ICMP', 'Other' (non-TCP/UDP/ICMP), '' (any).
    """
    if not protocol:
        return True  # No protocol filter → pass everything

    protocol = protocol.upper().strip()

    if protocol == "TCP":
        return packet.haslayer(TCP)
    elif protocol == "UDP":
        return packet.haslayer(UDP)
    elif protocol == "ICMP":
        return packet.haslayer(ICMP)
    elif protocol == "OTHER":
        return (
            not packet.haslayer(TCP)
            and not packet.haslayer(UDP)
            and not packet.haslayer(ICMP)
        )
    # Unknown protocol string → pass everything
    return True


def filter_by_port(packet, port) -> bool:
    """
    Return True if the packet's source OR destination port matches *port*.
    *port* can be an int or a string representation. Empty/None → pass all.
    """
    if port is None or port == "":
        return True  # No port filter active

    try:
        target_port = int(port)
    except (ValueError, TypeError):
        return True  # Invalid port input → pass everything

    if packet.haslayer(TCP):
        return packet[TCP].sport == target_port or packet[TCP].dport == target_port
    if packet.haslayer(UDP):
        return packet[UDP].sport == target_port or packet[UDP].dport == target_port
    return False


def apply_filters(packet, filters_config: dict) -> bool:
    """
    Apply all active filters in combination (AND logic).

    filters_config keys (all optional / "" to disable):
        "ip"       : str – IP address to match
        "protocol" : str – Protocol to match ('TCP', 'UDP', 'ICMP', 'OTHER')
        "port"     : int|str – Port number to match

    Returns True only if the packet passes ALL active filters.
    """
    ip = filters_config.get("ip", "")
    protocol = filters_config.get("protocol", "")
    port = filters_config.get("port", "")

    return (
        filter_by_ip(packet, ip)
        and filter_by_protocol(packet, protocol)
        and filter_by_port(packet, port)
    )
