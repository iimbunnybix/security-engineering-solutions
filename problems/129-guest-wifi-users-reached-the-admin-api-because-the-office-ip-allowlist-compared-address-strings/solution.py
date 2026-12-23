"""Guest Wi-Fi devices reached the admin API because the IP allowlist compared strings.

The admin API was meant to be reachable only from the office network
10.1.0.0/16. The check was ``client_ip.startswith("10.1")``, which also
matches 10.10.x.x through 10.199.x.x, including the guest Wi-Fi range
10.100.0.0/16. Meanwhile staff on IPv6-capable proxies arrived as
"::ffff:10.1.4.20" and were wrongly refused.

The fix parses addresses and networks with the ``ipaddress`` module and checks
real network membership, unwrapping IPv4-mapped IPv6 addresses and rejecting
anything that does not parse.
"""
from __future__ import annotations

import ipaddress

# The networks allowed to use the admin API (office LAN and VPN pool).
ADMIN_ALLOWED_NETWORKS = ("10.1.0.0/16", "172.16.8.0/24")
# The original configuration: the same intent, written as string prefixes.
NAIVE_ALLOWED_PREFIXES = ("10.1", "172.16.8")

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


def naive_is_admin_ip(client_ip: str) -> bool:
    """Original check: does the address text start with an allowed prefix?"""
    for prefix in NAIVE_ALLOWED_PREFIXES:
        if client_ip.startswith(prefix):
            return True
    return False


def parse_networks(cidrs: tuple[str, ...]) -> list[IPNetwork]:
    """Parse the allowlist once; strict=True rejects typos like 10.1.0.5/16."""
    networks = []
    for cidr in cidrs:
        networks.append(ipaddress.ip_network(cidr, strict=True))
    return networks


def parse_client_ip(client_ip: str) -> IPAddress | None:
    """Parse the peer address; None if it is not a valid IP address.

    An IPv4 client seen through a dual-stack socket arrives as an IPv4-mapped
    IPv6 address (::ffff:10.1.4.20); unwrap it so IPv4 rules apply to it.
    """
    try:
        address = ipaddress.ip_address(client_ip.strip())
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def is_admin_ip(client_ip: str, allowed_cidrs: tuple[str, ...] = ADMIN_ALLOWED_NETWORKS) -> bool:
    """Fixed check: real network membership, failing closed on bad input."""
    address = parse_client_ip(client_ip)
    if address is None:
        return False
    for network in parse_networks(allowed_cidrs):
        # Comparing an IPv4 address with an IPv6 network is simply False.
        if address.version == network.version and address in network:
            return True
    return False
