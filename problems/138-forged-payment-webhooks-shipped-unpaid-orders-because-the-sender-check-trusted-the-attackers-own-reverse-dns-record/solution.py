"""Verify a webhook sender's reverse DNS by resolving it forward again (FCrDNS).

A shop accepted "payment succeeded" webhooks from any IP whose reverse DNS
(PTR) name ended in the payment provider's domain. But a PTR record is
published by whoever owns the IP address, not by the domain it names. An
attacker set the PTR of their own server to "hooks.paymentsprovider.example",
sent forged webhooks, and received goods they never paid for.

The fix accepts a reverse name only if it is under the provider's domain on a
label boundary AND the forward lookup of that name (A/AAAA records, controlled
by the provider) returns the same IP. That is forward-confirmed reverse DNS.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

PROVIDER_DOMAIN = "paymentsprovider.example"


class LookupFailed(Exception):
    """DNS returned no answer (NXDOMAIN, timeout)."""


@dataclass
class FakeDns:
    """In-memory DNS: PTR records keyed by IP, A records keyed by name.

    Who can write which record is the whole point: anyone owning an IP sets its
    PTR; only the owner of a domain sets that domain's A records.
    """
    ptr_records: dict[str, str] = field(default_factory=dict)
    address_records: dict[str, list[str]] = field(default_factory=dict)

    def reverse(self, ip: str) -> str:
        if ip not in self.ptr_records:
            raise LookupFailed(ip)
        return self.ptr_records[ip]

    def forward(self, hostname: str) -> list[str]:
        if hostname not in self.address_records:
            raise LookupFailed(hostname)
        return self.address_records[hostname]


def normalize_hostname(hostname: str) -> str:
    """DNS names are case-insensitive and may end with a dot."""
    return hostname.rstrip(".").lower()


def naive_is_provider(dns: FakeDns, client_ip: str) -> bool:
    """Original check: the PTR name ends with the provider's domain."""
    try:
        hostname = dns.reverse(client_ip)
    except LookupFailed:
        return False
    return hostname.endswith(PROVIDER_DOMAIN)


def is_under_domain(hostname: str, domain: str) -> bool:
    """True for the domain itself or a subdomain, never for "evil" + domain."""
    return hostname == domain or hostname.endswith("." + domain)


def is_provider(dns: FakeDns, client_ip: str) -> bool:
    """Forward-confirmed reverse DNS check of the webhook sender."""
    try:
        hostname = normalize_hostname(dns.reverse(client_ip))
    except LookupFailed:
        return False
    if not is_under_domain(hostname, PROVIDER_DOMAIN):
        return False
    # The PTR is attacker-writable; the provider's A records are not. The IP
    # must be one the provider itself publishes for that name.
    try:
        forward_ips = dns.forward(hostname)
    except LookupFailed:
        return False
    return client_ip in forward_ips


@dataclass
class OrderService:
    """Marks orders paid when the payment webhook arrives."""
    dns: FakeDns
    check_sender: Callable[[FakeDns, str], bool] = is_provider
    paid_orders: list[str] = field(default_factory=list)

    def handle_payment_webhook(self, client_ip: str, order_id: str) -> int:
        """Return an HTTP status: 204 accepted, 403 sender not trusted."""
        if not self.check_sender(self.dns, client_ip):
            return 403
        self.paid_orders.append(order_id)
        return 204
