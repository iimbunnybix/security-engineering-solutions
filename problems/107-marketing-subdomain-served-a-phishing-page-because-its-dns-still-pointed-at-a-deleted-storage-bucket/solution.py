"""Find DNS records that point at cloud resources we no longer own.

A marketing subdomain had a CNAME to a static-site storage bucket. The campaign
ended, the bucket was deleted, but the DNS record stayed. Bucket names are
global, so an attacker created a bucket with the same name and our subdomain
started serving their phishing page, with our cookies' parent domain and our
brand. The old audit only checked that each record "resolves", which a
re-registered resource does perfectly. This audit instead checks every CNAME
that targets a takeover-prone provider against the inventory of resources our
own cloud accounts actually hold.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

# Provider hostname suffixes where anyone can claim a freed name. A CNAME to
# one of these is only safe while WE hold the resource behind it.
TAKEOVER_PRONE_SUFFIXES = (
    ".s3-website-us-east-1.amazonaws.com",
    ".s3.amazonaws.com",
    ".cloudfront.net",
    ".azurewebsites.net",
    ".blob.core.windows.net",
    ".herokuapp.com",
    ".github.io",
)


@dataclass(frozen=True)
class DnsRecord:
    """One record from our DNS zone export."""
    name: str
    record_type: str
    target: str


@dataclass(frozen=True)
class Finding:
    """A record an attacker could take over, and why."""
    record: DnsRecord
    reason: str


def normalize_hostname(hostname: str) -> str:
    """Lower-case and drop the trailing root dot, so 'X.com.' equals 'x.com'."""
    return hostname.strip().lower().rstrip(".")


def is_takeover_prone(target: str) -> bool:
    """True if the target lives under a provider where freed names can be re-claimed."""
    host = normalize_hostname(target)
    for suffix in TAKEOVER_PRONE_SUFFIXES:
        if host.endswith(suffix):
            return True
    return False


def naive_audit(records: list[DnsRecord], resolves: Callable[[str], bool]) -> list[Finding]:
    """Original audit: flag a CNAME only if its target no longer resolves.

    After an attacker re-registers the bucket the target resolves again, so
    the most dangerous records look perfectly healthy.
    """
    findings = []
    for record in records:
        if record.record_type.upper() == "CNAME" and not resolves(record.target):
            findings.append(Finding(record, "target does not resolve"))
    return findings


def build_inventory(owned_hostnames: list[str]) -> set[str]:
    """Normalise the hostnames of resources our cloud accounts hold."""
    inventory = set()
    for hostname in owned_hostnames:
        inventory.add(normalize_hostname(hostname))
    return inventory


def audit(records: list[DnsRecord], owned_hostnames: list[str]) -> list[Finding]:
    """Flag CNAMEs to takeover-prone providers whose target we do not own.

    Whether the name resolves is irrelevant: "resolves" only proves that
    SOMEONE holds the resource. Ownership must come from our own inventory.
    """
    inventory = build_inventory(owned_hostnames)
    findings = []
    for record in records:
        if record.record_type.upper() != "CNAME":
            continue
        if not is_takeover_prone(record.target):
            continue
        if normalize_hostname(record.target) not in inventory:
            findings.append(Finding(record, "points at a provider resource we do not own"))
    return findings
