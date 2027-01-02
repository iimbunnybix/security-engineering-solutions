"""Pin third-party scripts with Subresource Integrity so a modified CDN file never runs.

The checkout page loaded a payment-form helper from a public CDN with a plain
<script src=...> tag. An attacker who got write access to the CDN package
appended a card skimmer to the file, and every shopper's browser ran it,
because nothing told the browser what the file was supposed to contain.

The fix computes SRI hashes ("sha384-<base64 digest>") for the reviewed file,
models the browser's integrity check (run only if a listed hash of the
strongest known algorithm matches the bytes), and lints pages so that every
cross-origin script or stylesheet carries integrity and crossorigin.
"""
from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

# Algorithms the SRI spec requires browsers to support, weakest first.
ALGORITHM_STRENGTH = {"sha256": 1, "sha384": 2, "sha512": 3}
DEFAULT_ALGORITHM = "sha384"
DEFAULT_PORTS = {"http": 80, "https": 443}
# <link rel=...> values that fetch a subresource the browser applies or runs.
CHECKED_LINK_RELS = {"stylesheet", "preload", "modulepreload"}


# --- the original, vulnerable behaviour ----------------------------------------
def naive_browser_runs(fetched: bytes, integrity: str | None) -> bool:
    """Original page: no integrity attribute, so the browser runs whatever it fetched."""
    return True


# --- computing hashes ----------------------------------------------------------
def sri_hash(content: bytes, algorithm: str = DEFAULT_ALGORITHM) -> str:
    """Return the SRI string for content, e.g. 'sha384-<base64 digest>'."""
    if algorithm not in ALGORITHM_STRENGTH:
        raise ValueError(f"SRI does not support {algorithm!r}")
    digest = hashlib.new(algorithm, content).digest()
    return f"{algorithm}-{base64.b64encode(digest).decode('ascii')}"


# --- the browser's check -------------------------------------------------------
def parse_integrity(value: str) -> list[tuple[str, str]]:
    """Split an integrity attribute into (algorithm, base64 digest) pairs.

    Tokens with an unknown algorithm (md5, sha1, typos) are ignored, as the
    spec says, and so are '?options' after the digest.
    """
    pairs = []
    for token in value.split():
        algorithm, separator, rest = token.partition("-")
        algorithm = algorithm.lower()
        if not separator or algorithm not in ALGORITHM_STRENGTH:
            continue
        digest = rest.split("?", 1)[0]
        pairs.append((algorithm, digest))
    return pairs


def strongest_only(pairs: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """Keep only the pairs that use the strongest algorithm present."""
    best = max(ALGORITHM_STRENGTH[algorithm] for algorithm, _ in pairs)
    return [(algorithm, digest) for algorithm, digest in pairs
            if ALGORITHM_STRENGTH[algorithm] == best]


def browser_runs(fetched: bytes, integrity: str | None) -> bool:
    """Model of the browser's SRI check: may the fetched bytes be executed?"""
    pairs = parse_integrity(integrity or "")
    # Per spec, no usable metadata means no check at all. This is why the
    # linter, not the browser, has to insist that the attribute exists.
    if not pairs:
        return True
    # Only the strongest algorithm counts, so an attacker cannot downgrade the
    # check by also listing a weaker hash he can satisfy.
    for algorithm, expected in strongest_only(pairs):
        if sri_hash(fetched, algorithm) == f"{algorithm}-{expected}":
            return True
    return False


# --- the page linter -----------------------------------------------------------
@dataclass(frozen=True)
class Finding:
    """One problem with one tag on the page."""
    tag: str
    url: str
    problem: str


def origin(url: str) -> tuple[str, str, int | None]:
    """Return (scheme, host, port) with default ports filled in."""
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    return scheme, (parts.hostname or "").lower(), parts.port or DEFAULT_PORTS.get(scheme)


class SubresourceCollector(HTMLParser):
    """Collect every <script src> and fetching <link href> with its attributes."""

    def __init__(self) -> None:
        super().__init__()
        self.resources: list[tuple[str, str, dict[str, str | None]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        if tag == "script" and attributes.get("src"):
            self.resources.append((tag, attributes["src"], attributes))
        rels = set((attributes.get("rel") or "").lower().split())
        if tag == "link" and attributes.get("href") and rels & CHECKED_LINK_RELS:
            self.resources.append((tag, attributes["href"], attributes))


def check_resource(tag: str, url: str, attributes: dict[str, str | None]) -> list[Finding]:
    """Return the findings for one cross-origin resource."""
    findings = []
    if not parse_integrity(attributes.get("integrity") or ""):
        findings.append(Finding(tag, url, "missing integrity (no sha256/384/512 hash)"))
    # A cross-origin SRI check needs a CORS response; without crossorigin the
    # browser refuses to check and blocks the file, breaking the page.
    if "crossorigin" not in attributes:
        findings.append(Finding(tag, url, "missing crossorigin"))
    return findings


def lint_page(html: str, page_url: str) -> list[Finding]:
    """Flag cross-origin scripts and stylesheets that are not pinned with SRI."""
    collector = SubresourceCollector()
    collector.feed(html)
    collector.close()
    findings = []
    for tag, reference, attributes in collector.resources:
        # Resolve relative and protocol-relative ('//cdn...') URLs first.
        absolute = urljoin(page_url, reference)
        if origin(absolute) == origin(page_url):
            continue
        findings.extend(check_resource(tag, absolute, attributes))
    return findings
