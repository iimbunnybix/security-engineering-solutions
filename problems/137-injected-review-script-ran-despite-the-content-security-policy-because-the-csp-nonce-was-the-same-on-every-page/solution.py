"""Generate a fresh Content-Security-Policy nonce for every response.

A shop protected its pages with ``script-src 'nonce-...'``: the browser runs
only inline scripts carrying the nonce from the header. The nonce was created
once when the server process started and reused for every page. A nonce is
printed in the HTML of every page, so anyone could read it. When an HTML
injection bug appeared in product reviews, the attacker put the copied nonce on
their injected script and the CSP, the safety net meant for exactly that day,
let it run.

The fix creates a new unpredictable nonce (128 bits from ``secrets``) for each
response, uses it in that response's header and its own script tags, and marks
the page uncacheable so a cache cannot freeze one nonce for many users.
"""
from __future__ import annotations

import html
import secrets
from dataclasses import dataclass, field
from html.parser import HTMLParser

NONCE_BYTES = 16  # 128 bits, as recommended for CSP nonces


@dataclass
class Response:
    headers: dict[str, str]
    body: str


def csp_header(nonce: str) -> str:
    """A strict policy: only scripts carrying this response's nonce may run."""
    return f"script-src 'nonce-{nonce}'; object-src 'none'; base-uri 'none'"


def render_product_page(nonce: str, reviews: list[str]) -> str:
    """The product page. Reviews are inserted raw here to model the injection bug."""
    review_html = "".join(f"<div class=review>{review}</div>" for review in reviews)
    return (f"<html><body><script nonce=\"{html.escape(nonce)}\">initCart()</script>"
            f"{review_html}</body></html>")


class NaiveShopServer:
    """Original server: one nonce for the lifetime of the process."""

    def __init__(self) -> None:
        self.nonce = secrets.token_urlsafe(NONCE_BYTES)
        self.reviews: list[str] = []

    def get_product_page(self) -> Response:
        return Response({"Content-Security-Policy": csp_header(self.nonce)},
                        render_product_page(self.nonce, self.reviews))


@dataclass
class ShopServer:
    """Fixed server: a new nonce per response."""
    reviews: list[str] = field(default_factory=list)

    def get_product_page(self) -> Response:
        """Header and body share one nonce that no earlier response revealed."""
        nonce = secrets.token_urlsafe(NONCE_BYTES)
        headers = {
            "Content-Security-Policy": csp_header(nonce),
            # A shared cache replaying this page would replay its nonce too.
            "Cache-Control": "no-store",
        }
        return Response(headers, render_product_page(nonce, self.reviews))


class _ScriptCollector(HTMLParser):
    """Collects (nonce attribute, script text) for every <script> element."""

    def __init__(self) -> None:
        super().__init__()
        self.scripts: list[tuple[str | None, str]] = []
        self._current_nonce: str | None = None
        self._in_script = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "script":
            self._in_script = True
            self._current_nonce = dict(attrs).get("nonce")

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self.scripts.append((self._current_nonce, data))

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            self._in_script = False


def scripts_browser_would_run(response: Response) -> list[str]:
    """Model a CSP-enforcing browser: run inline scripts whose nonce matches."""
    policy = response.headers.get("Content-Security-Policy", "")
    collector = _ScriptCollector()
    collector.feed(response.body)
    allowed = []
    for nonce, script in collector.scripts:
        if nonce and f"'nonce-{nonce}'" in policy:
            allowed.append(script)
    return allowed


def nonce_from_page(response: Response) -> str:
    """What an attacker does first: read the nonce out of any page's HTML."""
    collector = _ScriptCollector()
    collector.feed(response.body)
    return collector.scripts[0][0] or ""
