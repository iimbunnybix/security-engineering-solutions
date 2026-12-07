"""Web cache poisoning through the unkeyed X-Forwarded-Host header.

The app builds absolute URLs (the <script src> and the canonical link) from
the X-Forwarded-Host header, falling back to Host. The CDN in front of it keys
cached pages only on method + path, so it ignores that header. One request
with a forged X-Forwarded-Host gets its page cached, and every later visitor
receives HTML that loads JavaScript from the attacker's host.

The fix has two layers: the app only uses a host from a configured allow-list
(anything else falls back to the canonical host), and it declares which
request headers it read in ``Vary``; the fixed cache keys stored pages on
those headers and refuses to store ``Vary: *`` responses.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

CANONICAL_HOST = "shop.example"
ALLOWED_PUBLIC_HOSTS = frozenset({"shop.example", "www.shop.example"})
FORWARDED_HOST_HEADER = "x-forwarded-host"
HOST_HEADER = "host"
SCRIPT_PATH = "/static/app.js"
HTTP_OK = 200
# "Vary: *" means "this response depends on something not in the headers";
# RFC 9111 says a cache can never reuse such a response.
VARY_EVERYTHING = "*"


@dataclass
class Request:
    method: str
    path: str
    headers: dict[str, str] = field(default_factory=dict)

    def header(self, name: str) -> str | None:
        """Case-insensitive header lookup, as HTTP requires."""
        for key, value in self.headers.items():
            if key.lower() == name.lower():
                return value
        return None


@dataclass
class Response:
    status: int
    body: str
    headers: dict[str, str] = field(default_factory=dict)


def render_product_page(public_host: str, path: str) -> str:
    """HTML for a product page whose asset and canonical URLs use public_host."""
    return (
        f'<link rel="canonical" href="https://{public_host}{path}">'
        f'<script src="https://{public_host}{SCRIPT_PATH}"></script>'
    )


# --------------------------------------------------------------------------
# Original, vulnerable version
# --------------------------------------------------------------------------
def naive_handle(request: Request) -> Response:
    """Trusts X-Forwarded-Host (then Host) and never says it depends on them."""
    host = request.header(FORWARDED_HOST_HEADER) or request.header(HOST_HEADER) or CANONICAL_HOST
    return Response(HTTP_OK, render_product_page(host, request.path))


class NaiveSharedCache:
    """CDN cache keyed on method + path only; stores every 200 response."""

    def __init__(self) -> None:
        self.entries: dict[tuple[str, str], Response] = {}

    def lookup(self, request: Request) -> Response | None:
        """Return the page stored for this method + path, if any."""
        return self.entries.get((request.method, request.path))

    def store(self, request: Request, response: Response) -> None:
        """Store every successful page under method + path."""
        if response.status == HTTP_OK:
            self.entries[(request.method, request.path)] = response


# --------------------------------------------------------------------------
# Fixed version
# --------------------------------------------------------------------------
def normalise_host(raw_host: str) -> str:
    """Lower-case and trim a host header value so allow-list checks are exact."""
    return raw_host.strip().lower()


def trusted_public_host(request: Request) -> str:
    """Pick the host for absolute URLs, using only allow-listed values.

    A header value that is not on the allow-list is ignored rather than
    rejected, so a forged header simply produces the canonical page.
    """
    for header_name in (FORWARDED_HOST_HEADER, HOST_HEADER):
        raw_value = request.header(header_name)
        if raw_value is None:
            continue
        candidate = normalise_host(raw_value)
        if candidate in ALLOWED_PUBLIC_HOSTS:
            return candidate
    return CANONICAL_HOST


def handle(request: Request) -> Response:
    """Build URLs from an allow-listed host and declare the inputs in Vary."""
    host = trusted_public_host(request)
    body = render_product_page(host, request.path)
    # The page depends on these two headers, so tell every cache about it.
    return Response(HTTP_OK, body, {"Vary": "X-Forwarded-Host, Host"})


def vary_header_names(response: Response) -> list[str]:
    """Lower-cased header names listed in the response's Vary header."""
    raw_vary = response.headers.get("Vary", "")
    names = []
    for part in raw_vary.split(","):
        name = part.strip().lower()
        if name:
            names.append(name)
    return names


class SafeSharedCache:
    """CDN cache that keys each stored page on the headers the page varied on."""

    def __init__(self) -> None:
        # (method, path) -> header names the stored responses vary on.
        self.vary_by_url: dict[tuple[str, str], list[str]] = {}
        # (method, path, header values...) -> stored response.
        self.variants: dict[tuple[str, ...], Response] = {}

    def variant_key(self, request: Request, vary_names: list[str]) -> tuple[str, ...]:
        """Cache key = method + path + the request's value for every Vary header."""
        key = [request.method, request.path]
        for name in vary_names:
            # A missing header is a distinct value from any present one.
            key.append((request.header(name) or "<absent>").strip().lower())
        return tuple(key)

    def lookup(self, request: Request) -> Response | None:
        """Find the variant matching this request's values for the Vary headers."""
        vary_names = self.vary_by_url.get((request.method, request.path))
        if vary_names is None:
            return None
        return self.variants.get(self.variant_key(request, vary_names))

    def store(self, request: Request, response: Response) -> None:
        """Store a page under its Vary-aware key; skip uncacheable ones."""
        if response.status != HTTP_OK:
            return
        vary_names = vary_header_names(response)
        # The response varied on an input we cannot key on: never store it.
        if VARY_EVERYTHING in vary_names:
            return
        self.vary_by_url[(request.method, request.path)] = vary_names
        self.variants[self.variant_key(request, vary_names)] = response


def serve_through_cache(cache: NaiveSharedCache | SafeSharedCache,
                        app_handler: Callable[[Request], Response],
                        request: Request) -> Response:
    """What the CDN does: return a cached copy, or call the app and cache it."""
    cached = cache.lookup(request)
    if cached is not None:
        return cached
    response = app_handler(request)
    cache.store(request, response)
    return response
