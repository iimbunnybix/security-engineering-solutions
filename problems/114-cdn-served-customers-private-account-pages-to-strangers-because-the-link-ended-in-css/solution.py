"""Stop a CDN from storing private pages that are requested under a .css name.

A CDN cached every URL that ended in .css, .js or .png. The shop's router
showed the account page for anything below /account/, including
/account/logo.css. An attacker sent that link to a logged-in customer, the CDN
stored the customer's account page as a "stylesheet", and the attacker then
downloaded it without logging in. The fix works on both sides: the app accepts
exact paths only and marks private pages, and the CDN decides by the response
instead of the URL's ending.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Protocol

HTTP_OK = 200
HTTP_UNAUTHORIZED = 401
HTTP_NOT_FOUND = 404

# The content type that a file with each ending must really have.
STATIC_CONTENT_TYPES = {
    ".css": "text/css",
    ".js": "text/javascript",
    ".png": "image/png",
}
PRIVATE_CACHE_CONTROL = "private, no-store"
STATIC_CACHE_CONTROL = "public, max-age=3600"


@dataclass(frozen=True)
class Request:
    path: str
    logged_in_user: str | None = None  # taken from the session cookie


@dataclass(frozen=True)
class Response:
    status: int
    body: str
    content_type: str = "text/html"
    cache_control: str = ""


class Origin(Protocol):
    def handle(self, request: Request) -> Response: ...


def account_page(request: Request, cache_control: str) -> Response:
    """The private page: personal data of whoever is logged in."""
    if request.logged_in_user is None:
        return Response(HTTP_UNAUTHORIZED, "please log in", cache_control=cache_control)
    return Response(HTTP_OK, f"account of {request.logged_in_user}", cache_control=cache_control)


def stylesheet() -> Response:
    """A real static file, the same for every visitor."""
    return Response(HTTP_OK, "body { margin: 0 }", "text/css", STATIC_CACHE_CONTROL)


class OriginalShop:
    """Original app: everything below /account/ shows the account page."""

    def handle(self, request: Request) -> Response:
        if request.path == "/static/site.css":
            return stylesheet()
        if request.path == "/account" or request.path.startswith("/account/"):
            return account_page(request, cache_control="")
        return Response(HTTP_NOT_FOUND, "not found")


class FixedShop:
    """Fixed app: only the exact path matches, and private pages say "do not store"."""

    def handle(self, request: Request) -> Response:
        if request.path == "/static/site.css":
            return stylesheet()
        if request.path == "/account":
            return account_page(request, PRIVATE_CACHE_CONTROL)
        return Response(HTTP_NOT_FOUND, "not found", cache_control=PRIVATE_CACHE_CONTROL)


def static_extension(path: str) -> str | None:
    """The static file ending of a path, or None if it has no such ending."""
    for extension in STATIC_CONTENT_TYPES:
        if path.lower().endswith(extension):
            return extension
    return None


def naive_may_cache(request: Request, response: Response) -> bool:
    """Original CDN rule: a static-looking name is enough."""
    return response.status == HTTP_OK and static_extension(request.path) is not None


def cache_directives(cache_control: str) -> set[str]:
    """Split "public, max-age=3600" into {"public", "max-age"}."""
    directives = set()
    for part in cache_control.split(","):
        name = part.split("=")[0].strip().lower()
        directives.add(name)
    return directives


def may_cache(request: Request, response: Response) -> bool:
    """Fixed CDN rule: store only what the app calls public and what really is static.

    Both checks are needed. "public" protects pages whose header was forgotten,
    and the content type protects against an app that marks too much as public.
    """
    extension = static_extension(request.path)
    if response.status != HTTP_OK or extension is None:
        return False
    directives = cache_directives(response.cache_control)
    if "public" not in directives or directives & {"private", "no-store"}:
        return False
    # Ignore parameters such as "; charset=utf-8".
    content_type = response.content_type.split(";")[0].strip().lower()
    return content_type == STATIC_CONTENT_TYPES[extension]


@dataclass
class Cdn:
    """A shared cache in front of the app: one copy per path, for all visitors."""
    origin: Origin
    cache_rule: Callable[[Request, Response], bool]
    stored: dict[str, Response] = field(default_factory=dict)

    def get(self, request: Request) -> Response:
        if request.path in self.stored:
            return self.stored[request.path]
        response = self.origin.handle(request)
        if self.cache_rule(request, response):
            self.stored[request.path] = response
        return response
