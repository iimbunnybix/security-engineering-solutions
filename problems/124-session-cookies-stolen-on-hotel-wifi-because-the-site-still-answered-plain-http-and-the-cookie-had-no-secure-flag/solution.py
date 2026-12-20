"""Session cookies that never travel over plain HTTP.

The shop set its session cookie without the Secure flag, sent no
Strict-Transport-Security (HSTS) header, and still answered on http://. On a
hotel or captive-portal network any http:// request to the shop (a typed
address, an old bookmark, a link injected by the portal) made the browser send
the session cookie in clear text, where anyone on the network could copy it.
The fix marks the cookie Secure/HttpOnly/SameSite with the __Host- prefix,
redirects http to https without ever setting cookies on http, and sends HSTS
so the browser upgrades to https before any request leaves the machine.
"""
from __future__ import annotations

import secrets
from dataclasses import dataclass, field

SESSION_TOKEN_BYTES = 32
# One year, the minimum the HSTS preload list accepts.
HSTS_MAX_AGE_SECONDS = 31_536_000
HOST_PREFIX = "__Host-"
NAIVE_COOKIE_NAME = "session"
SECURE_COOKIE_NAME = HOST_PREFIX + "session"


@dataclass(frozen=True)
class Cookie:
    name: str
    value: str
    path: str = "/"
    domain: str | None = None
    secure: bool = False
    http_only: bool = False
    same_site: str | None = None


@dataclass
class Response:
    status: int
    headers: dict[str, str] = field(default_factory=dict)
    cookies: list[Cookie] = field(default_factory=list)


def new_session_token() -> str:
    return secrets.token_urlsafe(SESSION_TOKEN_BYTES)


def validate_host_prefixed(cookie: Cookie) -> None:
    """Enforce the __Host- rules so the browser will not silently drop the cookie.

    A __Host- cookie must be Secure, have Path=/ and no Domain. That locks it
    to exactly this host over https, so sibling subdomains cannot overwrite it.
    """
    if not cookie.name.startswith(HOST_PREFIX):
        return
    if not cookie.secure:
        raise ValueError("__Host- cookie must be Secure")
    if cookie.path != "/":
        raise ValueError("__Host- cookie must have Path=/")
    if cookie.domain is not None:
        raise ValueError("__Host- cookie must not set Domain")


def naive_handle(scheme: str, logging_in: bool) -> Response:
    """Original server: same page on http and https, plain session cookie."""
    response = Response(status=200)
    if logging_in:
        # The bug: no Secure flag, so the browser also sends it over http.
        response.cookies.append(Cookie(NAIVE_COOKIE_NAME, new_session_token()))
    return response


def session_cookie(token: str) -> Cookie:
    """The hardened session cookie."""
    cookie = Cookie(SECURE_COOKIE_NAME, token, path="/", domain=None,
                    secure=True, http_only=True, same_site="Lax")
    validate_host_prefixed(cookie)
    return cookie


def secure_handle(scheme: str, logging_in: bool) -> Response:
    """Fixed server: http only ever redirects; https carries HSTS and cookies."""
    if scheme == "http":
        # Never set a cookie or render content on http. HSTS is also left out:
        # browsers ignore it over http because an attacker could forge it.
        return Response(status=301, headers={"Location": "https://shop.example/"})
    response = Response(status=200)
    response.headers["Strict-Transport-Security"] = f"max-age={HSTS_MAX_AGE_SECONDS}"
    if logging_in:
        response.cookies.append(session_cookie(new_session_token()))
    return response
