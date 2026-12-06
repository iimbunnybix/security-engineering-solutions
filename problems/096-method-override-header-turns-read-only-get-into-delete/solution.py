"""Read-only API keys deleted data through the X-HTTP-Method-Override header.

The API checks scopes from the request's HTTP method: GET and HEAD need the
"read" scope, everything else needs "write". The web framework, to help old
clients behind proxies that only pass GET and POST, also honours the
``X-HTTP-Method-Override`` header and routes the request by *that* method.
So a read-only key sent ``GET /projects/7`` with ``X-HTTP-Method-Override:
DELETE``: the scope check saw GET, the router ran the DELETE handler.

The fix resolves the effective method exactly once and uses that one value
for both the permission check and the routing. Overrides are only accepted on
POST (a GET must never change state) and only to a short allowlist.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

OVERRIDE_HEADER = "x-http-method-override"
READ_METHODS = frozenset({"GET", "HEAD"})
# Methods a POST may be turned into. GET is excluded: it would let a POST
# skip CSRF checks that some stacks only apply to state-changing methods.
ALLOWED_OVERRIDE_TARGETS = frozenset({"PUT", "PATCH", "DELETE"})
READ_SCOPE = "read"
WRITE_SCOPE = "write"


class Forbidden(Exception):
    """The API key lacks the scope this request needs (HTTP 403)."""


class BadRequest(Exception):
    """The method override is not allowed (HTTP 400)."""


@dataclass
class Request:
    method: str
    path: str
    api_key_scopes: frozenset[str]
    headers: dict[str, str] = field(default_factory=dict)

    def header(self, name: str) -> str | None:
        """Case-insensitive header lookup, as HTTP requires."""
        for key, value in self.headers.items():
            if key.lower() == name.lower():
                return value
        return None


@dataclass
class ProjectStore:
    projects: dict[int, str]

    def get(self, project_id: int) -> str:
        return self.projects[project_id]

    def delete(self, project_id: int) -> str:
        del self.projects[project_id]
        return "deleted"


Handler = Callable[[ProjectStore, int], str]
ROUTES: dict[str, Handler] = {
    "GET": ProjectStore.get,
    "HEAD": ProjectStore.get,
    "DELETE": ProjectStore.delete,
}


def required_scope(method: str) -> str:
    """Read methods need the read scope; anything else needs write."""
    if method in READ_METHODS:
        return READ_SCOPE
    return WRITE_SCOPE


def project_id_from_path(path: str) -> int:
    """Parse /projects/<id>."""
    return int(path.rstrip("/").rsplit("/", 1)[-1])


def dispatch(store: ProjectStore, method: str, path: str) -> str:
    """Run the handler registered for this method."""
    handler = ROUTES.get(method)
    if handler is None:
        raise BadRequest(f"method {method} not supported")
    return handler(store, project_id_from_path(path))


# ------------------------------------------------------------------ original
def naive_routed_method(request: Request) -> str:
    """ORIGINAL framework helper: any request may override its method."""
    override = request.header(OVERRIDE_HEADER)
    if override:
        return override.upper()
    return request.method.upper()


def naive_handle(store: ProjectStore, request: Request) -> str:
    """ORIGINAL: scope check uses the raw method, routing uses the override."""
    if required_scope(request.method.upper()) not in request.api_key_scopes:
        raise Forbidden("missing scope")
    return dispatch(store, naive_routed_method(request), request.path)


# ----------------------------------------------------------------------- fix
def effective_method(request: Request) -> str:
    """Resolve the method once, applying strict override rules."""
    raw_method = request.method.upper()
    override = request.header(OVERRIDE_HEADER)
    if override is None:
        return raw_method
    target = override.strip().upper()
    # Only POST may be tunnelled: GET and HEAD are promised to be safe, and
    # caches, logs and scope checks all assume they never change data.
    if raw_method != "POST":
        raise BadRequest("method override is only accepted on POST")
    if target not in ALLOWED_OVERRIDE_TARGETS:
        raise BadRequest(f"cannot override POST to {target!r}")
    return target


def handle(store: ProjectStore, request: Request) -> str:
    """FIX: authorise and route on the same, single effective method."""
    method = effective_method(request)
    if required_scope(method) not in request.api_key_scopes:
        raise Forbidden(f"{method} needs the {required_scope(method)!r} scope")
    return dispatch(store, method, request.path)
