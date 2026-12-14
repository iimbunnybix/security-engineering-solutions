"""A batch endpoint dispatched sub-requests straight to handlers, skipping authorization.

Every normal route was checked by ``authorize`` before its handler ran, but
``POST /batch`` only required *some* valid API key and then called each inner
operation's handler directly. A read-only reporting key could therefore delete
customers by wrapping ``DELETE /customers/{id}`` in a batch. The fix sends every
sub-request through the same ``dispatch`` function that single requests use, so
there is one authorization choke point, and refuses nested and oversized batches.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

BATCH_ROUTE = ("POST", "/batch")
# Large batches let one request do the work of thousands; cap it.
MAX_BATCH_OPERATIONS = 20
HTTP_OK = 200
HTTP_BAD_REQUEST = 400
HTTP_FORBIDDEN = 403
HTTP_NOT_FOUND = 404


@dataclass
class ApiKey:
    name: str
    scopes: set[str]


@dataclass
class Request:
    method: str
    path: str
    body: dict = field(default_factory=dict)


@dataclass
class Response:
    status: int
    body: object = None


@dataclass
class CustomerStore:
    customers: dict[str, str] = field(default_factory=dict)


Handler = Callable[[CustomerStore, Request], Response]


def list_customers(store: CustomerStore, request: Request) -> Response:
    """GET /customers"""
    return Response(HTTP_OK, sorted(store.customers))


def delete_customer(store: CustomerStore, request: Request) -> Response:
    """DELETE /customers/{id}"""
    customer_id = request.path.rsplit("/", 1)[-1]
    if store.customers.pop(customer_id, None) is None:
        return Response(HTTP_NOT_FOUND)
    return Response(HTTP_OK, {"deleted": customer_id})


def route_key(request: Request) -> tuple[str, str]:
    """Turn '/customers/c-7' into the route pattern '/customers/{id}'."""
    if request.path.startswith("/customers/"):
        return request.method, "/customers/{id}"
    return request.method, request.path


# Each route: (handler, scope the API key must hold).
ROUTES: dict[tuple[str, str], tuple[Handler, str]] = {
    ("GET", "/customers"): (list_customers, "customers:read"),
    ("DELETE", "/customers/{id}"): (delete_customer, "customers:write"),
}


def authorize(api_key: ApiKey, required_scope: str) -> bool:
    """True if the key holds the scope the route needs."""
    return required_scope in api_key.scopes


def parse_operations(request: Request) -> list[Request]:
    """Read the batch body: {"operations": [{"method", "path", "body"?}, ...]}."""
    operations = []
    for raw in request.body.get("operations", []):
        operations.append(Request(raw["method"], raw["path"], raw.get("body", {})))
    return operations


# ---- original, vulnerable dispatch ------------------------------------------

def naive_handle(store: CustomerStore, api_key: ApiKey, request: Request) -> Response:
    """Original code: single requests are authorized, batch operations are not."""
    if (request.method, request.path) == BATCH_ROUTE:
        results = []
        for operation in parse_operations(request):
            handler, _scope = ROUTES[route_key(operation)]
            # BUG: the handler is called directly; the scope is never checked.
            results.append(handler(store, operation))
        return Response(HTTP_OK, results)
    route = ROUTES.get(route_key(request))
    if route is None:
        return Response(HTTP_NOT_FOUND)
    handler, scope = route
    if not authorize(api_key, scope):
        return Response(HTTP_FORBIDDEN)
    return handler(store, request)


# ---- fixed dispatch -----------------------------------------------------------

def dispatch(store: CustomerStore, api_key: ApiKey, request: Request) -> Response:
    """The single path to a handler: look up the route, check the scope, run it."""
    route = ROUTES.get(route_key(request))
    if route is None:
        return Response(HTTP_NOT_FOUND)
    handler, scope = route
    if not authorize(api_key, scope):
        return Response(HTTP_FORBIDDEN)
    return handler(store, request)


def handle_batch(store: CustomerStore, api_key: ApiKey, request: Request) -> Response:
    """Run each operation through ``dispatch`` so it gets the same checks.

    A forbidden operation gets its own 403 in the results; the others still
    run, exactly as if they had been sent one by one.
    """
    operations = parse_operations(request)
    if len(operations) > MAX_BATCH_OPERATIONS:
        return Response(HTTP_BAD_REQUEST, "too many operations")
    results = []
    for operation in operations:
        # A batch inside a batch would multiply the size limit; refuse it.
        if (operation.method, operation.path) == BATCH_ROUTE:
            results.append(Response(HTTP_BAD_REQUEST, "nested batch"))
            continue
        results.append(dispatch(store, api_key, operation))
    return Response(HTTP_OK, results)


def handle(store: CustomerStore, api_key: ApiKey, request: Request) -> Response:
    """Fixed entry point."""
    if (request.method, request.path) == BATCH_ROUTE:
        return handle_batch(store, api_key, request)
    return dispatch(store, api_key, request)
