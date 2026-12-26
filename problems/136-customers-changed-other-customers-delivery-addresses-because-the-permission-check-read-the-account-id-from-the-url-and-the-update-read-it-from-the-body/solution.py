"""Authorize the same account id that the update actually writes to.

``PUT /accounts/{account_id}/address`` checked that the caller owns the
``account_id`` in the URL, but the handler then updated the account named in
the JSON body, because the mobile app sends the whole account object. An
attacker kept their own id in the URL and put a victim's id in the body,
passed the check, and redirected the victim's deliveries. This module takes
the target id from one place only (the URL), rejects bodies that name a
different account, and checks ownership right before writing.
"""
from __future__ import annotations

from dataclasses import dataclass, field

HTTP_OK = 200
HTTP_BAD_REQUEST = 400
HTTP_FORBIDDEN = 403
HTTP_NOT_FOUND = 404


@dataclass
class Request:
    user_id: str                        # from the verified session
    path_params: dict[str, str]         # parsed from the URL by the router
    body: dict[str, object] = field(default_factory=dict)


@dataclass
class Response:
    status: int
    message: str


class AccountStore:
    """Accounts with an owner and a delivery address."""

    def __init__(self) -> None:
        self.owner_by_account: dict[str, str] = {}
        self.address_by_account: dict[str, str] = {}

    def add(self, account_id: str, owner_user_id: str, address: str) -> None:
        self.owner_by_account[account_id] = owner_user_id
        self.address_by_account[account_id] = address


def caller_owns_account(store: AccountStore, user_id: str, account_id: str) -> bool:
    """The permission rule: only the owner may change an account."""
    return store.owner_by_account.get(account_id) == user_id


def naive_update_address(store: AccountStore, request: Request) -> Response:
    """Original route: middleware checks the URL id, handler writes the body id."""
    # "Middleware" part, shared by every /accounts/{account_id}/... route.
    if not caller_owns_account(store, request.user_id, request.path_params["account_id"]):
        return Response(HTTP_FORBIDDEN, "not your account")
    # Handler part, written later by someone who trusted the middleware.
    target = str(request.body["account_id"])
    store.address_by_account[target] = str(request.body["address"])
    return Response(HTTP_OK, "address updated")


def target_account_id(request: Request) -> str:
    """The one source of truth for which account this request is about: the URL.

    A body that also names an account must agree with it; otherwise the
    client is confused or malicious, and either way we must not guess.
    """
    url_account_id = request.path_params["account_id"]
    body_account_id = request.body.get("account_id")
    if body_account_id is not None and str(body_account_id) != url_account_id:
        raise ValueError("account_id in body does not match the URL")
    return url_account_id


def update_address(store: AccountStore, request: Request) -> Response:
    """Fixed route: resolve the target once, authorize it, write to it."""
    try:
        account_id = target_account_id(request)
    except ValueError as error:
        return Response(HTTP_BAD_REQUEST, str(error))
    address = request.body.get("address")
    if not isinstance(address, str) or not address.strip():
        return Response(HTTP_BAD_REQUEST, "address is required")
    if account_id not in store.owner_by_account:
        return Response(HTTP_NOT_FOUND, "no such account")
    # Checked immediately before the write, on the exact id being written.
    if not caller_owns_account(store, request.user_id, account_id):
        return Response(HTTP_FORBIDDEN, "not your account")
    store.address_by_account[account_id] = address
    return Response(HTTP_OK, "address updated")
