"""Never paste user input into an internal service URL as raw text.

The public API gateway handled DELETE /me/devices/<device_id> by calling the
internal device service at /users/<me>/devices/<device_id> with its own
service credentials. The device id went into that URL unchanged, so an id
like "../../../admin/users/u-victim" made the internal server resolve the dot
segments and run DELETE /admin/users/u-victim: a logged-in user deleted
other customers' accounts with the gateway's trusted identity.

The fix validates the id against the format the device service issues and
then percent-encodes it as one path segment. Validation is what stops "..";
encoding alone does not, because "." is an unreserved character that quote()
leaves as it is.
"""
from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from urllib.parse import quote, urlsplit

INTERNAL_BASE_URL = "http://devices.internal"
DEVICE_ID_PATTERN = re.compile(r"d-[a-z0-9]{8}")


class InvalidIdentifier(ValueError):
    """The value is not shaped like an id this system issues."""


@dataclass
class FakeDeviceService:
    """Internal service: trusts the gateway completely and normalises paths."""

    devices: dict[str, set[str]] = field(default_factory=dict)  # user -> device ids
    accounts: set[str] = field(default_factory=set)

    def delete(self, url: str) -> int:
        # Like most HTTP servers and frameworks, resolve "." and ".." segments first.
        path = posixpath.normpath(urlsplit(url).path)
        parts = path.strip("/").split("/")
        if len(parts) == 4 and parts[0] == "users" and parts[2] == "devices":
            return self._delete_device(parts[1], parts[3])
        if len(parts) == 3 and parts[:2] == ["admin", "users"]:
            return self._delete_account(parts[2])
        return 404

    def _delete_device(self, user_id: str, device_id: str) -> int:
        user_devices = self.devices.get(user_id, set())
        if device_id not in user_devices:
            return 404
        user_devices.remove(device_id)
        return 204

    def _delete_account(self, user_id: str) -> int:
        if user_id not in self.accounts:
            return 404
        self.accounts.remove(user_id)
        self.devices.pop(user_id, None)
        return 204


def naive_device_url(user_id: str, device_id: str) -> str:
    """Original gateway: string formatting with the raw user input."""
    return f"{INTERNAL_BASE_URL}/users/{user_id}/devices/{device_id}"


def validate_device_id(device_id: str) -> str:
    """Accept only the exact format the device service issues ("d-" + 8 chars)."""
    if not DEVICE_ID_PATTERN.fullmatch(device_id):
        raise InvalidIdentifier("malformed device id")
    return device_id


def path_segment(value: str) -> str:
    """Percent-encode a value so '/', '?', '#' and '%' cannot leave its segment."""
    return quote(value, safe="")


def fixed_device_url(user_id: str, device_id: str) -> str:
    """Fixed gateway: validate, then encode every user-influenced segment."""
    validate_device_id(device_id)
    return (f"{INTERNAL_BASE_URL}/users/{path_segment(user_id)}"
            f"/devices/{path_segment(device_id)}")


def gateway_delete_device(service: FakeDeviceService, logged_in_user: str, device_id: str,
                          build_url=fixed_device_url) -> int:
    """Public endpoint DELETE /me/devices/<device_id>; 400 for a malformed id."""
    try:
        url = build_url(logged_in_user, device_id)
    except InvalidIdentifier:
        return 400
    return service.delete(url)
