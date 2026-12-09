"""One webhook signing secret for every tenant let merchants forge each other's events.

The commerce platform signed every outgoing webhook with ONE global HMAC
secret and showed that secret in every merchant's dashboard. Any merchant
could therefore sign an "order.paid" event and post it to another
merchant's endpoint, which accepted it as genuine. The fix gives each tenant
its own secret (with two active during rotation), puts the tenant id inside
the signed payload, and makes receivers pick the secret by the claimed
tenant and check it against the tenant the endpoint belongs to.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from typing import Callable

SECRET_BYTES = 32
# During rotation the old and the new secret are both valid; never more.
MAX_ACTIVE_SECRETS = 2
SIGNATURE_PREFIX = "v1="

SecretFactory = Callable[[], str]


class InvalidWebhook(Exception):
    """The delivery is not a genuine event for this endpoint."""


def random_secret() -> str:
    """Production secret source."""
    return secrets.token_hex(SECRET_BYTES)


def hmac_hex(secret: str, body: bytes) -> str:
    """HMAC-SHA256 of the raw request body."""
    return hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def encode_event(event: dict) -> bytes:
    """Serialise an event exactly once; receivers verify these raw bytes."""
    return json.dumps(event, sort_keys=True, separators=(",", ":")).encode()


# ----- original: one secret for everyone ------------------------------------

class NaiveWebhookPlatform:
    """ORIGINAL: one global secret, shown to every merchant."""

    def __init__(self, new_secret: SecretFactory = random_secret) -> None:
        self._global_secret = new_secret()

    def dashboard_secret(self, tenant_id: str) -> str:
        """What a merchant sees in settings: the same value for every tenant."""
        return self._global_secret

    def sign(self, event: dict) -> tuple[bytes, str]:
        """Return (body, signature header) for an outgoing delivery."""
        body = encode_event(event)
        return body, SIGNATURE_PREFIX + hmac_hex(self._global_secret, body)


def naive_verify(secret: str, body: bytes, header: str) -> dict:
    """ORIGINAL receiver: signature only, tenant never checked."""
    expected = SIGNATURE_PREFIX + hmac_hex(secret, body)
    if not hmac.compare_digest(expected, header):
        raise InvalidWebhook("bad signature")
    return json.loads(body)


# ----- fix: per-tenant secrets with rotation ---------------------------------

class TenantWebhookPlatform:
    """FIX: every tenant gets its own secret; events carry their tenant id."""

    def __init__(self, new_secret: SecretFactory = random_secret) -> None:
        self._new_secret = new_secret
        # tenant id -> active secrets, oldest first.
        self._secrets: dict[str, list[str]] = {}

    def dashboard_secrets(self, tenant_id: str) -> list[str]:
        """The tenant's active secrets (created on first use)."""
        if tenant_id not in self._secrets:
            self._secrets[tenant_id] = [self._new_secret()]
        return list(self._secrets[tenant_id])

    def rotate(self, tenant_id: str) -> str:
        """Add a new secret; the previous one stays valid until retired."""
        active = self._secrets.setdefault(tenant_id, [self._new_secret()])
        active.append(self._new_secret())
        # Keep at most two: rotating twice drops the oldest automatically.
        del active[:-MAX_ACTIVE_SECRETS]
        return active[-1]

    def retire_old_secret(self, tenant_id: str) -> None:
        """Finish a rotation once the merchant has deployed the new secret."""
        active = self._secrets[tenant_id]
        del active[:-1]

    def sign(self, tenant_id: str, event: dict) -> tuple[bytes, str]:
        """Sign with every active secret so old and new receivers both verify."""
        # The tenant id is inside the signed bytes, so it cannot be swapped.
        body = encode_event({**event, "tenant_id": tenant_id})
        signatures = []
        for secret in self.dashboard_secrets(tenant_id):
            signatures.append(SIGNATURE_PREFIX + hmac_hex(secret, body))
        return body, ",".join(signatures)


def signature_matches(secrets_to_try: list[str], body: bytes, header: str) -> bool:
    """True if any signature in the header matches any of these secrets."""
    received = header.split(",")
    for secret in secrets_to_try:
        expected = SIGNATURE_PREFIX + hmac_hex(secret, body)
        for candidate in received:
            if hmac.compare_digest(expected, candidate.strip()):
                return True
    return False


def claimed_tenant(body: bytes) -> str:
    """Read the tenant id the (not yet verified) body claims to be for."""
    try:
        event = json.loads(body)
    except ValueError as error:
        raise InvalidWebhook("body is not JSON") from error
    tenant_id = event.get("tenant_id") if isinstance(event, dict) else None
    if not isinstance(tenant_id, str) or not tenant_id:
        raise InvalidWebhook("event has no tenant_id")
    return tenant_id


def verify_delivery(body: bytes, header: str, secrets_by_tenant: dict[str, list[str]],
                    endpoint_tenants: set[str]) -> dict:
    """FIX receiver: verify with the claimed tenant's secret, for this endpoint only.

    ``secrets_by_tenant`` holds the secrets this endpoint has configured;
    ``endpoint_tenants`` are the tenants it serves (one for a merchant, many
    for an agency hosting several shops).
    """
    tenant_id = claimed_tenant(body)
    # Wrong destination even if genuinely signed: never act on it here.
    if tenant_id not in endpoint_tenants:
        raise InvalidWebhook(f"event for {tenant_id} sent to the wrong endpoint")
    # Use ONLY the claimed tenant's secrets. Trying every configured secret
    # would let one tenant sign events that claim to be another's.
    if not signature_matches(secrets_by_tenant.get(tenant_id, []), body, header):
        raise InvalidWebhook("bad signature")
    return json.loads(body)
