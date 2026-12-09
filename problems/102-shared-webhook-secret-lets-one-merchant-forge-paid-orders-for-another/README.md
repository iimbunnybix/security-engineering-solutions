# 102 · A merchant shipped orders that were never paid after "order.paid" webhooks forged by another merchant

## Problem
A hosted-commerce platform (about 8,000 merchants) sends signed webhooks
(`order.paid`, `refund.created`, ...) to each merchant's own server, which
releases goods for shipping when it receives `order.paid`. Deliveries carry
an `X-Signature: v1=<HMAC-SHA256(secret, body)>` header and every merchant's
settings page showed the "webhook signing secret" to copy into their code.

A merchant reported shipping high-value orders that never appeared in their
payouts. The requests had come from outside the platform, but every
signature was valid. The forger was another merchant on the platform: the
signing secret shown in *their* dashboard was the same value shown to
everyone, so they could sign any event and post it to a competitor's
publicly documented webhook URL. Every merchant integration had to be
treated as compromised until secrets were reissued.

## Root cause
- **One signing secret for all tenants.** A signature proved "someone with
  the platform secret made this", and every merchant had the platform
  secret. HMAC is only as strong as the set of people who know the key.
- **The tenant was not part of what was verified.** Events did not carry
  the destination tenant inside the signed body, and receivers had no way
  to check that an event was meant for them.
- Unlike replay (problem 016) or a weak comparison (problem 057), every
  check here worked as written; the key itself was shared too widely.

## Solution
- `NaiveWebhookPlatform` / `naive_verify` keep the original design: the
  tests show merchant A's dashboard secret signs an event that merchant B
  accepts.
- `TenantWebhookPlatform` gives each tenant its own random secret and puts
  `tenant_id` inside the signed body, so it cannot be changed without
  breaking the signature.
- `verify_delivery` reads the claimed tenant, rejects it if the endpoint
  does not serve that tenant, and verifies **only** with that tenant's
  secrets. An agency endpoint hosting several shops cannot be tricked into
  accepting shop A's signature on an event that claims to be for shop B,
  which "try every configured secret" would allow.
- Rotation: `rotate` adds a new secret while the old one stays valid (at
  most two), the platform signs with both (`v1=...,v1=...`), and
  `retire_old_secret` ends the overlap once the merchant has deployed the
  new one. This is how the global secret is replaced without downtime.

## Trade-offs
- Per-tenant secrets mean secret storage, rotation UI and support work;
  merchants who never rotate keep a long-lived secret.
- Signing with two secrets during rotation doubles HMAC work and header
  size for that window; keep it short.
- Asymmetric signatures (the platform signs with a private key, merchants
  verify with a published public key) remove shared secrets entirely and
  make forgery by any merchant impossible, at the cost of key-distribution
  and verification complexity in every client library.
- This does not stop replay of a captured genuine event; combine it with a
  signed timestamp and event-id deduplication (problem 016). Receivers
  should still confirm high-value state (payment captured) with an API call
  before shipping.

## Run
```bash
python -m unittest -v test_solution.py
```
