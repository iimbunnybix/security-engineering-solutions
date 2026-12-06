# 095 · An attacker forged admin login tokens for the orders API using the public key we publish for everyone

## Problem
The orders API accepts JWT access tokens issued by the login service. Tokens
are signed RS256: the login service holds the private key, and every API
fetches the matching public key from `/.well-known/jwks` and checks the
signature. Because the public key is meant to be public, nobody treated it
as sensitive.

A bug-bounty hunter downloaded the public key, wrote a token with
`{"alg": "HS256"}` in the header and `"role": "admin"` in the claims, and
signed it with HMAC-SHA256 using the public key text as the secret. The
orders API accepted it, and the hunter could list and refund any order. Any
customer could have done the same, since only public information was needed.

## Root cause
**JWT algorithm confusion (CWE-347, CWE-327).** The verification helper
(`naive_verify`) read the algorithm from the token's own header, which the
attacker controls, and passed the same key to whichever algorithm was named.
For RS256 the key text is used as a public key, which is safe. For HS256 the
same text becomes a shared HMAC secret, and that "secret" is published for
everyone. This bug has appeared in several real JWT libraries whose
`verify(token, key)` call chose the algorithm from the header.

Different from 004 (`alg: none` skips the signature check completely), 027
(a genuine token used at the wrong service) and 036 (the `kid` header picks
an attacker-chosen key file). Here the key is the right one and the
signature is checked; the attacker picks *how* the key is used.

## Solution
`solution.py` keeps `naive_verify` and adds `verify_token`:

- **The key carries its algorithm.** `VerificationKey("RS256", public_key)`
  is built from server configuration. A token whose header names any other
  algorithm (HS256, `none`, a missing `alg`) is rejected before any signature
  work.
- **The verification code is chosen from the key, not the header.** The
  header is only checked for agreement.
- A legitimate HS256 deployment (internal services sharing a random secret)
  still works when its key is configured as `VerificationKey("HS256", ...)`.
- Malformed tokens, non-object headers and bad base64 raise `InvalidToken`.

A small stdlib-only RSA helper (seeded 256-bit primes, simplified PKCS#1
v1.5 padding) stands in for a real crypto library so the demo has no
dependencies. The tests show the forged admin token is accepted by the
original helper and rejected by the fix, while real RS256 tokens still pass
and tampered, foreign-key and `none` tokens fail.

## Trade-offs
- The demo RSA keys are tiny and the padding is simplified: use a maintained
  library (e.g. PyJWT with `algorithms=["RS256"]`, or `cryptography`) in
  production. The lesson is the API shape: always pass the allowed
  algorithm list from configuration, never let the token choose.
- When keys rotate, each JWKS entry must store its algorithm too (the JWK
  `alg` field); a key without one should be rejected rather than guessed.
- Pinning one algorithm per key makes migrations (e.g. RS256 to ES256) a
  two-key period with both keys configured, which is a small operational
  cost.

## Run
```bash
python -m unittest -v test_solution.py
```
