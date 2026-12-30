# 143 · An attacker forged admin session tokens after cracking the short JWT signing secret offline from one valid token

## Problem
A shop's API issues HS256 JWTs as session tokens: `{"sub": ..., "role":
...}` signed with a secret from the `JWT_SECRET` environment variable.
Staging used `changeme`; production had been set, years earlier, to a
short company-name-plus-year string. Nobody considered it a risk because
the secret never left the servers.

An attacker created an ordinary customer account, took their own session
token from the browser and, with no further requests to the API, tested
candidate secrets offline. A list of common and company-themed secrets
found it. They then signed a token with `"role": "admin"`, which the API
accepted, and exported customer data through the admin endpoints. Rate
limiting and login monitoring saw nothing, because the guessing never
touched the server.

## Root cause
An HMAC signature is a public test of any guess: anyone holding one token
can compute `HMAC-SHA256(guess, header.payload)` and compare it with the
signature, as fast as their hardware allows (GPU password crackers
support JWT secrets and test many millions of guesses per second). The security of every token therefore rests entirely
on the secret being unguessable, and the configuration accepted any string
at all, including short words and defaults. In the tests a list of seven
common secrets finds the production value, and the whole space of
three-letter lowercase secrets (17,576 guesses) is searched in well under
a second in plain Python.

## Solution
- `load_signing_key` is the only way to turn configuration into a key. It
  requires base64url text that decodes to **at least 32 bytes** (RFC 7518
  section 3.2 requires an HS256 key of at least 256 bits), rejects keys
  with fewer than 16 distinct byte values (such as 64 zero bytes), and
  raises `WeakSigningKey` so the service **refuses to start** instead of
  running with a guessable key.
- `generate_signing_key` produces a valid key from `secrets.token_bytes(32)`.
  Against such a key the same guess lists find nothing; there are 2^256
  possible keys.
- `verify_token` also pins the algorithm to HS256, so a token claiming
  `alg: none` is rejected.
- After a leak like this, rotating the key invalidates every forged token;
  the strength check makes sure the new key is not guessable too.

## Trade-offs
- The check cannot prove a key is random. A long English passphrase that
  happens to be valid base64url (43+ letters) passes. Generating keys with
  the provided function, storing them in a secrets manager, and never
  letting people type them closes that gap.
- Rotating the key logs everyone out unless the verifier accepts the
  previous key for a while (look keys up by a `kid` header from a fixed
  allowlist).
- Asymmetric signing (RS256, EdDSA) means services that only verify tokens
  never hold the signing key, which limits who can leak it. Short token
  lifetimes limit how long a forged token is useful, but not whether one
  can be forged.

## Run
```bash
python -m unittest -v test_solution.py
```
