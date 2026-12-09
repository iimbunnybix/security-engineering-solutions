# 101 · A customer edited one signed download link and pulled another tenant's payroll file

## Problem
A document portal for about 3,000 business customers emails time-limited
download links such as
`/download?file=reports/q3-acme.pdf&user=1042&expires=...&sig=<hex>`.
The signature was `sha256(secret + query)` with a server-side secret, and
the team believed that without the secret nobody could produce a valid
`sig` for a different query.

During a bug-bounty report, a researcher took one link they had legitimately
received, appended `&file=reports/payroll-2026.xlsx` (plus a run of
percent-encoded bytes) to the query, sent a new `sig`, and the server
served the other file. They never learned the secret. The query parser lets
a later duplicate `file=` win, so the appended value replaced the original.
Every link ever emailed could be turned into access to any file.

## Root cause
SHA-256 (like MD5 and SHA-1) is a Merkle-Damgard hash: it pads the message
and folds it block by block into an internal state, and the final digest
**is** that state. Given `sha256(secret + query)` and the secret's length,
an attacker can rebuild the state and keep hashing:

`sha256(secret + query + padding + suffix)` = resume(`sig`, `suffix`)

The padding (`0x80`, zeros, the length in bits) depends only on the
length, which can be found by simply trying 1..64; in the tests the right
length is found for 8-, 16-, 32-, 55-, 56- and 64-byte secrets. Putting the
secret first is the exact construction this attack breaks. A plain `==`
comparison also leaks timing.

## Solution
- `naive_sign` / `naive_verify` keep the original scheme for comparison.
- `forge_extension` performs the attack using a small pure-Python SHA-256
  (`compress`, `padding_for`, `sha256_resume`) whose results are checked
  against `hashlib` for 200 message lengths.
- `hmac_sign` / `hmac_verify` use HMAC-SHA256 (`hmac.new(key, msg,
  sha256)`), which hashes the key in an inner and an outer pass, so the
  output is not a resumable state of anything the attacker can extend; the
  tests show no guessed length from 1 to 64 produces an accepted link.
  Comparison uses `hmac.compare_digest` (constant time).

## Trade-offs
- Changing the signature scheme invalidates every link already sent; keep
  verifying old links (with an expiry) for one link lifetime, or accept a
  re-send.
- SHA-3 and BLAKE2/3 are not vulnerable to length extension, and
  `sha256(secret + msg + secret)`-style workarounds exist, but HMAC is the
  standard, reviewed construction and is what libraries support.
- HMAC fixes forgery only. The parser that lets a duplicate `file=` win
  made exploitation easy; rejecting duplicate keys and odd bytes is cheap
  defence in depth. Links should still be checked against the user's
  permissions, not trusted as the only authorisation.
- For links shared across services, signed tokens (e.g. a JWT or a
  provider's signed-URL scheme) avoid hand-rolled canonicalisation bugs.

## Run
```bash
python -m unittest -v test_solution.py
```
