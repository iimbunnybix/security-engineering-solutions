# 099 · One user's leaked note let researchers decrypt every other user's notes without the key

## Problem
A note-taking app (about 1.2 million users) offered "encrypted private
notes". The server encrypted each note with a stream cipher under one master
key before writing it to the database, so a database leak was supposed to
reveal nothing. To keep the code simple, the developer hard-coded the nonce
as 16 zero bytes for every note.

A security researcher who obtained a backup of the notes table reported that
they could read other users' notes. They had written a few notes of their own
with the app, so they knew both the plaintext and the ciphertext of those
rows. XORing those gave the keystream, and XORing the keystream with any
other row revealed that row's text up to the length of their longest note.
Identical notes ("test", shopping lists) were also visibly identical in the
table. The company had to notify every user and rotate the key, re-encrypting
all notes. A second finding: flipping a byte of a stored note changed the
decrypted text (for example `pay 100` became `pay 900`) and nothing noticed.

## Root cause
**Nonce reuse in a stream cipher (CWE-323) and unauthenticated encryption
(CWE-353).** A stream cipher computes `C = P XOR keystream(key, nonce)`. With
the same key and nonce, every message uses the same keystream, so
`C1 XOR C2 = P1 XOR P2`: the key cancels out, and one known plaintext gives
`P2 = C2 XOR C1 XOR P1`. This is the "two-time pad" (the same mistake broke
WEP and is why AES-GCM forbids nonce reuse). Without a MAC, XOR also lets an
attacker flip chosen plaintext bits by flipping ciphertext bits.

Different from 039, whose broken cookie code also has no MAC and is
attacked by bit flipping (the integrity flaw of the second finding here,
fixed the same way), and from 077 (ECB block swapping): the root cause
studied here is the reused nonce, which leaks plaintext to a passive reader
of the database even when nobody edits anything.

## Solution
`solution.py` keeps `naive_encrypt` and adds `encrypt` / `decrypt`:

1. **Fresh random nonce per message.** 16 bytes from `secrets`, stored in
   front of the ciphertext. Every message gets a different keystream, so
   XORing two ciphertexts yields noise.
2. **Encrypt-then-MAC.** An HMAC-SHA256 tag over `nonce || ciphertext` is
   appended. `decrypt` checks it with `hmac.compare_digest` (constant time)
   *before* decrypting, and raises `TamperedCiphertextError` on any change to
   the nonce, ciphertext or length, or on the wrong key.
3. **Separate keys** for encryption and MAC, derived from the master key with
   different labels.

**This is a teaching construction.** The keystream is built from
HMAC-SHA256(key, nonce || counter) only so the example needs nothing outside
the Python standard library. Do not ship it: real systems should use an
AEAD such as AES-GCM or ChaCha20-Poly1305 from a vetted library (for example
the `cryptography` package), which does steps 1-3 for you.

The tests show that with the original code a 62-byte known note recovers a
61-byte secret note exactly without the key, and a byte flip turns `pay 100`
into `pay 900`; with the fix 1,000 encryptions produce 1,000 different
nonces, the same attack returns garbage, and every tampered, truncated or
wrong-key message is rejected.

## Trade-offs
- Each message grows by 48 bytes (16-byte nonce + 32-byte tag).
- Random 128-bit nonces make a repeat negligible; with AES-GCM's 96-bit
  nonces, NIST limits random nonces to about 2^32 messages per key, so rotate
  keys or use XChaCha20-Poly1305 / AES-GCM-SIV (misuse-resistant) at high
  volume.
- Encryption at rest on the server protects against stolen backups, not a
  compromised server that holds the key. End-to-end encryption, with keys on
  the user's devices, is the stronger (and harder) design.
- Recovering from the incident still means re-encrypting every existing row
  under a new key; keep a key id next to each ciphertext so rotation can be
  done gradually.

## Run
```bash
python -m unittest -v test_solution.py
```
