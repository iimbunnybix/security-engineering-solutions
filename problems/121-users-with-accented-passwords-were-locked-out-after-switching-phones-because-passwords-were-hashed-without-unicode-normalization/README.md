# 121 · Users with accented passwords were locked out after switching phones, because passwords were hashed without Unicode normalization

## Problem
A French meal-kit company let customers choose any password, including accents and spaces.
After a new Android app release, support received a steady stream of "my password is
correct but the app says it's wrong" tickets, almost all from customers with accented
letters in their passwords who had signed up on another device or on the website. Resetting
the password fixed it until they logged in somewhere else. Some customers gave up and
cancelled their subscription.

In the tests, the password `Crème brûlée à 7h` is 17 code points when sent precomposed and
21 when sent decomposed. Set from one form, the original store rejects the other.

## Root cause
Unicode has more than one way to write the same visible text. `é` can be one code point
(`U+00E9`, the composed form, NFC) or `e` followed by a combining acute accent
(`U+0065 U+0301`, the decomposed form, NFD). Keyboards, input methods, browsers and
operating systems do not all send the same form. The server hashed the exact UTF-8 bytes it
received, so the same password typed on two devices produced two different hashes, and only
one of them matched what was stored.

## Solution
- **Normalize before hashing.** `PasswordStore` applies NFKC to the password at signup and at
  login, as NIST SP 800-63B recommends for passwords containing Unicode. Both forms now map to
  the same string and the same hash. NFKC also folds compatibility characters, such as
  full-width digits (`７` becomes `7`). Plain ASCII passwords are unchanged.
- **Upgrade old hashes on login.** Hashes stored before the fix are marked
  `normalized=False`. For those, login tries the typed password as sent, in NFC and in NFD.
  On a match it rehashes the password normalized, so the next login takes the normal path. A
  failed attempt leaves the record untouched.
- Passwords are still hashed with salted PBKDF2-HMAC-SHA256 and compared in constant time.

## Trade-offs
- NFKC treats a few look-alike characters as equal (the ligature `ﬁ` and `fi`, full-width
  and normal digits). That shrinks the password space slightly. NIST accepts the trade, and
  it is far smaller than the cost of users being locked out.
- A legacy login can cost up to three hash computations. That makes those attempts slower
  and is a bit more work for an attacker's guesses too. It disappears as users log in and
  their hashes are upgraded.
- Users with legacy hashes who never log in keep them indefinitely; a forced reset after a
  deadline closes that out.
- Normalize on the server, never only in the client: old app versions and other clients
  will keep sending whatever their platform produces.

## Run
```bash
python -m unittest -v test_solution.py
```
