# 150 · Shoppers saved their cards into a stranger's account after clicking a language-switch link, because a newline in the link added a Set-Cookie header

## Problem
A fashion retailer's storefront runs on an in-house Python HTTP layer that
writes response headers itself. The language picker links to
`/lang?to=fr&next=/cart`; the handler answers `302` with
`Set-Cookie: lang=fr` and `Location: /cart`. Support started getting calls
from shoppers who saw someone else's name and order history after checkout,
and later from the card issuer: cards saved during those sessions were being
used by one person.

The attacker had posted "shop in French" links in a deals forum:
`/lang?to=fr%0D%0ASet-Cookie:%20session=<his own session>&next=/cart`. The
framework decoded `%0D%0A` to CR LF, the handler pasted the value into the
`Set-Cookie` line, and the browser received a second header that replaced
the shopper's session with the attacker's logged-in session. Shoppers then
checked out, saved their cards and addresses into *his* account, and he
used them later. The same hole let a link end the headers and write its own
page body (`<h1>Enter your card</h1>`) on the shop's domain.

The tests reproduce both: the original handler emits
`Set-Cookie: session=attacker-session-0001; Path=/` as a real second
header, and the splitting link produces a response whose body is the
attacker's HTML.

## Root cause
**HTTP response splitting / header injection (CWE-113).** HTTP/1.1 ends a
header at CRLF and ends all headers at an empty line. The response writer
joined `name: value` strings without checking them, so any CR or LF in a
value, which a URL carries easily as `%0D%0A`, gave the link author the
power to write headers and body. Two further mistakes made it worse:
- the cookie took any string as a language code, though only 4 exist;
- `next` went into `Location` raw, instead of as an encoded local path.

## Solution
`solution.py` keeps `naive_serialize` / `naive_language_switch` and adds:

1. **One validating writer for every response** (`safe_serialize`):
   header names must be RFC 9110 tokens, and values may not contain CR, LF,
   NUL, DEL or any other control character (tab is allowed, as the RFC
   says). A violation raises `HeaderInjectionError`: a server bug, not
   something to clean up quietly. Because the check sits in the writer,
   every handler gets it, including ones written next year.
2. **Allowlist the cookie value**: only `en`, `fr`, `de`, `es`; anything
   else becomes `en`. The cookie also gets `SameSite=Lax`.
3. **Encode the redirect**: `next` must be a local path (a single leading
   `/`, not `//` or `/\`), and it is percent-encoded with `urllib.parse.quote`,
   so CR LF becomes `%0D%0A` and `/categoría/niños` becomes
   `/categor%C3%ADa/ni%C3%B1os`. Other targets go to `/`.

With the fix, every attack link yields exactly 3 headers (`Location`,
`Set-Cookie`, `Content-Length`) and an empty body.

## Trade-offs
- Many mainstream servers and frameworks already refuse CR/LF in header
  values, but in-house layers, proxies and "raw" response APIs often do not.
  The check is cheap, so do it in your own writer rather than rely on the
  layer below.
- Raising instead of stripping turns a bad link into a 500 for that request.
  That is deliberate: stripping would still set an attacker-chosen cookie
  value, and the error shows up in monitoring.
- Problem 100 met the same CRLF flaw inside a `Content-Disposition`
  filename; 020 covers rotating the session at login, which would not have
  helped here, because the victim was never asked to log in.
- Showing "signed in as ..." on the checkout page helps victims notice a
  swapped account, but it is a safety net, not a fix.

## Run
```bash
python -m unittest -v test_solution.py
```
