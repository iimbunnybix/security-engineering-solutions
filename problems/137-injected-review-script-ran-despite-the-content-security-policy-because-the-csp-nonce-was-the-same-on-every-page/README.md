# 137 · Injected review script ran despite the Content-Security-Policy, because the CSP nonce was the same on every page

## Problem
A fashion shop had rolled out a strict Content-Security-Policy, `script-src
'nonce-…'`, so that even if someone managed to inject HTML, the browser would refuse to
run any inline script without the right nonce. Months later a change to the review
widget let raw HTML through. Within a day an attacker posted a "review" containing a
`<script>` that sent visitors' session cookies to their server, and it ran in every
shopper's browser that opened the product page. The CSP that was supposed to be the
safety net for exactly this mistake did nothing; hundreds of sessions were hijacked
before the review was removed.

## Root cause
The nonce was generated once, when the server process started, and reused for every
response. A nonce is not secret from the person viewing the page: it is printed in the
HTML on every legitimate `<script nonce="…">`. So the attacker loaded the page once,
copied the nonce, and wrote it on their injected script. To the browser that script
looked exactly like one of the site's own. A CSP nonce only works if the attacker cannot
know it when writing the payload, which means it must be new and unpredictable in every
response.

## Solution
`ShopServer.get_product_page` creates a fresh nonce per response with
`secrets.token_urlsafe(16)` (128 bits, the size the CSP specification recommends as a
minimum), puts it in that response's `Content-Security-Policy` header and on that
response's own script tags, and sends `Cache-Control: no-store`, because a cache that
replays one HTML response replays its nonce to everyone. The tests model a browser that
runs only scripts whose nonce matches the header:
- the attack (copy the nonce from one page view, inject, victim loads the page) runs the
  cookie-stealing script on the naive server and is blocked on the fixed one;
- the page's own script still runs, header and body share one nonce, and 1,000 page
  views get 1,000 different nonces;
- scripts without a nonce are blocked as before.

## Trade-offs
- The real bug is the HTML injection; it must be fixed with output encoding or
  sanitisation (see problems 014 and 106). CSP limits the damage when that fails.
- Per-response nonces make HTML responses uncacheable by shared caches. Pages that must
  be cached can use hash-based CSP (`'sha256-…'` of each allowed inline script) instead,
  which stays valid across responses because it allows only that exact script text.
- A nonce does not stop an attacker who can inject *into* an existing nonced script or
  control a `src` that the policy allows; `'strict-dynamic'` also trusts scripts loaded by
  nonced scripts. Keep inline scripts free of user data.
- Frameworks and CDNs that rewrite or inject scripts need the nonce passed to them per
  request; a hard-coded nonce in a template or edge config recreates this bug.

## Run
```bash
python -m unittest -v test_solution.py
```
