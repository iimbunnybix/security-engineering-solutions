# 097 · Every visitor's product page started loading app.js from an unknown domain, served from the CDN cache

## Problem
An online store serves product pages through a CDN that caches HTML for a
few minutes to absorb traffic (most of its page views are cache hits). The
security team's Content-Security-Policy report endpoint suddenly filled with
violations: browsers of ordinary shoppers were being told to load
`https://<unknown-host>/static/app.js` instead of the store's own script.
Pages fetched straight from the origin looked fine; only cached copies were
wrong, and purging the CDN fixed it until it came back a few minutes later.
Had the store not had a strict CSP, every shopper on that page would have run
the attacker's JavaScript on the store's origin, with access to the session,
the checkout form and saved addresses.

## Root cause
**Web cache poisoning through an unkeyed input (CWE-349, CWE-644).** The
page template builds absolute URLs (the `<script src>` and the
`<link rel="canonical">`) from `X-Forwarded-Host`, falling back to `Host`.
That header is sent by the client and the CDN passes it through. The CDN's
cache key is only method + path, and the app does not say (with `Vary`) that
the page depends on that header. So one request:

```
GET /products/42
Host: shop.example
X-Forwarded-Host: attacker-host
```

produces a page with `src="https://attacker-host/static/app.js"`, the CDN
stores it under `GET /products/42`, and every shopper after that receives the
poisoned copy until it expires. The attacker repeats the request just after
each expiry.

**How this differs from 024 (password-reset host poisoning):** there the
forged host lands in one email sent to one victim, and the attacker needs
that victim to click. Here the forged host lands in a *shared cache*, so a
single request attacks every visitor, with no interaction beyond opening the
page. The allow-listed host fix is the same idea; the cache layer is new.

## Solution
`solution.py` keeps `naive_handle` and `NaiveSharedCache` and adds two
independent layers:

- **The app only uses allow-listed hosts.** `trusted_public_host` checks
  `X-Forwarded-Host` and then `Host` against `ALLOWED_PUBLIC_HOSTS` after
  trimming and lower-casing. A value that is not on the list is ignored and
  the canonical host is used, so a forged header just produces the normal
  page. Exact matching rejects look-alikes such as
  `shop.example.attacker-host`, `evilshop.example` and
  `shop.example@attacker-host`.
- **The app declares its inputs, and the cache honours them.** `handle`
  sends `Vary: X-Forwarded-Host, Host`. `SafeSharedCache` adds the request's
  value for every `Vary` header to the cache key, so a page built for one
  host is never served to a request with another, and it refuses to store
  `Vary: *` responses (RFC 9111 says those can never be reused). A test shows
  this layer alone stops the poisoning even with the original page logic.

The tests use the harmless marker host `poison-marker.test` (the `.test`
TLD is reserved and never resolves) and show the marker reaching every
visitor through the naive cache, and never reaching them through the fix.

## Trade-offs
- The simplest robust fix is to not derive URLs from request headers at
  all: put the public origin in configuration, or use relative URLs for your
  own scripts. The allow-list exists for sites that really serve several
  hostnames.
- `Vary` on a header with many values splits the cache into many variants
  and lowers the hit rate. With the allow-list in place the header can only
  take a handful of values, so the split is small. Many CDNs handle `Vary`
  poorly; the alternative is to add the header to the CDN's cache key
  configuration or strip `X-Forwarded-Host` at the edge if the origin does not
  need it.
- Other unkeyed inputs cause the same bug: `X-Forwarded-Scheme`,
  `X-Original-URL`, unkeyed query parameters, cookies that change the page.
  Audit every request field the page reads against the cache key; tools like
  "param miner" exist to find them.
- Strip or overwrite `X-Forwarded-*` headers at the first trusted proxy so
  the origin only ever sees values the proxy set (see 029 for the same issue
  with `X-Forwarded-For`).

## Run
```bash
python -m unittest -v test_solution.py
```
