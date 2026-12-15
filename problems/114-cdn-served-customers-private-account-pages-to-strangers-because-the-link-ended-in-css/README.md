# 114 · CDN served customers' private account pages to strangers because the link ended in .css

## Problem
A shop put a CDN in front of its site and configured it to cache every URL
ending in `.css`, `.js` or `.png`. Months later a security researcher reported
that he could read other customers' names, addresses and order lists. He only
needed a customer to open a link to the shop's own, genuine domain:

`https://shop.example/account/logo.css`

The customer saw their normal account page. The researcher then opened the same
link without logging in and received that customer's page from the CDN. The
first test replays exactly this. The attack is known as **web cache deception**.

## Root cause
The app and the CDN understood the same URL differently.
- **The app** used a prefix rule: everything below `/account/` showed the account
  page, so the invented `logo.css` was ignored.
- **The CDN** looked only at the ending: `.css` means a static file that is the
  same for everybody, so it stored the response and gave it to the next visitor.

Neither rule looks wrong on its own. In addition, the account page did not send a
`Cache-Control` header saying that it was private.

## Solution
Both sides are fixed, and the tests show that either fix alone stops the attack.
- **App (`FixedShop`)**: `/account` matches exactly, so `/account/logo.css` is a
  404. Private pages send `Cache-Control: private, no-store`.
- **CDN (`may_cache`)**: a response is stored only if the app marks it `public`
  **and** its content type fits the ending. An HTML page named `.css` is never
  stored, even when it is wrongly marked as public.

The real stylesheet is still cached. Variations such as `/account;x.css` and
`/account%2Fx.css` are tested too, because servers and CDNs often disagree about
those characters.

## Trade-offs
- Every static file now needs a correct `Cache-Control` header. A forgotten
  header means slower pages instead of a data leak, which is the better failure.
- Exact routes can break old links that relied on the prefix rule. Redirect the
  ones you know about to the correct page.
- Serving static files from their own path or hostname, and caching only there, is
  simpler still if you can move them.
- Pages that are already stored remain available, so clear the CDN cache when
  releasing the fix.
- Cookies with `SameSite=Lax` do not prevent this, because the customer opens the
  link as a normal page visit, for which such cookies are sent.

## Run
```bash
python -m unittest -v test_solution.py
```
