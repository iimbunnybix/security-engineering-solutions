# 096 · A read-only API key used by a reporting dashboard deleted customer projects

## Problem
A project-management SaaS issues API keys with scopes. The scope check in
front of every handler is simple: GET and HEAD need `read`, all other methods
need `write`. Customers give `read`-only keys to BI and reporting tools.

One customer's reporting vendor was compromised. The attacker used the
read-only key and sent `GET /projects/7` with the header
`X-HTTP-Method-Override: DELETE`. The scope check saw GET and allowed it; the
web framework, which honours the override header so that old clients behind
GET/POST-only proxies can send PUT and DELETE, routed the request to the
DELETE handler. Dozens of projects disappeared before anyone noticed that
the audit log showed deletions by a key that "could only read".

## Root cause
**Authorisation and routing used two different views of the same request
(CWE-863, CWE-650).** The scope middleware read `request.method`; the
router read the overridden method. Whenever two layers each work out "what
is this request?" on their own, an attacker looks for input that makes them
disagree. The framework also accepted the override on GET, a method that
HTTP defines as safe and that caches, proxies and CSRF defences assume never
changes data.

Different from 032 (path case/normalisation tricks the admin check), 048
(duplicate JSON keys parsed differently by gateway and app) and 073 (a route
with no permission check at all). Here every route is checked, but against
the wrong method.

## Solution
`solution.py` keeps `naive_handle` and adds `handle`:

- **One effective method, used everywhere.** `effective_method` resolves the
  override exactly once; the scope check and the router both receive that
  value, so they cannot disagree.
- **Overrides only on POST.** `GET`/`HEAD` with an override header (even an
  empty one) get 400 Bad Request. This matches common defaults; for example
  Express's `method-override` middleware accepts overrides only on POST unless
  configured otherwise.
- **Allowlisted targets.** POST may become PUT, PATCH or DELETE only, never
  GET (which would dodge write-only protections) or TRACE.
- Header names are matched case-insensitively and the value is trimmed and
  upper-cased before checks.

The tests show the read-only key deleting a project through the original
code, and the fixed code refusing GET overrides, refusing a read-only POST
override with 403, and still allowing a write key to delete.

## Trade-offs
- Rejecting overrides on GET could break a very old client that relied on
  it; such clients were already breaking HTTP semantics and caches.
- The best option is usually to turn method overriding off entirely: modern
  proxies and browsers (`fetch`) pass PUT, PATCH and DELETE fine. Keep it
  only if you have measured clients that need it.
- The same "two layers, two answers" bug appears with `_method` form fields,
  `X-Original-URL`/`X-Rewrite-URL` headers and path rewrites in reverse
  proxies: authorise on the final, resolved request, ideally computed in one
  place.

## Run
```bash
python -m unittest -v test_solution.py
```
