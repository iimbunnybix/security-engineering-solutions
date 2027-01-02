# 149 · Checkout page sent shoppers' card numbers to a stranger's server after a CDN script was modified, because the script tag had no integrity hash

## Problem
An online shop's checkout page loads a small card-form helper library from a
public CDN: `<script src="https://cdn.example-static.net/payform/2.4.1/payform.min.js">`.
The shop's own code, servers and deploy pipeline were never touched. An
attacker took over the library maintainer's CDN publishing account and
appended 72 bytes to the already published 2.4.1 file: a line that posts the
card fields to the attacker's server. From then on, every shopper who paid
by card also sent their card number, expiry and CVC to the attacker, until the
shop found out from the card schemes' fraud reports. It faced chargebacks,
a forensic PCI DSS investigation and a mandatory notice to customers.

In the tests the original tag runs the tampered file (the reviewed 59-byte
script plus the 72-byte skimmer) without any complaint.

## Root cause
- The `<script>` tag said *where* to get the code but not *what* the code
  must be. The browser trusts whatever bytes the CDN returns.
- A third-party CDN is someone else's server, so any compromise there
  (publishing account, CDN, build, DNS) runs code on the checkout page, with
  full access to the card form.
- Nothing in review or CI looked for unpinned cross-origin scripts, so the
  risk was invisible.

## Solution
Subresource Integrity (W3C SRI): the page states the expected hash, and the
browser refuses to run a file that does not match. `solution.py` has:

1. **`sri_hash`** computes the value for the reviewed file:
   `sha384-` + base64 of the SHA-384 digest (64 base64 characters);
   `sha256` and `sha512` are also supported, anything else is refused.
2. **`browser_runs`** models the browser check from the spec:
   - parse the `integrity` tokens, ignoring unknown algorithms (`md5-...`)
     and `?options`;
   - keep only the **strongest** algorithm present (sha512 > sha384 >
     sha256), so a matching sha256 cannot override a failing sha512;
   - run the file if **any** listed hash of that algorithm matches the
     fetched bytes (which allows pinning two versions during a rollout);
   - with no usable hash at all, there is no check and the file runs.
   With the reviewed hash in place the tampered file is blocked.
3. **`lint_page`** parses the page with `html.parser` and, for every
   cross-origin `<script src>` and `<link rel=stylesheet|preload|modulepreload>`
   (relative and `//host` URLs resolved first, default ports normalised),
   reports a missing or unusable `integrity` and a missing `crossorigin`.
   The incident's page gets 2 findings; the pinned tag gets none. Run it in
   CI so an unpinned tag never ships.

`crossorigin="anonymous"` matters: SRI on a cross-origin file needs a CORS
response, and without the attribute the browser blocks the file instead of
checking it.

## Trade-offs
- The hash pins one exact file. Versioned URLs are required (never
  `latest/`), and every upgrade means reviewing the new file and updating the
  hash. Libraries that change on the server side, such as a payment
  provider's own loader script, cannot be pinned; for those,
  rely on the provider's hosted fields/iframe so card data never touches the
  page's own DOM.
- A blocked script breaks the feature it provides; that is the right failure
  on a checkout page, but watch for it (CSP `report-to`, error monitoring).
- Self-hosting the reviewed file removes the third party from the runtime
  path entirely and is often simpler. A Content-Security-Policy that limits
  script origins (problem 137) complements SRI but does not check content.
- The linter only sees static HTML; tags inserted by JavaScript at runtime
  need the same rule in the code that creates them.

## Run
```bash
python -m unittest -v test_solution.py
```
