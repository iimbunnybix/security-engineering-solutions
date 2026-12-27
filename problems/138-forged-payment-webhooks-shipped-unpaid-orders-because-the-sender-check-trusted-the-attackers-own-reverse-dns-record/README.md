# 138 · Forged payment webhooks shipped unpaid orders, because the sender check trusted the attacker's own reverse DNS record

## Problem
An electronics shop marks an order as paid when its payment provider calls a
"payment succeeded" webhook. Instead of verifying a signature, the endpoint checked
where the request came from: it looked up the reverse DNS (PTR) name of the client IP
and accepted the call if the name ended in the provider's domain. Over one weekend 37
orders for phones and laptops were marked paid and shipped although no money ever
arrived. Finance found them at month-end reconciliation; the goods were gone.

## Root cause
A PTR record is published by whoever controls the **IP address**, not by the domain it
names. Anyone with a cloud server or a small IP block can set its reverse name to
anything, including `hooks.paymentsprovider.example`. The attacker did exactly that for
their own server and sent forged webhooks; `naive_is_provider` saw a provider-looking
name and trusted it. The suffix test was also too loose: `endswith("paymentsprovider.example")`
accepts `hooks.evilpaymentsprovider.example`, a domain anyone can register.

## Solution
`is_provider` uses forward-confirmed reverse DNS (FCrDNS):
1. Look up the PTR name of the client IP and normalise it (lower case, no trailing dot).
2. Require it to be the provider's domain or a subdomain **on a label boundary**
   (`name == domain or name.endswith("." + domain)`).
3. Resolve that name forward (A/AAAA records). Those records live in the provider's
   zone, which the attacker cannot edit, so the client IP must be among them.

The attacker's IP still has the spoofed PTR, but `hooks.paymentsprovider.example`
resolves only to the provider's own addresses, so the forged webhook gets a 403 and the
order stays unpaid. Missing PTR records, PTR names without address records and
look-alike domains are all rejected.

## Trade-offs
- FCrDNS proves the IP belongs to a name in the provider's zone; it does not prove the
  request body is genuine. The real fix for webhooks is an HMAC signature over the raw
  body with a per-merchant secret and a timestamp (problems 016, 057 and 102 in this
  repository); use network checks only as an extra layer.
- Two DNS lookups per webhook add latency and a dependency on DNS. Cache results for
  the record's TTL, and fail closed (reject and let the provider retry) when DNS is down.
- Many providers publish their webhook IP ranges; an allowlist of those ranges avoids
  DNS entirely but must be updated when the provider adds addresses.
- Behind a proxy or load balancer the TCP peer is the proxy, and the client IP must come
  from a trusted header set by your own proxy, never from one the client can send
  (problem 029).

## Run
```bash
python -m unittest -v test_solution.py
```
