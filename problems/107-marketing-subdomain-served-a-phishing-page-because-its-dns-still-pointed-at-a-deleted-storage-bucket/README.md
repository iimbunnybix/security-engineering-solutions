# 107 · Marketing subdomain served a phishing page because its DNS still pointed at a deleted storage bucket

## Problem
A retailer ran a spring campaign at `promo.example.com`, a CNAME to a static
website hosted in a cloud storage bucket. When the campaign ended, the
marketing team deleted the bucket to save money. Nobody removed the DNS record.

Months later customers reported a "claim your loyalty refund" page on
`promo.example.com` asking for card details. An attacker had created a bucket
with the same (globally unique, now free) name and uploaded their own site.
Because the page sat on a real `example.com` subdomain, it passed customers'
"check the address bar" test, could read cookies scoped to `.example.com`, and
could even obtain a valid TLS certificate for the name.

The security team did have a weekly DNS audit. It reported all records healthy
the whole time.

## Root cause
- **A CNAME to a cloud provider is only safe while we own the resource behind
  it.** On many providers (storage buckets, app hosting, CDN distributions,
  Pages sites) any customer can claim a freed name, so a dangling record hands
  our subdomain to whoever claims it first.
- **The audit checked the wrong thing.** It flagged a CNAME only when its
  target stopped resolving. Once the attacker re-created the bucket, the target
  resolved again, so the audit was blind exactly when the record was being
  abused. At best it catches the short window between deletion and reclaim.

## Solution
`audit` in `solution.py` compares the zone with our own inventory instead of
asking DNS:

1. Keep only `CNAME` records whose target ends with a known takeover-prone
   provider suffix (`TAKEOVER_PRONE_SUFFIXES`). Suffixes start with a dot, so
   `evilgithub.io` does not match `.github.io`.
2. Build an inventory of hostnames held by our cloud accounts (in production,
   from each provider's list API; here, a plain list).
3. Flag every such CNAME whose target is not in the inventory. Hostnames are
   lower-cased and stripped of the trailing root dot first, so `X.GitHub.io.`
   and `x.github.io` compare equal.

The tests show the naive audit reporting nothing once the bucket is reclaimed,
and the inventory audit flagging `promo.example.com` while leaving the owned
docs site, our own hosts and `A` records alone.

## Trade-offs
- The audit is only as good as the inventory. A resource in an account the
  scanner cannot see is reported as "not owned" (noisy but safe); a stale
  inventory that still lists a deleted resource hides the problem.
- The suffix list must be maintained as providers and regions change. Unknown
  providers are not flagged at all, so err on the side of adding suffixes.
- Detection is a backstop. The real fix is process: delete the DNS record
  **before** the resource, and manage both in the same infrastructure-as-code
  change so they cannot drift apart.
- `A`/`AAAA` records to released elastic IPs and `NS` delegations to deleted
  hosted zones are other takeover routes not covered here.

## Run
```bash
python -m unittest -v test_solution.py
```
