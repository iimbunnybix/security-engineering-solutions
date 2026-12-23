# 129 · Guest Wi-Fi users reached the admin API because the office IP allowlist compared address strings

## Problem
A logistics company's internal admin API (refunds, driver payouts, account unlocks) had no
login of its own: it trusted "only the office network can reach it". A penetration tester
on the **guest Wi-Fi** in the lobby listed every driver's bank details and issued a test
refund within ten minutes. The same week, staff connecting through the new dual-stack
proxy were locked out of the admin tools for no visible reason.

## Root cause
The allowlist was meant as `10.1.0.0/16` (office LAN) and `172.16.8.0/24` (VPN), but it
was implemented as text prefixes:

```python
client_ip.startswith("10.1") or client_ip.startswith("172.16.8")
```

An IP address is a number, not text. `"10.1"` is also the start of `10.10.x.x` through
`10.199.x.x`, which included the guest Wi-Fi range `10.100.0.0/16` and another team's
`10.15.0.0/16`; `"172.16.8"` also matches `172.16.80.x` to `172.16.89.x`. In the other
direction, an IPv4 client seen by a dual-stack (IPv6) socket arrives as the IPv4-mapped
address `::ffff:10.1.4.20`, which starts with neither prefix, so real staff were refused.

## Solution
- Parse the allowlist with `ipaddress.ip_network(..., strict=True)`, so a typo with host
  bits set (`10.1.0.5/16`) fails at startup instead of meaning something else.
- Parse the client address with `ipaddress.ip_address`; anything that does not parse is
  refused (fail closed).
- **Unwrap IPv4-mapped IPv6** addresses before the check, so IPv4 rules apply to them.
- Check real membership (`address in network`), only between addresses and networks of
  the same IP version.

The tests show the guest phone `10.100.7.33` allowed before and refused after, and the
mapped office address refused before and allowed after.

## Trade-offs
- The check is only as good as the address it is given. Behind a proxy, take the client
  address from the hop you trust, never straight from `X-Forwarded-For` (see problem 029).
- Network location is weak authentication: anyone on the allowed network (or with malware
  on a laptop there) gets in. The admin API should also require SSO login and per-action
  permissions; the allowlist is an extra layer, not the gate.
- The same string-prefix bug appears with hostnames (`endswith("example.com")` matches
  `evil-example.com`) and with paths; compare parsed values, not text.

## Run
```bash
python -m unittest -v test_solution.py
```
