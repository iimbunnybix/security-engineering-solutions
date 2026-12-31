# 145 · A logged-in user deleted other customers' accounts, because the device id was pasted into an internal service URL and "../" segments changed the path

## Problem
A smart-home company's public API gateway lets customers remove a paired
device with `DELETE /me/devices/{device_id}`. The gateway checks the session,
then calls the internal device service at
`/users/{user_id}/devices/{device_id}` using its own service credentials.
The internal service trusts the gateway completely, so it has no per-user
checks. During a bug-bounty test a researcher sent the device id
`../../../admin/users/u-victim` (URL-encoded so the public router passed it
through as one parameter) and the victim's account was deleted, along with
all their devices.

In the tests the attacker deletes the victim's whole account (status
**204**) and, with a shorter `../../` id, one of the victim's devices,
while logged in only as himself.

## Root cause
The gateway built the internal URL with an f-string:
`f"/users/{me}/devices/{device_id}"`. The device id came from the request
path and was never checked, so it could contain `/` and `..`. Like most
HTTP servers and frameworks, the internal service resolves dot segments
before routing, so `/users/u-mallory/devices/../../../admin/users/u-victim`
became `/admin/users/u-victim`. The request carried the gateway's trusted
identity, so the internal service did what it was told. This is server-side
path traversal (sometimes called "secondary context" traversal): the attack
never touches the file system, it rewrites another service's URL.

## Solution
- `validate_device_id` accepts only the format the device service actually
  issues (`d-` followed by 8 lowercase letters or digits, `re.fullmatch`)
  and the gateway answers **400** for anything else. This is the check that
  stops `..`: `quote("..", safe="")` returns `".."` unchanged, because `.`
  is an unreserved URL character that never needs encoding.
- `path_segment` percent-encodes every user-influenced value with
  `quote(value, safe="")`, so `/`, `?`, `#` and `%` cannot end the segment
  or start a query string (`a/b` becomes `a%2Fb`).
- With the fix the attacker can still delete his own device, a traversal id
  gets 400, and the victim's bare device id finds nothing under the
  attacker's user (404).

## Trade-offs
- An allowlist pattern must match every id format really in use; a migration
  to UUIDs means changing it, so keep the pattern next to the code that
  issues ids.
- The deeper problem is an internal service that does whatever the gateway
  asks. Passing the end user's identity (for example a signed token) and
  checking ownership in the device service, and not exposing admin routes
  on the same listener, limits what any gateway bug can do.
- Building URLs with a client library's path parameters (instead of string
  formatting) gives encoding for free, but still needs validation for `..`.

## Run
```bash
python -m unittest -v test_solution.py
```
