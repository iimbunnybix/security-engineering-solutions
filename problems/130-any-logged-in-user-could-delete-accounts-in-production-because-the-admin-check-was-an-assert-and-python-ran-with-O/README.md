# 130 · Any logged-in user could delete accounts in production because the admin check was an assert and Python ran with -O

## Problem
A subscription platform's account service has an endpoint for support admins to delete
customer accounts. A customer who was curious about the mobile app's API replayed the
admin request with their own session token, and it worked: they deleted a test account,
then reported it through the bug bounty programme. Every unit test of the endpoint passed,
including the one that checked customers get refused.

## Root cause
The permission check was written as an assertion:

```python
assert actor.is_admin, "only admins may delete accounts"
```

Python's `-O` flag (or `PYTHONOPTIMIZE=1`) **removes every `assert` statement** when the
code is compiled; `__debug__` becomes `False` and the check is simply not there. The
production image had been switched to `python -O` months earlier to strip debug-only code.
Tests and local runs use plain `python`, where the assert raises `AssertionError`, so
nothing showed the difference.

The tests run the same attempt in a fresh interpreter: without `-O` the customer is
refused, with `-O` the account is deleted.

## Solution
- Every security check is an explicit `if` that raises **`PermissionDenied`**, which no
  interpreter flag can remove (`require_admin`).
- `PermissionDenied` is **not** a subclass of `AssertionError`, so code that catches
  assertion errors (test helpers, retry wrappers) never swallows an authorization failure.
- A test runs the check under **`python -O`**, so a future assert-based check, or an
  image that changes flags, fails in CI.

## Trade-offs
- Linters catch this class of bug cheaply: Bandit's `B101` flags `assert` outside tests,
  and a CI rule can ban `assert` in application packages entirely.
- Asserts are still fine for internal "this cannot happen" invariants in non-security
  code, as long as nothing depends on them running.
- Running production with `-O` saves little; if it is not needed, dropping the flag removes
  the difference between test and production behaviour, but the explicit check is still
  required because the flag can come back.

## Run
```bash
python -m unittest -v test_solution.py
```
