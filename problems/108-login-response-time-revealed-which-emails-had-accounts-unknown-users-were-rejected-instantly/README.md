# 108 · Login response time revealed which emails had accounts: unknown users were rejected instantly

## Problem
A telehealth platform's login API answered every failure with the same body,
`invalid email or password`, precisely so attackers could not tell which
emails belonged to patients. A penetration tester still built a list of
registered patients from a leaked marketing list of 200,000 emails.

They simply timed the responses. Unknown emails came back almost immediately;
registered emails took about 100 ms longer, because only then did the server
run the deliberately slow password hash. A handful of requests per email was
enough to separate the two groups despite network jitter. Knowing someone is a
patient of a specific clinic is itself sensitive, and the confirmed list made
targeted phishing and credential stuffing far more effective.

## Root cause
The handler returned early when the email was not found (or the account had
no password, e.g. SSO-only), skipping the expensive hash. The *message* was
identical, but the *amount of work* depended on whether the account existed,
and work shows up as response time. In the simulation (`HASH_ITERATIONS =
1000`, charged at 100 ms on a fake clock) the naive handler takes 0.0 s for an
unknown email and 0.1 s for a known one.

## Solution
`LoginService` in `solution.py` does exactly one full-cost verification on
every request:

1. At startup it hashes a random throwaway password with the **current**
   iteration count to make `dummy_hash`.
2. If the email is unknown, or the user has no password, it verifies the
   submitted password against `dummy_hash` instead of returning early.
3. It decides the result only after the hash ran, and success requires both
   "a real password hash exists" and "it matched", so the dummy can never log
   anyone in. Digests are compared with `hmac.compare_digest`.

Tests use a fake clock that the hasher advances by its iteration count, so the
timing comparison is exact and deterministic instead of depending on real CPU
time. They show the naive handler leaking (0 s vs 0.1 s) and the fixed handler
taking the same time for real, SSO-only and unknown accounts.

## Trade-offs
- Every request to an unknown email now costs a full hash, so bulk probing is
  more expensive for the server too. Pair this with rate limiting (see the
  login throttling problems) rather than relying on it alone.
- Equal work only holds while users' hashes share the dummy's cost. Users with
  old, cheaper hashes (before a cost increase) are still faster; rehash them on
  their next successful login so the population converges.
- Other paths leak the same fact: sign-up ("email already taken"), password
  reset, and lockout messages. Each needs the same treatment.
- Adding random sleep instead is weaker: averaging many requests removes the
  noise, while the work difference remains.

## Run
```bash
python -m unittest -v test_solution.py
```
