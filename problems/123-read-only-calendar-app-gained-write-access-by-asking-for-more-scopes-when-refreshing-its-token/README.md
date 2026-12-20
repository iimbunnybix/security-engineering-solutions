# 123 · Read-only calendar app gained write access by asking for more scopes when refreshing its token

## Problem
A company runs an OAuth authorization server so third-party apps can use its calendar API.
A user connected a scheduling app and approved only "read your calendar" (`calendar.read`).
Weeks later she found meetings created and moved in her calendar by that app. The app had
never shown her a new consent screen: every hour, when its access token expired, it called
the token endpoint with `grant_type=refresh_token` and `scope=calendar.read calendar.write`,
and the server issued a token with write access. A security review found a few hundred
connected apps whose live tokens held scopes their users had never approved, so the company
had to revoke them and notify the affected users.

In the tests, a refresh token issued for `calendar.read` gets `calendar.write` from the
original endpoint just by asking, and the calendar API then accepts edits.

## Root cause
The refresh handler looked up the refresh token only to find the user and client, then built
the new access token from the `scope` parameter the client sent. The one thing the user
actually approved, the consented scope list, was never compared with the request. RFC 6749
section 6 says the requested scope "MUST NOT include any scope not originally granted by the
resource owner". The server treated the client's request as the grant.

## Solution
- The server stores the consented grant (user, client, scopes) next to each refresh token and
  treats that record as the only source of truth.
- `refresh` handles three cases:
  - **scope omitted**: the token gets the full original grant (as RFC 6749 requires);
  - **scope is a subset of the grant**: the token gets exactly that subset, so clients can
    still ask for less (least privilege);
  - **scope asks for anything extra** (or is empty): the request is refused with
    `invalid_scope` and no token is issued.
- Asking for less once does not shrink the stored grant; a later refresh without `scope` gets
  the full consented set again.
- The refresh token must belong to the calling client (`invalid_grant` otherwise).

Rejecting, rather than quietly trimming the request to the grant, tells the client developer
that the only way to get more access is to send the user back through consent.

## Trade-offs
- Some apps that relied on the bug break with `invalid_scope`. That is intended, but it is
  worth warning registered developers and logging rejected refreshes before turning it on.
- Scope names are compared exactly (case-sensitive), as RFC 6749 section 3.3 specifies; a
  server with hierarchical scopes (where `calendar` implies `calendar.read`) needs a proper
  "is covered by" check instead of a set subset test.
- The fix stops widening at refresh time only. The same check belongs everywhere tokens are
  minted (token exchange, client credentials), and incremental authorization still needs a
  real consent screen that updates the stored grant.
- Refresh token rotation and revocation are out of scope here; the earlier problem on stolen
  refresh tokens covers reuse detection.

## Run
```bash
python -m unittest -v test_solution.py
```
