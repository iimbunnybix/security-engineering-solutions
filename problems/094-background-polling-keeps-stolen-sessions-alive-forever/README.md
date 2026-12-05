# 094 · A stolen session cookie kept working for weeks because the inbox tab kept polling

## Problem
A customer-support web app keeps sessions server-side with a 30-minute idle
timeout: each authenticated request moves the expiry 30 minutes forward. The
single-page app polls `/api/notifications` every 60 seconds to update the
unread badge.

Two incidents came from the same design:

- **Shared computer.** An agent logged in on a kiosk PC in a branch office
  and walked away with the tab open. The poll counted as activity, so the
  session never went idle, and the next person to sit down had the agent's
  access days later.
- **Stolen cookie.** Malware on a contractor's laptop copied the session
  cookie. The attacker ran a script that requested a page every 25 minutes
  and kept using the account for weeks. Nothing ever ended the session,
  because no rule capped its total age.

In the simulation (`NaiveSessionStore`) a polling tab and a script replaying
the cookie every 25 minutes are both still authenticated after a full week.

## Root cause
- **Machine traffic counted as human activity.** An idle timeout exists to
  detect that nobody is at the keyboard, but the timer was reset by requests
  that a browser tab makes on its own.
- **No absolute lifetime.** A sliding timeout alone lets any session live
  forever as long as something keeps touching it, which is exactly what an
  attacker holding the cookie does.

This is different from revoking sessions on password reset (problem 007),
rotating the ID at login (020), step-up for sensitive actions (042) and
refresh-token reuse detection (044): those react to an event, while here
nothing ever happens that would trigger them.

## Solution
`SessionStore` tracks two clocks per session:

1. **Absolute lifetime.** `created_at` is set at login and never changes. At
   `MAX_SESSION_AGE_SECONDS` (12 hours) the session ends whatever the user
   does, and is deleted so it cannot be revived.
2. **Idle timer extended only by people.** `is_background_request` marks
   requests to known polling endpoints, or with the
   `X-Background-Request: 1` header the app adds to timer-driven calls.
   Those requests are answered while the session is valid but do not move
   `last_active_at`.
3. `seconds_until_expiry` returns the earlier deadline so the UI can warn
   "you will be signed out in 2 minutes" before either limit.

With the same simulation, the polling tab's last successful request is at
29 minutes, and a script replaying the stolen cookie every 25 minutes loses
access at 11 h 40 min, its last request before the 12-hour cap.

## Trade-offs
- The absolute lifetime makes people who work long shifts sign in again;
  pick it from real working patterns (8-12 hours is common) and warn before
  it hits. SSO makes the re-login quick.
- An attacker who forges real "user" requests still keeps the session for up
  to 12 hours. The cap limits the damage window; detecting the theft needs
  more (binding sessions to device signals, anomaly detection, short-lived
  tokens bound to a key).
- The background marker is set by the client. A malicious client can omit
  it, but that only lets it do what the naive store allowed; the absolute
  cap still applies. The path list protects against honest clients that
  forget the header.
- Shortening the poll or moving to server push does not fix anything by
  itself; any automatic traffic must be kept out of the idle timer.

## Run
```bash
python -m unittest -v test_solution.py
```
