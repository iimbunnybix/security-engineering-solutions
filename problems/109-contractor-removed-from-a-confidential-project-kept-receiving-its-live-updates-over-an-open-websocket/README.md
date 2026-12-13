# 109 · Contractor removed from a confidential project kept receiving its live updates over an open WebSocket

## Problem
A team collaboration app pushes comments, task changes and file names to the
browser over a WebSocket. When a user opens a project, the browser sends
`subscribe {project}` and the hub checks that the user is a member before
adding the subscription. After that, every update to the project is fanned
out to all of its subscribers.

During an acquisition, a contractor was removed from the confidential deal
project when their engagement ended. Three weeks later the security team found
that the contractor's laptop had kept the project tab open the whole time and
had received every comment, due-diligence file name and task update since
their removal, including the target company's name before the announcement.
Removing them had blocked the REST API and page loads, so everyone believed
access was gone.

In the simulation, a contractor subscribed while a member and was then
removed; of **500** updates published afterwards, the original hub delivers
**all 500** to them.

## Root cause
**Authorization was checked once, at the start of a long-lived session, and
never again.** HTTP requests are authorized one by one, so revoking access
takes effect on the next request. A WebSocket subscription is a standing
grant: the check at `subscribe` time was treated as valid for the lifetime of
the connection, which can be days or weeks for a tab that is never closed.
Revocation had nothing to act on, because the hub neither listened for
membership changes nor asked again when delivering.

## Solution
`LiveHub` does both:

1. **Revoke on removal.** It listens to the membership service's removal
   events and drops that user's subscription on every open connection,
   sending `access-revoked:{project}` so the UI can close the view.
2. **Authorize every delivery.** Before pushing an update it checks that the
   recipient can still read the project, and drops the subscription if not.
   This is the backstop for removal events that are lost, delayed, or never
   fired (a change made directly in the database).

With the same scenario the removed contractor receives **0** of 500 updates,
other members are unaffected, and a re-added member can subscribe again.

## Trade-offs
- A membership check per message per recipient costs a lookup during fan-out.
  Keep membership in a local cache invalidated by the same removal events,
  and bound the staleness (e.g. 30 seconds) if the cache cannot be
  invalidated reliably.
- Also bound the connection itself: re-authenticate WebSockets periodically
  (close and require a fresh token when the session or access token expires)
  so revoked sessions and deactivated accounts are cut off too.
- Data already pushed cannot be recalled; this limits the leak to the time
  between revocation and the next delivery check.

## Run
```bash
python -m unittest -v test_solution.py
```
