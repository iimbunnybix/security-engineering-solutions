# 139 · Business users got "link expired" and a mail scanner got their sessions, because the magic login link signed in on GET

## Problem
A B2B invoicing app switched to passwordless sign-in: enter your email, receive a
one-time link, click it, you are in. Consumer users loved it. Users at larger companies
filed tickets that every link said "This link has expired", even when clicked seconds
after it arrived. While investigating, the team found sessions for those users created
from data-centre IP addresses belonging to email-security vendors, a minute before the
user's own click. Those sessions were valid, logged-in sessions to the customer's
invoices.

## Root cause
The link handler was an HTTP **GET** that did two things: consume the one-time token and
issue a session cookie. Corporate mail gateways (and chat/link-preview bots) fetch every
link in an incoming message to check it for malware before the user sees it. HTTP defines
GET as a *safe* method that must not change server state, and such tools rely on that.
Here the scanner's GET used up the token, so the user's click was refused, and the
session cookie went to the scanner. Anyone with access to the scanner's fetch results
could have used it.

## Solution
- **GET is safe.** `confirm_page()` checks that the token is usable and returns a page
  with a "Continue signing in" button, without changing anything. Scanners and previews
  can fetch it any number of times.
- **POST consumes.** `complete()` is called by that form. It marks the token used
  *before* issuing the session, so a repeated or concurrent POST cannot reuse it.
- **Single-use, short-lived, unguessable.** Tokens are 32 random bytes from `secrets`,
  expire after 15 minutes and are refused after first use, with the same 410 response
  for unknown, used and expired tokens.

## Trade-offs
- The extra click costs a little conversion. Some products instead auto-submit the form
  with JavaScript (scanners usually do not run it); that is weaker, since some scanners
  now render pages in a real browser.
- A forwarded or intercepted email can still be used by whoever clicks first. To bind the
  link to the browser that asked for it, set a random cookie when the email is requested
  and require it on POST; when it is missing (link opened on another device), ask for a
  short code shown in the original browser instead.
- Store only a hash of each token server-side, so a database leak does not yield live
  login links, and rate-limit link requests per address to stop email bombing.
- The same rule applies to every emailed action link: unsubscribe, confirm email,
  approve invoice. Any state change belongs behind a POST.

## Run
```bash
python -m unittest -v test_solution.py
```
