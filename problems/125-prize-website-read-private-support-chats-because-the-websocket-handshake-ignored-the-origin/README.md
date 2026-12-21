# 125 · A prize website read customers' private support chats while they were logged in to the shop

## Problem
A shop has a live support chat that runs over a WebSocket. Customers reported scam calls from
people who knew their address and their latest complaint, details they had only written in
the chat. All of them had visited the same "free prizes" website shortly before. No password
had been stolen and the shop's servers had not been broken into.

## Root cause
The prize website contained a script that opened a WebSocket to the shop's chat server. The
browser added the visitor's session cookie, as it does for any request to the shop. The
server checked only that cookie, accepted the connection, and sent the chat history **to the
script of the prize website**.

For ordinary requests the browser stops other websites from reading the answer. **That rule
does not cover WebSockets.** The server has to check for itself which website is asking. This
attack is called cross-site WebSocket hijacking.

The cookie was marked `SameSite=None`, because partner stores show the chat inside their own
pages. With `Lax` or `Strict` the browser would not have sent it here.

## Solution
Browsers send an `Origin` header with every WebSocket handshake. It names the website that
opened the connection, and scripts cannot change it. `accept` now does this:

1. It refuses the handshake with 403 unless the origin is **exactly** one of the shop's own
   sites. This happens before the cookie is looked at.
2. Then it checks the session cookie as before.

Exact comparison matters. The tests show that `https://shop.example.evil.example`,
`https://evilshop.example`, plain `http` and a different port are all refused. So are a
missing origin and the text `null`, which sandboxed frames send.

## Trade-offs
- The list of allowed sites must be kept up to date. A forgotten site means a chat that does
  not connect there, so log refused origins.
- The check only protects people who use a browser. Other programs can send any `Origin`, but
  they do not have the visitor's cookie. Mobile apps should use a token instead of a cookie.
- A script injection on an allowed site gets around the check, so list as few sites as
  possible and no `*.shop.example` pattern.
- A second protection is a one-time token that the page fetches first and sends with the
  handshake. Use both for very sensitive data.

## Run
```bash
python -m unittest -v test_solution.py
```
