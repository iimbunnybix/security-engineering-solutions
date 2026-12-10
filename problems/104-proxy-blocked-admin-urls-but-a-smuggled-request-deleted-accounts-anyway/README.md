# 104 · The proxy blocked every /admin URL, but a smuggled request deleted customer accounts anyway

## Problem
An online shop runs an edge proxy in front of its app servers. Admin
endpoints (`/admin/...`) are meant to be reachable only from the office VPN,
and the proxy enforced that by refusing any request whose path starts with
`/admin` from the internet. One weekend several customer accounts were
deleted. The app server's access log showed `GET /admin/delete-user?id=...`
requests arriving on the proxy's own keep-alive connections, but the proxy's
log had no such requests, only ordinary `POST /search` calls from the same
client a moment earlier.

## Root cause
HTTP/1.1 has two ways to say where a request body ends: `Content-Length`
and `Transfer-Encoding: chunked`. The proxy and the app server disagreed on
which one to use:

- the proxy framed requests with **Content-Length only**,
- the app server, as RFC 9112 says, let **chunked take precedence** when
  both were present (and also treated `xchunked` as chunked).

The attacker sent one request with both headers. `Content-Length` covered
the whole body, so the proxy saw a single `POST /search`, allowed it and
forwarded every byte. The chunked body was just `0\r\n\r\n`, so the app
server ended the POST there and parsed the rest of the bytes,
`GET /admin/delete-user?id=42 ...`, as the **next request** on the
connection. That request never passed through the proxy's path check. This
is the classic CL.TE request smuggling attack.

## Solution
The proxy now frames requests with `strict_framing` in `solution.py`, which
accepts a request only when its length has exactly one reading:

1. **Both `Transfer-Encoding` and `Content-Length`**: rejected (400).
2. **`Transfer-Encoding`** must be exactly one header with the value
   `chunked` (case-insensitive). `xchunked`, `chunked, identity`, `identity`
   or two TE headers are rejected.
3. **`Content-Length`** must be plain digits. Several headers are allowed
   only if they are identical (as RFC 9112 permits); `+3`, `-3`, `3a` or
   conflicting values are rejected.
4. On any rejection the proxy **stops reading the connection** (400 and
   close), so later bytes cannot be reinterpreted either.

The tests show the original pipeline executing
`/admin/delete-user?id=42` hidden inside a `POST /search`, and the fixed
pipeline forwarding nothing for it while legitimate pipelined and chunked
requests still work.

## Trade-offs
- Rejecting requests with both headers can break a few old clients that
  send both. RFC 9112 allows an intermediary to reject such messages, and
  proxies such as HAProxy and nginx now reject or normalise them by default.
- Fixing the proxy alone is enough here because the backend only sees what
  the proxy forwards, but the same strictness in the app server (and
  keeping both up to date) covers other variants (TE.CL, header
  whitespace tricks, line folding) that this simple model does not include.
- Using HTTP/2 end to end, or not reusing backend connections across
  clients, removes most of the ambiguity, at the cost of proxy changes or
  more connections.
- Access rules that matter should not live only at the edge: the admin
  endpoints should also check authentication and the caller's network on
  the app server itself.

## Run
```bash
python -m unittest -v test_solution.py
```
