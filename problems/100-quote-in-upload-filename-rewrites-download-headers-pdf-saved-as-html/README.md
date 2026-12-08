# 100 · Customers opened a shared "invoice.pdf" and it saved and ran as invoice.html

## Problem
A B2B file-sharing portal (about 60,000 business users) lets suppliers
upload documents that customers download. The download endpoint served each
file with `Content-Type: application/octet-stream` and
`Content-Disposition: attachment; filename="<original name>"`, copying the
uploader's original filename into the header unchanged.

Several customers reported that clicking a supplier's "invoice.pdf" saved a
file called `invoice.html`, which opened in the browser as a fake login page
and collected their passwords. The uploaded filename was
`invoice.pdf"; filename*=UTF-8''invoice.html; x="`: the portal UI showed it
truncated as "invoice.pdf…", but in the header the quote closed the
filename and the rest became a second `filename*` parameter, which browsers
prefer. A penetration test then found that a filename containing CR/LF
(accepted by the upload API, not the web form) added new response headers,
including `Content-Type: text/html`, through the in-house HTTP gateway,
which did not strip line breaks from header values.

## Root cause
**Unescaped user input in an HTTP header (CWE-113, CWE-116).**
`Content-Disposition` has its own syntax: quoted strings, `;`-separated
parameters and the RFC 8187 `filename*` form, and HTTP itself ends a header
at CRLF. Pasting the raw name in lets the uploader write that syntax: a `"`
ends the value, `;` adds parameters (and per RFC 6266 a `filename*` wins over
`filename`), and CR/LF starts new headers. 034 forced `attachment` for SVG
avatars; here the header is already `attachment` and the filename *inside* it
is the attack.

## Solution
`solution.py` keeps `naive_download_headers` and adds
`safe_download_headers`:

1. **Reject control characters** (anything below 0x20, including CR, LF, TAB
   and NUL, plus DEL) and names over 255 characters with
   `UnsafeFilenameError`. There is no legitimate filename with a line break.
2. **ASCII fallback `filename="..."`** for old clients: non-ASCII characters
   and `"` `\` `;` `/` `%` become `_`, leading/trailing dots and spaces are
   trimmed, and an empty result becomes `download`. Nothing left can end the
   quoted string.
3. **`filename*=UTF-8''<percent-encoded>`** carries the exact original name
   (RFC 6266 / RFC 8187). Percent-encoding leaves only unreserved characters,
   so `"`, `;`, `'` and spaces cannot change the header's structure, and
   `Résumé 東京.pdf` still downloads with its real name.
4. **Always `attachment`, `application/octet-stream` and
   `X-Content-Type-Options: nosniff`**, so the browser downloads rather than
   renders or sniffs the content.

The tests show the original header makes a browser-style parser save the
payload as `invoice.html`, adds a `size` parameter from `report.pdf;size=1`,
and lets a CRLF name inject `Content-Type: text/html`. With the fix every
payload produces exactly two parameters (`filename`, `filename*`) of an
`attachment` header, the extension-swap name is saved under its full literal
name, Unicode names round-trip, and control characters are rejected.

## Trade-offs
- The saved name is the uploader's full literal name, so it can still be
  misleading (a name that genuinely ends in `.html` downloads as `.html`).
  Storing files under a server-chosen name and deriving the extension from
  the verified content type is stronger (compare 076).
- Rejecting control characters means some badly-behaved clients' uploads
  fail instead of being silently cleaned; stripping them is an alternative,
  but it changes the name the user expects.
- Most modern frameworks refuse CR/LF in header values, which blocks the
  injection but not the quote/semicolon tricks; this code does not rely on
  that.
- Serving user files from a separate cookieless domain (for example
  `usercontent.example`) limits the damage of any file that is rendered
  anyway, and is worth doing in addition (compare 068).

## Run
```bash
python -m unittest -v test_solution.py
```
