# 106 · Review filter removed script tags, but nested tags rebuilt them and stole sessions

## Problem
An electronics store lets customers format product reviews with bold,
italics and lists. Reviews are stored as HTML and shown on product pages to
everyone. A security engineer had added a filter that removes `<script>`,
`</script>`, `javascript:`, `onerror=` and `onload=` before saving. Weeks
later, shoppers on a popular laptop page started reporting logouts and
unknown orders. The review that caused it was stored as:

```html
Great!<scr<script>ipt>steal(document.cookie)</scr</script>ipt>
```

The filter removed the inner `<script>` and `</script>` and, in doing so,
produced exactly what it was meant to block:

```html
Great!<script>steal(document.cookie)</script>
```

The tests reproduce four such payloads (nested tags, a split `onerror=`,
a split `javascript:` URL, and uppercase `<SCRIPT>`); **all four** still
contain active content after the original filter and **none** after the fix.

## Root cause
A blacklist filter that **deletes** text is not idempotent: removing a
substring joins the characters on either side, and the attacker controls
both sides. A single pass of `str.replace` therefore lets the attacker build
the forbidden string from pieces. Running it in a loop until nothing changes
fixes that one trick, but a blacklist is still incomplete: case (`<SCRIPT>`),
other tags (`<img>`, `<svg onload>`), other handlers (`onfocus`), entity
encoding and browser parsing quirks are all ways around a list of bad
strings.

## Solution
`sanitize` in `solution.py` never edits the input. It **parses** it with
`html.parser` and **builds new output**:
- Tags in a small allowlist (`b`, `strong`, `i`, `em`, `p`, `br`, `ul`, `ol`,
  `li`) are written again as plain `<tag>`, with **no attributes**, so no
  event handlers, `style`, `href` or `src` can come through.
- Every other tag is dropped; the contents of `<script>` and `<style>` are
  dropped too.
- All text is HTML-escaped, so any `<` left over from broken markup comes out
  as `&lt;` and can never start a tag.
- End tags only close tags that were opened, and unclosed tags are closed, so
  a review cannot break the page layout around it.

The tests check that sanitizing twice gives the same result (idempotence)
and that ordinary formatting survives unchanged.

## Trade-offs
- An allowlist is strict on purpose: links, images and tables need explicit
  design (for links: an `href` with an `https:` scheme check and
  `rel="nofollow ugc noopener"`).
- Python's parser is not a browser's parser. For rich HTML, use a maintained
  sanitizer such as DOMPurify (client) or nh3/ammonia (server), and still
  escape on output.
- Store the raw review and sanitize when rendering (or store both), so a
  future fix to the sanitizer protects old reviews too.
- Add a Content-Security-Policy without `unsafe-inline` as a second line of
  defence; it would have blocked this inline script.

## Run
```bash
python -m unittest -v test_solution.py
```
