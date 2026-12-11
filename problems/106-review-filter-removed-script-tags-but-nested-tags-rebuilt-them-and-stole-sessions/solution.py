"""Rich-text sanitizer that deleted dangerous substrings once.

Product reviews allow simple formatting (bold, italics, lists). The original
sanitizer removed a blacklist of dangerous substrings (``<script>``,
``javascript:``, ``onerror=``) with one pass of ``str.replace``. Removing text
joins what was on either side of it, so ``<scr<script>ipt>`` became
``<script>`` after the filter ran, and the stored review executed script for
every shopper who opened the product page.

The fix never edits the attacker's markup. It parses the input and builds new
output: allowlisted tags are re-emitted without any attributes, everything
else is dropped, and all text is HTML-escaped. Nothing the attacker writes can
reassemble into a tag because every ``<`` in text comes out as ``&lt;``.
"""
from __future__ import annotations

import html
from html.parser import HTMLParser

BLACKLIST = ("<script>", "</script>", "javascript:", "onerror=", "onload=")
ALLOWED_TAGS = frozenset({"b", "strong", "i", "em", "p", "br", "ul", "ol", "li"})
VOID_TAGS = frozenset({"br"})
# Content of these elements is code or styling, never review text.
DROP_CONTENT_TAGS = frozenset({"script", "style"})


def naive_sanitize(review_html: str) -> str:
    """Original: remove each blacklisted substring, one pass, case-sensitive."""
    cleaned = review_html
    for forbidden in BLACKLIST:
        cleaned = cleaned.replace(forbidden, "")
    return cleaned


class _AllowlistBuilder(HTMLParser):
    """Rebuilds review HTML from parsed tokens, keeping only safe pieces."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.output: list[str] = []
        self.open_tags: list[str] = []
        self.drop_depth = 0

    def handle_starttag(self, tag: str, attrs: list) -> None:
        if tag in DROP_CONTENT_TAGS:
            self.drop_depth += 1
            return
        if tag not in ALLOWED_TAGS:
            return
        # Attributes are never copied: no onclick, style, href or src.
        self.output.append(f"<{tag}>")
        if tag not in VOID_TAGS:
            self.open_tags.append(tag)

    def handle_startendtag(self, tag: str, attrs: list) -> None:
        if tag in VOID_TAGS:
            self.output.append(f"<{tag}>")

    def handle_endtag(self, tag: str) -> None:
        if tag in DROP_CONTENT_TAGS:
            self.drop_depth = max(0, self.drop_depth - 1)
            return
        # Only close tags we actually opened, so stray end tags vanish.
        if tag in self.open_tags:
            self._close_until(tag)

    def handle_data(self, data: str) -> None:
        if self.drop_depth:
            return
        self.output.append(html.escape(data))

    def _close_until(self, tag: str) -> None:
        """Close open tags down to and including ``tag`` (keeps nesting valid)."""
        while self.open_tags:
            open_tag = self.open_tags.pop()
            self.output.append(f"</{open_tag}>")
            if open_tag == tag:
                return

    def result(self) -> str:
        """Finish parsing and close anything left open."""
        self.close()
        while self.open_tags:
            self.output.append(f"</{self.open_tags.pop()}>")
        return "".join(self.output)


def sanitize(review_html: str) -> str:
    """Return review HTML containing only allowlisted, attribute-free tags."""
    builder = _AllowlistBuilder()
    builder.feed(review_html)
    return builder.result()


def contains_active_content(rendered: str) -> bool:
    """Rough check used by tests: would a browser find script in this HTML?"""
    lowered = rendered.lower()
    markers = ("<script", "javascript:", " onerror=", " onload=", "<img", "<svg", "<iframe")
    for marker in markers:
        if marker in lowered:
            return True
    return False
