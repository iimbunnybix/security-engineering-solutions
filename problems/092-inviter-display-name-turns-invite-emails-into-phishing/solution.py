"""A user's display name turns the company's own invite emails into phishing.

The "invite a teammate" email starts with "<display name> invited you to
<workspace>". The display name is chosen freely by the inviter and was
inserted unescaped into the HTML part and the subject. An attacker set it to
a fake security warning with a link, so our genuine, correctly signed emails
carried the attacker's link to anyone he typed an address for.

The fix treats the display name as untrusted text in a trusted message: it
removes control and invisible characters, removes anything that looks like a
link or domain, caps the length, HTML-escapes it in the HTML part and phrases
the sentence so the name reads as a quoted, user-chosen label.
"""
from __future__ import annotations

import html
import re
import unicodedata
from dataclasses import dataclass

MAX_DISPLAY_NAME_CHARS = 40
TRUNCATION_MARK = "…"
FALLBACK_NAME = "A teammate"
# Cc = control characters (CR, LF, tab, NUL), Cf = invisible format characters
# such as the right-to-left override that can reorder visible text.
REMOVED_CATEGORIES = ("Cc", "Cf")
# Anything a mail client could turn into a clickable link: a scheme URL,
# a www. address, or a bare domain like "acme-verify.example.test".
LINK_LIKE_PATTERN = re.compile(
    r"[a-z][a-z0-9+.-]*://\S*"
    r"|www\.\S*"
    r"|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}\b\S*",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class InviteEmail:
    subject: str
    text_body: str
    html_body: str


# ---------------------------------------------------------------- original
def naive_render_invite(display_name: str, workspace: str, accept_url: str) -> InviteEmail:
    """Original template: the display name goes in exactly as typed."""
    subject = f"{display_name} invited you to {workspace}"
    text_body = f"{display_name} invited you to join {workspace}.\n\nAccept: {accept_url}\n"
    html_body = (
        f"<p>{display_name} invited you to join <b>{workspace}</b>.</p>"
        f'<p><a href="{accept_url}">Accept invite</a></p>'
    )
    return InviteEmail(subject, text_body, html_body)


# --------------------------------------------------------------------- fix
def remove_hidden_characters(text: str) -> str:
    """Drop control and format characters; they have no place in a name."""
    kept = []
    for character in text:
        if unicodedata.category(character) not in REMOVED_CATEGORIES:
            kept.append(character)
    return "".join(kept)


def remove_link_like_text(text: str) -> str:
    """Remove URLs and domains so no mail client can make them clickable."""
    return LINK_LIKE_PATTERN.sub("", text)


def truncate(text: str, limit: int = MAX_DISPLAY_NAME_CHARS) -> str:
    """Cap the length: a name has no business carrying a paragraph of text."""
    if len(text) <= limit:
        return text
    return text[:limit - len(TRUNCATION_MARK)].rstrip() + TRUNCATION_MARK


def display_name_for_email(display_name: str) -> str:
    """Plain-text version of a user-chosen name that is safe to show in an email."""
    text = unicodedata.normalize("NFKC", display_name)
    text = remove_hidden_characters(text)
    text = remove_link_like_text(text)
    # Collapse the gaps left by removed parts into single spaces.
    text = " ".join(text.split())
    text = truncate(text)
    if not text:
        return FALLBACK_NAME
    return text


def render_invite(display_name: str, workspace: str, accept_url: str) -> InviteEmail:
    """Fixed template: sanitised name, escaped in HTML, shown as a quoted label."""
    name = display_name_for_email(display_name)
    subject = f'"{name}" invited you to {workspace}'
    text_body = (
        f'"{name}" invited you to join {workspace}.\n'
        "(The name in quotes is chosen by the sender.)\n\n"
        f"Accept: {accept_url}\n"
    )
    # quote=True also escapes quotes, in case the name ever lands in an attribute.
    safe_name = html.escape(name, quote=True)
    safe_workspace = html.escape(workspace, quote=True)
    safe_url = html.escape(accept_url, quote=True)
    html_body = (
        f"<p>&ldquo;{safe_name}&rdquo; invited you to join <b>{safe_workspace}</b>.</p>"
        "<p><small>The name in quotes is chosen by the sender.</small></p>"
        f'<p><a href="{safe_url}">Accept invite</a></p>'
    )
    return InviteEmail(subject, text_body, html_body)
