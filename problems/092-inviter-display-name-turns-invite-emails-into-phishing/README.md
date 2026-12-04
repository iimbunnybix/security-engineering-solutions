# 092 · Our own invite emails told recipients their account would be closed and linked to a fake login page

## Problem
A project-management SaaS lets any user invite people by email. The invite
is sent from the company's own domain, passes SPF, DKIM and DMARC, and starts
with the inviter's display name:

> **Pat Lee** invited you to join **Acme Corp**. [Accept invite]

A fraudster signed up for a free account and set his display name to:

```text
Security Team: your account will be closed. Verify now at <a href="https://acme-security-check.example.test/login">app.example.test/verify</a> -
```

He then "invited" a few thousand scraped addresses. The recipients got a
genuine email from the vendor whose first line was a security warning with a
link that showed the vendor's domain but pointed to his credential-phishing
page. Mail filters trusted the sender, so the emails reached inboxes, and
the vendor's sending domain was later rate-limited by two large providers
for abuse.

## Root cause
The template treated the display name as trusted content. Three gaps:

- **HTML injection.** The name went into the HTML part unescaped, so his
  `<a>` tag became a real link (the tests find two links in the naive email:
  his and the accept link).
- **Content injection without HTML.** Even escaped, a name can carry a bare
  URL such as `https://acme-security-check.example.test`, which mail clients
  auto-link in the text part, and a whole sentence of instructions in the
  subject line.
- **No framing.** The name was written as if the vendor itself were saying
  it, so readers could not tell what was user-chosen.

## Solution
`display_name_for_email` in `solution.py` turns the name into a safe label,
and `render_invite` uses it in every part of the message:

1. NFKC-normalise, so full-width tricks like `ｈｔｔｐｓ://` become ASCII
   before they are checked.
2. Remove control characters (CR/LF, tabs) and invisible format characters
   such as the right-to-left override.
3. Remove anything a mail client could make clickable: scheme URLs,
   `www.` addresses and bare domains.
4. Collapse whitespace, cap at 40 characters with `…`, and fall back to
   "A teammate" if nothing is left.
5. HTML-escape the result in the HTML part, put it in quotes, and add the
   line "The name in quotes is chosen by the sender."

With the attacker's name, the fixed email's only link is the accept link,
the phishing host appears in no part of the message, and the subject reads
`"Security Team: your account will be clo…" invited you to Acme Corp`.
Ordinary names (`José Núñez`, `李雷`, `J. R. Smith`, `Sean O'Brien`) pass
through unchanged. `naive_render_invite` keeps the original template.

## Trade-offs
- The domain pattern also removes names with a dot between words and no
  space, such as `Dr.Smith`; that is a rare cost for closing the link gap.
- Sanitising cannot stop a short, plausible lie like "Acme Billing". Rate
  limits on invites for new accounts, sending invites only from verified
  or paid accounts, and abuse reporting links matter as much as escaping.
- Showing the inviter's verified email address next to the name tells the
  recipient who really sent the invite, at the cost of revealing it.
- Escaping belongs in the template engine: enabling auto-escaping for email
  templates fixes the HTML part for every field, not only this one.

## Run
```bash
python -m unittest -v test_solution.py
```
