import unittest
from html.parser import HTMLParser

from solution import (FALLBACK_NAME, MAX_DISPLAY_NAME_CHARS, display_name_for_email,
                      naive_render_invite, render_invite)

WORKSPACE = "Acme Corp"
ACCEPT_URL = "https://app.example.test/invite/accept?id=8841"
PHISHING_HOST = "acme-security-check.example.test"
PHISHING_HTML_NAME = (
    "Security Team: your account will be closed. Verify now at "
    f'<a href="https://{PHISHING_HOST}/login">app.example.test/verify</a> -'
)
PHISHING_TEXT_NAME = f"IT Support: reset your password at https://{PHISHING_HOST} today"
RIGHT_TO_LEFT_OVERRIDE = "‮"


class LinkCollector(HTMLParser):
    """Collects the href of every <a> tag, as a mail client would render them."""

    def __init__(self) -> None:
        super().__init__()
        self.hrefs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "a":
            self.hrefs.append(dict(attrs).get("href", ""))


def links_in(html_body: str) -> list[str]:
    """Every link target the recipient could click in the HTML part."""
    collector = LinkCollector()
    collector.feed(html_body)
    return collector.hrefs


class ReproduceProblem(unittest.TestCase):
    def test_display_name_injects_a_phishing_link_into_the_html_part(self):
        email = naive_render_invite(PHISHING_HTML_NAME, WORKSPACE, ACCEPT_URL)
        self.assertEqual(links_in(email.html_body),
                         [f"https://{PHISHING_HOST}/login", ACCEPT_URL])

    def test_text_part_carries_a_bare_url_that_clients_auto_link(self):
        email = naive_render_invite(PHISHING_TEXT_NAME, WORKSPACE, ACCEPT_URL)
        self.assertIn(f"https://{PHISHING_HOST}", email.text_body)

    def test_subject_carries_the_attackers_warning(self):
        email = naive_render_invite(PHISHING_TEXT_NAME, WORKSPACE, ACCEPT_URL)
        self.assertTrue(email.subject.startswith("IT Support: reset your password"))


class FixRenderInvite(unittest.TestCase):
    def test_only_the_real_accept_link_is_clickable(self):
        email = render_invite(PHISHING_HTML_NAME, WORKSPACE, ACCEPT_URL)
        self.assertEqual(links_in(email.html_body), [ACCEPT_URL])

    def test_phishing_host_appears_in_no_part_of_the_email(self):
        for name in (PHISHING_HTML_NAME, PHISHING_TEXT_NAME):
            email = render_invite(name, WORKSPACE, ACCEPT_URL)
            for part in (email.subject, email.text_body, email.html_body):
                self.assertNotIn(PHISHING_HOST, part)

    def test_angle_brackets_in_a_name_are_escaped_in_html(self):
        email = render_invite("<b>Boss</b>", WORKSPACE, ACCEPT_URL)
        self.assertIn("&lt;b&gt;Boss&lt;/b&gt;", email.html_body)
        self.assertNotIn("<b>Boss", email.html_body)

    def test_name_is_shown_in_quotes_as_a_user_chosen_label(self):
        email = render_invite("Asha Rao", WORKSPACE, ACCEPT_URL)
        self.assertEqual(email.subject, '"Asha Rao" invited you to Acme Corp')


class FixDisplayNameSanitising(unittest.TestCase):
    def test_ordinary_names_are_unchanged(self):
        for name in ("Asha Rao", "José Núñez", "李雷", "J. R. Smith"):
            self.assertEqual(display_name_for_email(name), name)

    def test_apostrophe_name_is_kept_and_html_escaped(self):
        email = render_invite("Sean O'Brien", WORKSPACE, ACCEPT_URL)
        self.assertIn("Sean O&#x27;Brien", email.html_body)

    def test_bare_domain_is_removed(self):
        self.assertEqual(display_name_for_email(f"Visit {PHISHING_HOST} now"), "Visit now")

    def test_www_address_is_removed(self):
        self.assertEqual(display_name_for_email("Mira www.example.test"), "Mira")

    def test_long_name_is_truncated(self):
        name = display_name_for_email("Pat " * 30)
        self.assertEqual(len(name), MAX_DISPLAY_NAME_CHARS)
        self.assertTrue(name.endswith("…"))

    def test_line_breaks_cannot_add_lines_to_the_email(self):
        self.assertEqual(display_name_for_email("Mira\r\nBcc: x"), "MiraBcc: x")

    def test_right_to_left_override_is_removed(self):
        name = display_name_for_email("Mira" + RIGHT_TO_LEFT_OVERRIDE + "gnp.exe")
        self.assertNotIn(RIGHT_TO_LEFT_OVERRIDE, name)

    def test_full_width_url_is_caught_after_normalisation(self):
        full_width_url = "ｈｔｔｐｓ://example.test"
        self.assertEqual(display_name_for_email("Mira " + full_width_url), "Mira")

    def test_name_that_is_only_a_link_falls_back_to_a_neutral_label(self):
        self.assertEqual(display_name_for_email(f"https://{PHISHING_HOST}/x"), FALLBACK_NAME)

    def test_empty_name_falls_back_to_a_neutral_label(self):
        self.assertEqual(display_name_for_email("   "), FALLBACK_NAME)


if __name__ == "__main__":
    unittest.main()
