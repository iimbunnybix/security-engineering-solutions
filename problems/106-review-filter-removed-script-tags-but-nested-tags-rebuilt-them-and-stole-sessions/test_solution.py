import unittest

from solution import contains_active_content, naive_sanitize, sanitize

NESTED_SCRIPT = "Great!<scr<script>ipt>steal(document.cookie)</scr</script>ipt>"
SPLIT_EVENT = '<img src=x oneonerror=rror=steal(document.cookie)>'
SPLIT_URL = '<a href="javasjavascript:cript:steal()">see photos</a>'
UPPERCASE_SCRIPT = "<SCRIPT>steal()</SCRIPT>"

ATTACKS = [NESTED_SCRIPT, SPLIT_EVENT, SPLIT_URL, UPPERCASE_SCRIPT]


class ReproduceProblem(unittest.TestCase):
    def test_nested_script_tag_is_rebuilt_by_the_filter(self):
        self.assertEqual(naive_sanitize(NESTED_SCRIPT),
                         "Great!<script>steal(document.cookie)</script>")

    def test_split_event_handler_is_rebuilt_by_the_filter(self):
        self.assertIn("onerror=", naive_sanitize(SPLIT_EVENT))

    def test_every_attack_survives_the_blacklist(self):
        for attack in ATTACKS:
            with self.subTest(attack=attack):
                self.assertTrue(contains_active_content(naive_sanitize(attack)))


class FixAllowlistRebuild(unittest.TestCase):
    def test_no_attack_produces_active_content(self):
        for attack in ATTACKS:
            with self.subTest(attack=attack):
                self.assertFalse(contains_active_content(sanitize(attack)))

    def test_sanitizing_twice_changes_nothing(self):
        for attack in ATTACKS:
            with self.subTest(attack=attack):
                once = sanitize(attack)
                self.assertEqual(sanitize(once), once)

    def test_allowed_formatting_is_kept(self):
        review = "<p>Loved it. <b>Fast</b> and <em>quiet</em>.</p><ul><li>Battery</li></ul>"
        self.assertEqual(sanitize(review), review)

    def test_attributes_are_removed_from_allowed_tags(self):
        self.assertEqual(sanitize('<b onclick="steal()" style="x">hi</b>'), "<b>hi</b>")

    def test_text_that_looks_like_markup_is_escaped(self):
        self.assertEqual(sanitize("5 &lt; 6 and 3 < 4"), "5 &lt; 6 and 3 &lt; 4")

    def test_link_text_is_kept_but_link_is_dropped(self):
        self.assertEqual(sanitize(SPLIT_URL), "see photos")

    def test_unclosed_tags_are_closed(self):
        self.assertEqual(sanitize("<b>bold <i>both"), "<b>bold <i>both</i></b>")

    def test_line_break_is_kept(self):
        self.assertEqual(sanitize("one<br/>two<br>three"), "one<br>two<br>three")


if __name__ == "__main__":
    unittest.main()
