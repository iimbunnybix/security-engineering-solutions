import os
import unittest

from solution import (UnsafeFilename, escape_for_display, find_format_characters,
                      naive_clean_name, needs_executable_warning, real_extension,
                      validate_upload_name)

RIGHT_TO_LEFT_OVERRIDE = "‮"
LEFT_TO_RIGHT_OVERRIDE = "‭"
RIGHT_TO_LEFT_ISOLATE = "⁧"
ZERO_WIDTH_SPACE = "​"

DISGUISED_NAME = "invoice_" + RIGHT_TO_LEFT_OVERRIDE + "fdp.exe"


def roughly_as_displayed(name: str) -> str:
    """Approximate what a browser shows: text after U+202E appears reversed.

    Good enough for a single override with no later bidi characters, which
    is all the attack needs.
    """
    before, marker, after = name.partition(RIGHT_TO_LEFT_OVERRIDE)
    if not marker:
        return name
    return before + after[::-1]


class ReproduceProblem(unittest.TestCase):
    def test_naive_cleaning_keeps_the_override(self):
        self.assertEqual(naive_clean_name(DISGUISED_NAME), DISGUISED_NAME)

    def test_name_looks_like_a_pdf_but_is_an_exe(self):
        stored = naive_clean_name(DISGUISED_NAME)
        self.assertEqual(roughly_as_displayed(stored), "invoice_exe.pdf")
        self.assertEqual(os.path.splitext(stored)[1], ".exe")


class FixRejectInvisibleCharacters(unittest.TestCase):
    def test_ordinary_name_is_accepted(self):
        self.assertEqual(validate_upload_name("Q3 report (final).pdf"), "Q3 report (final).pdf")

    def test_directory_parts_are_still_removed(self):
        self.assertEqual(validate_upload_name("..\\..\\tmp/notes.txt"), "notes.txt")

    def test_right_to_left_override_is_rejected(self):
        with self.assertRaises(UnsafeFilename) as raised:
            validate_upload_name(DISGUISED_NAME)
        self.assertIn("U+202E", str(raised.exception))

    def test_other_bidi_controls_and_zero_width_characters_are_rejected(self):
        for hidden in (LEFT_TO_RIGHT_OVERRIDE, RIGHT_TO_LEFT_ISOLATE, ZERO_WIDTH_SPACE):
            with self.subTest(character=f"U+{ord(hidden):04X}"):
                with self.assertRaises(UnsafeFilename):
                    validate_upload_name("photo" + hidden + ".jpg")

    def test_hebrew_and_arabic_letters_are_allowed(self):
        hebrew_name = "חשבון.pdf"
        arabic_name = "فاتورة.pdf"
        self.assertEqual(validate_upload_name(hebrew_name), hebrew_name)
        self.assertEqual(validate_upload_name(arabic_name), arabic_name)

    def test_accented_latin_name_is_allowed(self):
        self.assertEqual(validate_upload_name("résumé.docx"), "résumé.docx")

    def test_empty_and_dot_names_are_rejected(self):
        for bad_name in ("", "folder/", ".", ".."):
            with self.subTest(name=bad_name):
                with self.assertRaises(UnsafeFilename):
                    validate_upload_name(bad_name)

    def test_overlong_name_is_rejected(self):
        with self.assertRaises(UnsafeFilename):
            validate_upload_name("a" * 252 + ".pdf")


class FixLegacyNamesAndWarnings(unittest.TestCase):
    def test_stored_disguised_name_is_displayed_with_a_visible_marker(self):
        self.assertEqual(escape_for_display(DISGUISED_NAME), "invoice_[U+202E]fdp.exe")

    def test_find_format_characters_reports_positions(self):
        self.assertEqual(find_format_characters(DISGUISED_NAME), [(8, "U+202E")])

    def test_real_extension_ignores_how_the_name_is_displayed(self):
        self.assertEqual(real_extension(DISGUISED_NAME), ".exe")
        self.assertTrue(needs_executable_warning(DISGUISED_NAME))

    def test_zero_width_space_inside_extension_cannot_hide_exe(self):
        self.assertTrue(needs_executable_warning("setup.e" + ZERO_WIDTH_SPACE + "xe"))

    def test_uppercase_executable_extension_is_flagged(self):
        self.assertTrue(needs_executable_warning("TOOL.EXE"))

    def test_pdf_does_not_trigger_the_warning(self):
        self.assertFalse(needs_executable_warning("invoice.pdf"))


if __name__ == "__main__":
    unittest.main()
