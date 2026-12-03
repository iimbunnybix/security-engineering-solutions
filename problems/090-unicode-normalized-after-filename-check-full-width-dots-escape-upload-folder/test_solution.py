import tempfile
import unicodedata
import unittest
from pathlib import Path

from solution import UnsafeFilename, check_filename, naive_save, safe_save

TWO_DOT_LEADER = "‥"     # "‥", NFKC -> ".."
FULL_WIDTH_SLASH = "／"   # "／", NFKC -> "/"
FULL_WIDTH_DOT = "．"     # "．", NFKC -> "."
# "‥／‥／config／app.ini": no ASCII "/" or ".." anywhere.
ESCAPING_NAME = (TWO_DOT_LEADER + FULL_WIDTH_SLASH) * 2 + "config" + FULL_WIDTH_SLASH + "app.ini"
SERVER_CONFIG = b"[database]\npassword_file=/run/secrets/db\n"


class StorageTestCase(unittest.TestCase):
    """A fresh storage root with the server's own config folder next to tenants/."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / "config").mkdir()
        self.config_file = self.root / "config" / "app.ini"
        self.config_file.write_bytes(SERVER_CONFIG)

    def tearDown(self):
        self.temp.cleanup()


class ReproduceProblem(StorageTestCase):
    def test_raw_name_passes_the_check(self):
        check_filename(ESCAPING_NAME)

    def test_normalised_name_is_a_traversal_path(self):
        self.assertEqual(unicodedata.normalize("NFKC", ESCAPING_NAME), "../../config/app.ini")

    def test_upload_overwrites_the_server_config(self):
        naive_save(self.root, "acme", ESCAPING_NAME, b"attacker controlled")
        self.assertEqual(self.config_file.read_bytes(), b"attacker controlled")


class FixNormaliseThenValidate(StorageTestCase):
    def test_escaping_name_is_rejected(self):
        with self.assertRaises(UnsafeFilename):
            safe_save(self.root, "acme", ESCAPING_NAME, b"attacker controlled")
        self.assertEqual(self.config_file.read_bytes(), SERVER_CONFIG)

    def test_full_width_dots_forming_dot_dot_are_rejected(self):
        with self.assertRaises(UnsafeFilename):
            safe_save(self.root, "acme", FULL_WIDTH_DOT * 2 + FULL_WIDTH_SLASH + "x", b"")

    def test_full_width_leading_dot_is_rejected_as_hidden(self):
        with self.assertRaises(UnsafeFilename):
            safe_save(self.root, "acme", FULL_WIDTH_DOT + "htaccess", b"")

    def test_normal_upload_is_stored_in_the_tenant_folder(self):
        path = safe_save(self.root, "acme", "invoice-2026-11.pdf", b"%PDF")
        self.assertEqual(path, (self.root / "tenants" / "acme" / "invoice-2026-11.pdf").resolve())
        self.assertEqual(path.read_bytes(), b"%PDF")

    def test_full_width_letters_are_stored_under_their_ascii_name(self):
        path = safe_save(self.root, "acme", "ｒｅｐｏｒｔ.txt", b"ok")
        self.assertEqual(path.name, "report.txt")

    def test_non_latin_names_are_still_allowed(self):
        path = safe_save(self.root, "acme", "請求書.pdf", b"ok")
        self.assertEqual(path.name, "請求書.pdf")

    def test_ascii_traversal_is_still_rejected(self):
        for name in ("../app.ini", "a/b.txt", "a\\b.txt", "a\x00.txt", ""):
            with self.subTest(name=name):
                with self.assertRaises(UnsafeFilename):
                    safe_save(self.root, "acme", name, b"")


if __name__ == "__main__":
    unittest.main()
