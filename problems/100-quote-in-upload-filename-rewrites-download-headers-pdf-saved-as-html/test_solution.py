import unittest

from solution import (UnsafeFilenameError, ascii_fallback_filename, browser_saved_filename,
                      naive_download_headers, parse_disposition, safe_download_headers,
                      serialize_headers)


def disposition_of(headers: list[tuple[str, str]]) -> str:
    """Return the Content-Disposition value from a header list."""
    for name, value in headers:
        if name == "Content-Disposition":
            return value
    raise AssertionError("no Content-Disposition header")


def headers_on_the_wire(headers: list[tuple[str, str]]) -> dict[str, str]:
    """Headers a client reads after splitting the raw bytes on CRLF (first wins)."""
    received: dict[str, str] = {}
    for line in serialize_headers(headers).split("\r\n"):
        if ":" in line:
            name, value = line.split(":", 1)
            received.setdefault(name.strip(), value.strip())
    return received


# A PDF upload whose name smuggles in a second, preferred filename parameter.
EXTENSION_SWAP = "invoice.pdf\"; filename*=UTF-8''invoice.html; x=\""
SEMICOLON_NAME = "report.pdf;size=1"
# The trailing header soaks up the closing quote the server appends.
HEADER_INJECTION = 'a.pdf"\r\nContent-Type: text/html\r\nX-Ignore: "'


class ReproduceProblem(unittest.TestCase):
    def test_quote_in_filename_makes_browser_save_pdf_as_html(self):
        disposition = disposition_of(naive_download_headers(EXTENSION_SWAP))
        self.assertEqual(browser_saved_filename(disposition), "invoice.html")

    def test_semicolon_in_filename_adds_a_header_parameter(self):
        disposition = disposition_of(naive_download_headers(SEMICOLON_NAME))
        _type, parameters = parse_disposition(disposition)
        self.assertIn("size", parameters)

    def test_crlf_in_filename_injects_a_content_type_header(self):
        received = headers_on_the_wire(naive_download_headers(HEADER_INJECTION))
        self.assertEqual(received["Content-Type"], "text/html")

    def test_no_nosniff_header_is_sent(self):
        names = [name for name, _value in naive_download_headers("a.html")]
        self.assertNotIn("X-Content-Type-Options", names)


class FixEscapedAttachmentHeader(unittest.TestCase):
    def test_plain_ascii_name_is_kept(self):
        disposition = disposition_of(safe_download_headers("Q3 report.pdf"))
        self.assertTrue(disposition.startswith('attachment; filename="Q3 report.pdf";'))
        self.assertEqual(browser_saved_filename(disposition), "Q3 report.pdf")

    def test_extension_swap_payload_is_saved_under_its_full_literal_name(self):
        disposition = disposition_of(safe_download_headers(EXTENSION_SWAP))
        saved_name = browser_saved_filename(disposition)
        self.assertEqual(saved_name, EXTENSION_SWAP)
        self.assertFalse(saved_name.endswith(".html"))

    def test_header_always_has_exactly_two_filename_parameters(self):
        for filename in [EXTENSION_SWAP, SEMICOLON_NAME, 'a"b";c=d.pdf']:
            with self.subTest(filename=filename):
                disposition = disposition_of(safe_download_headers(filename))
                disposition_type, parameters = parse_disposition(disposition)
                self.assertEqual(disposition_type, "attachment")
                self.assertEqual(sorted(parameters), ["filename", "filename*"])
                self.assertEqual(disposition.count(";"), 2)

    def test_crlf_in_filename_is_rejected(self):
        with self.assertRaises(UnsafeFilenameError):
            safe_download_headers(HEADER_INJECTION)

    def test_other_control_characters_are_rejected(self):
        for filename in ["a\x00.txt", "a\tb.txt", "a\x7f.txt"]:
            with self.subTest(filename=repr(filename)):
                with self.assertRaises(UnsafeFilenameError):
                    safe_download_headers(filename)

    def test_unicode_name_survives_in_filename_star(self):
        name = "Résumé – Ñandú 東京.pdf"
        disposition = disposition_of(safe_download_headers(name))
        self.assertEqual(browser_saved_filename(disposition), name)
        self.assertTrue(disposition.isascii())

    def test_fallback_replaces_non_ascii_quote_and_path_characters(self):
        self.assertEqual(ascii_fallback_filename('é/..\\x"y%;.pdf'), "__.._x_y__.pdf")

    def test_name_of_only_dots_falls_back_to_default(self):
        self.assertEqual(ascii_fallback_filename(".."), "download")

    def test_empty_name_gets_a_default(self):
        disposition = disposition_of(safe_download_headers(""))
        self.assertEqual(browser_saved_filename(disposition), "download")

    def test_overlong_name_is_rejected(self):
        with self.assertRaises(UnsafeFilenameError):
            safe_download_headers("a" * 256)

    def test_nosniff_and_octet_stream_are_sent(self):
        received = headers_on_the_wire(safe_download_headers("page.html"))
        self.assertEqual(received["X-Content-Type-Options"], "nosniff")
        self.assertEqual(received["Content-Type"], "application/octet-stream")


if __name__ == "__main__":
    unittest.main()
