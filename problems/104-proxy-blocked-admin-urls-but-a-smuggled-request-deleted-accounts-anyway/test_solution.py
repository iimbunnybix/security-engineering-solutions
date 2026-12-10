import unittest

from solution import (BadRequest, backend_framing, backend_paths, fixed_pipeline,
                      naive_pipeline, proxy_forward, proxy_framing, strict_framing)

SMUGGLED = b"GET /admin/delete-user?id=42 HTTP/1.1\r\nHost: shop.test\r\n\r\n"


def request(method: str, path: str, headers: list[str], body: bytes = b"") -> bytes:
    """Build raw request bytes exactly as given (no header fix-ups)."""
    head = f"{method} {path} HTTP/1.1\r\nHost: shop.test\r\n"
    for header in headers:
        head += header + "\r\n"
    return head.encode("latin-1") + b"\r\n" + body


def smuggling_request(transfer_encoding: str = "chunked") -> bytes:
    """POST /search whose chunked body ends early; the rest is a hidden request."""
    body = b"0\r\n\r\n" + SMUGGLED
    return request("POST", "/search", [f"Content-Length: {len(body)}",
                                       f"Transfer-Encoding: {transfer_encoding}"], body)


def legit_traffic() -> bytes:
    comment = b'{"text": "great"}'
    return (request("GET", "/search?q=boots", [])
            + request("POST", "/comments", [f"Content-Length: {len(comment)}"], comment))


class ReproduceProblem(unittest.TestCase):
    def test_proxy_sees_one_harmless_request(self):
        forwarded, blocked = proxy_forward(smuggling_request(), proxy_framing)
        self.assertEqual(blocked, [])
        self.assertEqual(forwarded, smuggling_request())

    def test_backend_executes_the_hidden_admin_request(self):
        self.assertEqual(naive_pipeline(smuggling_request()),
                         ["/search", "/admin/delete-user?id=42"])

    def test_obfuscated_transfer_encoding_also_smuggles(self):
        self.assertEqual(naive_pipeline(smuggling_request("xchunked")),
                         ["/search", "/admin/delete-user?id=42"])

    def test_direct_admin_request_is_blocked(self):
        self.assertEqual(naive_pipeline(SMUGGLED), [])


class FixStrictFraming(unittest.TestCase):
    def test_smuggling_request_is_rejected_and_nothing_reaches_the_backend(self):
        self.assertEqual(fixed_pipeline(smuggling_request()), [])

    def test_obfuscated_transfer_encodings_are_rejected(self):
        for value in ["xchunked", "chunked, identity", "identity"]:
            with self.subTest(value=value):
                raw = request("POST", "/x", [f"Transfer-Encoding: {value}"], b"0\r\n\r\n")
                with self.assertRaises(BadRequest):
                    strict_framing(raw, 0)

    def test_two_transfer_encoding_headers_are_rejected(self):
        raw = request("POST", "/x", ["Transfer-Encoding: chunked", "Transfer-Encoding: chunked"],
                      b"0\r\n\r\n")
        with self.assertRaises(BadRequest):
            strict_framing(raw, 0)

    def test_transfer_encoding_name_is_case_insensitive(self):
        raw = request("POST", "/x", ["Transfer-Encoding: Chunked"], b"2\r\nok\r\n0\r\n\r\n")
        self.assertEqual(strict_framing(raw, 0).body, b"ok")

    def test_conflicting_content_lengths_are_rejected(self):
        raw = request("POST", "/x", ["Content-Length: 3", "Content-Length: 40"], b"abc")
        with self.assertRaises(BadRequest):
            strict_framing(raw, 0)

    def test_repeated_identical_content_length_is_accepted(self):
        raw = request("POST", "/x", ["Content-Length: 3", "Content-Length: 3"], b"abc")
        self.assertEqual(strict_framing(raw, 0).body, b"abc")

    def test_signed_or_non_numeric_content_length_is_rejected(self):
        for value in ["+3", "-3", "3a", ""]:
            with self.subTest(value=value):
                raw = request("POST", "/x", [f"Content-Length: {value}"], b"abc")
                with self.assertRaises(BadRequest):
                    strict_framing(raw, 0)

    def test_plain_chunked_request_is_accepted(self):
        raw = request("POST", "/upload", ["Transfer-Encoding: chunked"],
                      b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n")
        parsed = strict_framing(raw, 0)
        self.assertEqual(parsed.body, b"hello world")
        self.assertEqual(parsed.end, len(raw))

    def test_legitimate_pipelined_requests_still_pass(self):
        self.assertEqual(fixed_pipeline(legit_traffic()), ["/search?q=boots", "/comments"])

    def test_requests_after_a_rejected_one_are_dropped(self):
        stream = smuggling_request() + request("GET", "/search?q=after", [])
        self.assertEqual(fixed_pipeline(stream), [])

    def test_backend_and_strict_proxy_agree_on_every_forwarded_request(self):
        forwarded, _ = proxy_forward(legit_traffic(), strict_framing)
        self.assertEqual(backend_paths(forwarded, backend_framing),
                         backend_paths(forwarded, strict_framing))


if __name__ == "__main__":
    unittest.main()
