import unittest

from solution import (MAX_PIXELS, MAX_SIDE, MAX_UPLOAD_BYTES, ImageRejected, ImageSize,
                      accept_upload, build_png_header, naive_accept_upload, read_png_size)


def png_file(width: int, height: int, body_bytes: int = 300_000) -> bytes:
    """A PNG header followed by filler standing in for well-compressed pixel data."""
    return build_png_header(width, height) + b"\x00" * body_bytes


def flip_byte(data: bytes, index: int) -> bytes:
    return data[:index] + bytes([data[index] ^ 0xFF]) + data[index + 1:]


class ReproduceProblem(unittest.TestCase):
    def test_small_file_declaring_huge_dimensions_is_accepted(self):
        bomb = png_file(20_000, 20_000)
        self.assertLess(len(bomb), MAX_UPLOAD_BYTES)
        self.assertTrue(naive_accept_upload(bomb))

    def test_decoding_that_file_would_need_gigabytes(self):
        self.assertEqual(ImageSize(20_000, 20_000).decoded_bytes(), 1_600_000_000)


class FixCheckDimensionsBeforeDecoding(unittest.TestCase):
    def test_pixel_flood_is_rejected(self):
        with self.assertRaises(ImageRejected):
            accept_upload(png_file(20_000, 20_000))

    def test_normal_photo_is_accepted(self):
        self.assertEqual(accept_upload(png_file(4000, 3000)), ImageSize(4000, 3000))

    def test_image_exactly_at_the_pixel_limit_is_accepted(self):
        size = accept_upload(png_file(5000, 5000))
        self.assertEqual(size.pixels, MAX_PIXELS)

    def test_one_pixel_over_the_limit_is_rejected(self):
        with self.assertRaises(ImageRejected):
            accept_upload(png_file(5001, 5000))

    def test_long_thin_strip_is_rejected_by_the_side_limit(self):
        with self.assertRaises(ImageRejected):
            accept_upload(png_file(MAX_SIDE + 1, 1))

    def test_dimensions_are_read_without_the_pixel_data(self):
        self.assertEqual(read_png_size(build_png_header(640, 480)), ImageSize(640, 480))

    def test_tampered_header_fails_the_checksum(self):
        honest = png_file(100, 100)
        # Byte 16 is the first byte of the width.
        with self.assertRaises(ImageRejected):
            accept_upload(flip_byte(honest, 16))

    def test_non_png_file_is_rejected(self):
        with self.assertRaises(ImageRejected):
            accept_upload(b"GIF89a" + b"\x00" * 100)

    def test_truncated_header_is_rejected(self):
        with self.assertRaises(ImageRejected):
            accept_upload(build_png_header(10, 10)[:20])

    def test_zero_width_is_rejected(self):
        with self.assertRaises(ImageRejected):
            accept_upload(png_file(0, 10))

    def test_first_chunk_other_than_ihdr_is_rejected(self):
        data = bytearray(png_file(10, 10))
        data[12:16] = b"tEXt"
        with self.assertRaises(ImageRejected):
            accept_upload(bytes(data))

    def test_oversized_file_is_still_rejected(self):
        with self.assertRaises(ImageRejected):
            accept_upload(png_file(10, 10, body_bytes=MAX_UPLOAD_BYTES))


if __name__ == "__main__":
    unittest.main()
