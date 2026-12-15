import struct
import unittest

from solution import (InvalidJpeg, Segment, build_jpeg, original_store_upload, parse_segments,
                      strip_metadata)

EXIF_HEADER = b"Exif\x00\x00"
GPS_IFD_POINTER_TAG = 0x8825
GPS_LATITUDE_TAG, GPS_LONGITUDE_TAG = 0x0002, 0x0004
LONG_TYPE, RATIONAL_TYPE = 4, 5
TIFF_HEADER_SIZE = 8

JFIF = Segment(0xE0, b"JFIF\x00" + bytes(9))
COLOR_PROFILE = Segment(0xE2, b"ICC_PROFILE\x00\x01\x01profile")
QUANTIZATION_TABLE = Segment(0xDB, bytes(65))
# The pixel data holds an escaped FF (FF 00) and a restart marker (FF D0).
SCAN = Segment(0xDA, bytes(10), scan_data=b"\x12\xff\x00\x34\xff\xd0\x56")
PICTURE = [JFIF, COLOR_PROFILE, QUANTIZATION_TABLE, SCAN]


def whole_degrees(degrees: int, minutes: int, seconds: int) -> bytes:
    """A GPS coordinate as EXIF stores it: three fractions."""
    return struct.pack("<6I", degrees, 1, minutes, 1, seconds, 1)


def make_exif_segment() -> Segment:
    """A minimal EXIF block with one entry pointing to latitude 19°4'33" and longitude 72°52'39"."""
    first_directory = struct.pack("<HHHIII", 1, GPS_IFD_POINTER_TAG, LONG_TYPE, 1, 26, 0)
    gps_directory_start = TIFF_HEADER_SIZE + len(first_directory)
    coordinates_start = gps_directory_start + 2 + 2 * 12 + 4
    gps_directory = struct.pack("<H", 2)
    gps_directory += struct.pack("<HHII", GPS_LATITUDE_TAG, RATIONAL_TYPE, 3, coordinates_start)
    gps_directory += struct.pack("<HHII", GPS_LONGITUDE_TAG, RATIONAL_TYPE, 3, coordinates_start + 24)
    gps_directory += struct.pack("<I", 0)
    tiff = struct.pack("<2sHI", b"II", 42, TIFF_HEADER_SIZE) + first_directory + gps_directory
    tiff += whole_degrees(19, 4, 33) + whole_degrees(72, 52, 39)
    return Segment(0xE1, EXIF_HEADER + tiff)


def read_gps(photo: bytes) -> list[float]:
    """What any viewer can do: follow the EXIF offsets to [latitude, longitude], or []."""
    coordinates = []
    for segment in parse_segments(photo):
        if segment.marker != 0xE1 or not segment.payload.startswith(EXIF_HEADER):
            continue
        tiff = segment.payload[len(EXIF_HEADER):]
        gps_start = struct.unpack_from("<I", tiff, TIFF_HEADER_SIZE + 2 + 8)[0]
        entry_count = struct.unpack_from("<H", tiff, gps_start)[0]
        for index in range(entry_count):
            value_offset = struct.unpack_from("<I", tiff, gps_start + 2 + index * 12 + 8)[0]
            degrees, _, minutes, _, seconds, _ = struct.unpack_from("<6I", tiff, value_offset)
            coordinates.append(round(degrees + minutes / 60 + seconds / 3600, 4))
    return coordinates


def phone_photo() -> bytes:
    return build_jpeg([JFIF, make_exif_segment(), COLOR_PROFILE, QUANTIZATION_TABLE, SCAN])


class ReproduceProblem(unittest.TestCase):
    def test_stored_photo_reveals_where_it_was_taken(self):
        self.assertEqual(read_gps(original_store_upload(phone_photo())), [19.0758, 72.8775])


class FixStripMetadata(unittest.TestCase):
    def test_gps_position_is_gone(self):
        cleaned = strip_metadata(phone_photo())
        self.assertEqual(read_gps(cleaned), [])
        self.assertNotIn(b"Exif", cleaned)

    def test_picture_and_colour_profile_are_unchanged(self):
        self.assertEqual(parse_segments(strip_metadata(phone_photo())), PICTURE)

    def test_photo_without_metadata_is_returned_byte_for_byte(self):
        self.assertEqual(strip_metadata(build_jpeg(PICTURE)), build_jpeg(PICTURE))

    def test_every_other_metadata_segment_is_removed(self):
        hidden_segments = {
            "xmp": Segment(0xE1, b"http://ns.adobe.com/xap/1.0/\x00<x/>"),
            "iptc": Segment(0xED, b"Photoshop 3.0\x00"),
            "embedded images": Segment(0xE2, b"MPF\x00"),
            "comment": Segment(0xFE, b"taken at home"),
            "unknown vendor data": Segment(0xE5, b"vendor"),
        }
        for name, hidden in hidden_segments.items():
            with self.subTest(kind=name):
                photo = build_jpeg([JFIF, hidden, COLOR_PROFILE, QUANTIZATION_TABLE, SCAN])
                self.assertEqual(parse_segments(strip_metadata(photo)), PICTURE)

    def test_second_image_after_the_end_marker_is_removed(self):
        photo = build_jpeg(PICTURE) + phone_photo()
        self.assertEqual(strip_metadata(photo), build_jpeg(PICTURE))

    def test_metadata_between_two_scans_is_removed(self):
        photo = build_jpeg([JFIF, SCAN, make_exif_segment(), SCAN])
        self.assertEqual(parse_segments(strip_metadata(photo)), [JFIF, SCAN, SCAN])

    def test_padding_bytes_before_a_marker_are_accepted(self):
        photo = build_jpeg(PICTURE)
        padded = photo[:2] + b"\xff\xff" + photo[2:-2] + b"\xff" + photo[-2:]
        self.assertEqual(strip_metadata(padded)[:4], photo[:4])


class FixRejectBrokenUploads(unittest.TestCase):
    def test_file_that_is_not_a_jpeg_is_rejected(self):
        with self.assertRaises(InvalidJpeg):
            strip_metadata(b"\x89PNG\r\n")

    def test_photo_cut_off_at_any_byte_is_rejected(self):
        photo = phone_photo()
        for length in range(len(photo)):
            with self.subTest(length=length), self.assertRaises(InvalidJpeg):
                strip_metadata(photo[:length])


if __name__ == "__main__":
    unittest.main()
