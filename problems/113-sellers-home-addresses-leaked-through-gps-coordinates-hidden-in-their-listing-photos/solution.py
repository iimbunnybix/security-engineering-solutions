"""Remove hidden metadata (GPS position, device details) from uploaded JPEGs.

A marketplace stored and served listing photos exactly as phones produced
them. Phones write the GPS position into the photo's EXIF block, so anyone who
downloaded a listing photo could read where the seller lives. This module
walks through the JPEG's segments and copies only the ones needed to display
the picture, so EXIF and every other kind of metadata is dropped before the
photo is stored.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass

MARKER_PREFIX = 0xFF
START_OF_IMAGE = b"\xff\xd8"
END_OF_IMAGE = 0xD9
START_OF_SCAN = 0xDA
COMMENT = 0xFE
FIRST_APP_MARKER, LAST_APP_MARKER = 0xE0, 0xEF

# Application segments that change how the picture looks. Every other one
# (EXIF, XMP, IPTC, embedded previews, ...) is metadata and is dropped.
DISPLAY_APP_SEGMENTS = (
    (0xE0, b"JFIF\x00"),
    (0xE2, b"ICC_PROFILE\x00"),
    (0xEE, b"Adobe"),
)


class InvalidJpeg(Exception):
    """The upload is not a complete, well-formed JPEG; reject it."""


@dataclass(frozen=True)
class Segment:
    marker: int
    payload: bytes
    scan_data: bytes = b""  # compressed pixels; only follows a START_OF_SCAN segment


def original_store_upload(photo: bytes) -> bytes:
    """Original behaviour: keep the file as uploaded, hidden metadata included."""
    return photo


def find_scan_end(photo: bytes, position: int) -> int:
    """Index of the next real marker after the compressed pixels starting at `position`."""
    while position + 1 < len(photo):
        next_byte = photo[position + 1]
        # Inside pixel data FF 00 is an escaped FF, and FF D0-D7 are restart
        # points. FF FF is padding before a marker. None of them ends the scan.
        is_pixel_data = next_byte == 0x00 or 0xD0 <= next_byte <= 0xD7
        is_padding = next_byte == MARKER_PREFIX
        if photo[position] == MARKER_PREFIX and not is_pixel_data and not is_padding:
            return position
        position += 1
    raise InvalidJpeg("file ends inside the picture data")


def read_segment(photo: bytes, position: int) -> tuple[Segment, int]:
    """Read the segment whose marker is at `position`; return it and the next position."""
    if position + 4 > len(photo) or photo[position] != MARKER_PREFIX:
        raise InvalidJpeg(f"expected a segment at byte {position}")
    marker = photo[position + 1]
    # The stored length counts its own two bytes but not the marker.
    length = struct.unpack(">H", photo[position + 2:position + 4])[0]
    segment_end = position + 2 + length
    if length < 2 or segment_end > len(photo):
        raise InvalidJpeg(f"bad segment length at byte {position}")
    payload = photo[position + 4:segment_end]
    if marker != START_OF_SCAN:
        return Segment(marker, payload), segment_end
    scan_end = find_scan_end(photo, segment_end)
    return Segment(marker, payload, photo[segment_end:scan_end]), scan_end


def parse_segments(photo: bytes) -> list[Segment]:
    """Split a JPEG into segments, ignoring anything after the end-of-image marker.

    Some phones append a video clip or second image there, with its own metadata.
    """
    if not photo.startswith(START_OF_IMAGE):
        raise InvalidJpeg("missing start-of-image marker")
    segments = []
    position = len(START_OF_IMAGE)
    while True:
        # Extra FF bytes are allowed as padding before a marker.
        while photo[position:position + 2] == b"\xff\xff":
            position += 1
        if photo[position:position + 2] == bytes([MARKER_PREFIX, END_OF_IMAGE]):
            return segments
        segment, position = read_segment(photo, position)
        segments.append(segment)


def is_needed_for_display(segment: Segment) -> bool:
    """Allowlist: unknown application segments are treated as metadata."""
    if segment.marker == COMMENT:
        return False
    if not FIRST_APP_MARKER <= segment.marker <= LAST_APP_MARKER:
        return True  # tables, frame headers and pixel data
    for marker, signature in DISPLAY_APP_SEGMENTS:
        if segment.marker == marker and segment.payload.startswith(signature):
            return True
    return False


def build_jpeg(segments: list[Segment]) -> bytes:
    """Write segments back out as a complete JPEG file."""
    output = bytearray(START_OF_IMAGE)
    for segment in segments:
        output += struct.pack(">BBH", MARKER_PREFIX, segment.marker, len(segment.payload) + 2)
        output += segment.payload + segment.scan_data
    output += bytes([MARKER_PREFIX, END_OF_IMAGE])
    return bytes(output)


def strip_metadata(photo: bytes) -> bytes:
    """Fixed upload step: rebuild the photo from display segments only."""
    kept = []
    for segment in parse_segments(photo):
        if is_needed_for_display(segment):
            kept.append(segment)
    return build_jpeg(kept)
