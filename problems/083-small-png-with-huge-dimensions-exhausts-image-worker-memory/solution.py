"""Reject "pixel flood" images before decoding them.

The avatar upload limited files to 5 MB and then decoded them to resize. A PNG
of a single colour compresses extremely well, so a file of about 390 KB can
hold 20,000 x 20,000 pixels; converting it to RGBA for resizing needs
width * height * 4 bytes (1.6 GB) and the image workers were OOM-killed. This module reads
the width and height from the PNG header (which needs no decoding), checks the
signature and header checksum, and rejects images over a pixel budget before
any decoder sees them.
"""
from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass

MAX_UPLOAD_BYTES = 5 * 1024 * 1024
MAX_PIXELS = 25_000_000          # 25 megapixels, about a 6000 x 4000 photo
MAX_SIDE = 10_000                # also blocks 1 x 25,000,000 "strip" images
BYTES_PER_DECODED_PIXEL = 4      # RGBA after decoding

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
IHDR_LENGTH = 13
# 8-byte signature + 4-byte length + 4-byte type + 13-byte data + 4-byte CRC
PNG_HEADER_BYTES = 8 + 4 + 4 + IHDR_LENGTH + 4


class ImageRejected(ValueError):
    """The upload is not an image we are willing to decode."""


@dataclass(frozen=True)
class ImageSize:
    """Dimensions declared in the image header."""

    width: int
    height: int

    @property
    def pixels(self) -> int:
        return self.width * self.height

    def decoded_bytes(self) -> int:
        """Memory a decoder needs to hold the full image."""
        return self.pixels * BYTES_PER_DECODED_PIXEL


# --- original version ----------------------------------------------------
def naive_accept_upload(data: bytes) -> bool:
    """The bug: only the *file* size is limited, not the *decoded* size."""
    return len(data) <= MAX_UPLOAD_BYTES


# --- fixed version -------------------------------------------------------
def read_png_size(data: bytes) -> ImageSize:
    """Read width and height from the PNG IHDR chunk without decoding pixels."""
    if len(data) < PNG_HEADER_BYTES or not data.startswith(PNG_SIGNATURE):
        raise ImageRejected("not a PNG file")
    length, chunk_type = struct.unpack(">I4s", data[8:16])
    # WHY: the PNG spec requires IHDR to be the first chunk, with 13 bytes.
    if chunk_type != b"IHDR" or length != IHDR_LENGTH:
        raise ImageRejected("PNG does not start with a valid IHDR chunk")
    header_data = data[16:16 + IHDR_LENGTH]
    (stored_crc,) = struct.unpack(">I", data[29:33])
    # WHY: a bad checksum means a corrupt or hand-crafted header; decoders
    # disagree on how to handle it, so refuse instead of guessing.
    if zlib.crc32(chunk_type + header_data) != stored_crc:
        raise ImageRejected("PNG header checksum mismatch")
    width, height = struct.unpack(">II", header_data[:8])
    if width == 0 or height == 0:
        raise ImageRejected("PNG has a zero dimension")
    return ImageSize(width, height)


def check_dimensions(size: ImageSize) -> None:
    """Raise ImageRejected if decoding this image would use too much memory."""
    if size.width > MAX_SIDE or size.height > MAX_SIDE:
        raise ImageRejected(f"image side over {MAX_SIDE} pixels")
    if size.pixels > MAX_PIXELS:
        raise ImageRejected(f"image has {size.pixels} pixels, limit is {MAX_PIXELS}")


def accept_upload(data: bytes) -> ImageSize:
    """Validate an avatar upload; return its size if it is safe to decode."""
    if len(data) > MAX_UPLOAD_BYTES:
        raise ImageRejected("file too large")
    size = read_png_size(data)
    check_dimensions(size)
    return size


def build_png_header(width: int, height: int) -> bytes:
    """Signature plus a valid IHDR chunk for an 8-bit RGBA image (for tests and tools)."""
    header_data = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    crc = zlib.crc32(b"IHDR" + header_data)
    return PNG_SIGNATURE + struct.pack(">I", IHDR_LENGTH) + b"IHDR" + header_data + struct.pack(">I", crc)
