# 113 · Sellers' home addresses leaked through GPS coordinates hidden in their listing photos

## Problem
A second-hand marketplace shows only the seller's city until a sale is agreed.
A seller reported that a stranger had come to her door after she listed a
bicycle. Her address was never shown on the site, but the listing photo, taken
in her living room, contained the exact position where it was taken. Anyone
could download the photo and read it with a free tool.

The test builds such a photo and reads **19.0758, 72.8775** straight out of the
stored file. Four decimal places is about 11 metres, enough to find a building.

## Root cause
Phones can store the GPS position, capture time and device model in the JPEG's
**EXIF** block. The upload code treated the photo as "just pixels" and stored
and served the bytes unchanged. Nothing on the page showed the hidden data, so
nobody noticed it.

## Solution
A JPEG is a list of segments. `strip_metadata` rebuilds the file from only the
segments needed to show the picture:
- **Allowlist, not blocklist.** Of the application segments, only JFIF, the ICC
  colour profile and Adobe's colour marker are kept. EXIF is not the only
  hiding place: XMP, IPTC, comments, embedded preview images and unknown vendor
  segments are dropped too, including ones placed between two scans.
- **Nothing after the end marker is kept.** Some phones append a second image
  or a short video there, with its own metadata.
- **Broken files are rejected** with `InvalidJpeg` instead of being stored
  unchecked. The tests cut a photo at every possible byte.
- Pixel data is copied, not recompressed, so there is no quality loss.

## Trade-offs
- EXIF also holds the **orientation** flag. Without it, some portrait photos
  appear sideways. Rotate the pixels with an image library first, or write back
  an EXIF block that contains only the orientation.
- Decoding and re-encoding with an image library also removes metadata and
  neutralises malformed files, but costs CPU and some quality, and some
  libraries copy EXIF across unless told not to.
- This handles JPEG only. PNG, WebP, HEIC and video have their own metadata and
  need the same treatment; until then, refuse those formats.
- Photos stored earlier must be cleaned in a backfill, and CDN copies purged.
- Cleaning cannot hide what the picture shows, such as a street sign.

## Run
```bash
python -m unittest -v test_solution.py
```
