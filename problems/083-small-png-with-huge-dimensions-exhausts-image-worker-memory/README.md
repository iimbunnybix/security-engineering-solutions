# 083 · A 390 KB profile picture took down every image-resizing worker, one after another

## Problem
A social app lets users upload a PNG avatar of up to 5 MB. A queue worker
decodes it, converts it to RGBA and resizes it to 256 × 256. One afternoon
the worker pods were OOM-killed in a loop. Each restart picked up the same
message, died again, and the backlog of normal avatar uploads grew to hours.
The culprit was a 390 KB file uploaded a few times by one account.

## Root cause
The upload check (`naive_accept_upload`) limited only the **file size**. PNG
pixel data is deflate-compressed, and a single-colour image compresses
almost without limit: a greyscale 20,000 × 20,000 PNG of zeros compresses
to **388,814 bytes** (measured with `zlib.compress(..., 9)`). The decoder
must still build every pixel. In RGBA that is `20,000 × 20,000 × 4` =
**1.6 GB** for one image, far above the worker's memory limit. This is a
"pixel flood" or image decompression bomb: the file is small, the
decoded image is huge.

## Solution
`accept_upload` checks the **declared dimensions before decoding**:
- `read_png_size` reads width and height from the `IHDR` chunk. The PNG
  spec makes it the first chunk, at a fixed position, so reading it costs
  33 bytes and no decoding. The function also verifies the PNG signature,
  that the first chunk is a 13-byte `IHDR`, and the header's CRC-32. A
  tampered header is refused instead of being interpreted differently by
  different decoders.
- `check_dimensions` rejects images over `MAX_PIXELS` (25 megapixels,
  about a 6000 × 4000 photo, at most 100 MB as RGBA) and any side longer
  than `MAX_SIDE` (10,000), which also blocks 1-pixel-high strips.
- Zero dimensions and non-PNG files are rejected; the file-size limit
  stays as a first cheap check.

## Trade-offs
- This handles PNG only. Each accepted format (JPEG, WebP, GIF frames ×
  dimensions) needs its own header check, or a library check such as
  Pillow's `Image.MAX_IMAGE_PIXELS` set lower than its default and
  treated as an error rather than a warning.
- The header check trusts the declared size, which is what the decoder uses
  to allocate. A decoder that grows buffers as it reads should still run
  with a memory limit (a separate process with `RLIMIT_AS` or a small
  container), so an unexpected format bug cannot take down the whole worker.
- A message that crashes a worker should go to a dead-letter queue after a
  few attempts (see backend problem 010) so one bad upload cannot block the
  queue.
- 25 MP rejects some legitimate high-resolution photos. For avatars that
  is fine. Other upload types may need a higher limit and more memory.

## Run
```bash
python -m unittest -v test_solution.py
```
