# 090 · An attachment named with full-width dots and slashes overwrote the server's config file

## Problem
A B2B document platform stores customer attachments on disk under
`<root>/tenants/<tenant>/<filename>`. The upload handler had been hardened
after a path-traversal report (compare problem 010): it rejects filenames
containing `/`, `\`, `..` or a NUL byte, and names starting with a dot.
Later, to stop "the same file" appearing twice when uploaded from a Mac, a
Windows PC and a Japanese phone keyboard, a developer added Unicode NFKC
normalisation of the filename just before writing.

A penetration tester uploaded a file named `‥／‥／config／app.ini`. It
passed the check, and the service wrote it to `<root>/config/app.ini`,
replacing the application's own configuration. With a different target,
the same trick could drop a file into any directory the service could write.

## Root cause
The check and the use saw **different strings**. NFKC maps compatibility
characters to their plain forms:

| Character | Code point | After NFKC |
|---|---|---|
| `‥` two-dot leader | U+2025 | `..` |
| `／` full-width solidus | U+FF0F | `/` |
| `．` full-width full stop | U+FF0E | `.` |

So the raw name contains no `/` and no `..`, and the normalised name is
`../../config/app.ini`. Any transformation after validation (normalisation,
URL-decoding, case-folding, stripping characters) can create the very
sequence the validation was meant to exclude.

## Solution
`safe_save` in `solution.py` reorders the steps and adds a containment check:

1. Normalise first (`unicodedata.normalize("NFKC", ...)`).
2. Validate the **normalised** string with the same `check_filename`.
3. Resolve `<tenant dir>/<name>` and require that its parent is exactly the
   resolved tenant directory, so even a future gap in the filename rules
   cannot open a path elsewhere.
4. Write using that same normalised, checked, resolved path; no later step
   changes it.

Full-width letters still work (`ｒｅｐｏｒｔ.txt` is stored as `report.txt`)
and non-Latin names such as `請求書.pdf` are untouched. `naive_save` keeps
the original order for comparison.

## Trade-offs
- NFKC is lossy (`①` → `1`, `ﬁ` → `fi`), so two different uploaded names
  can map to one stored name and overwrite each other. Detect the clash, or
  store files under a generated ID and keep the original name only as
  metadata, which removes this whole class of bug.
- The containment check uses `Path.resolve()`, which follows symlinks. If
  tenants can create symlinks inside their directory, open files with
  `O_NOFOLLOW` or a directory file descriptor as well.
- Normalising once at the edge (when the request is parsed) is cleaner than
  normalising in the storage layer; what matters is that validation runs on
  the final form.
- Windows has extra filename rules (reserved names like `CON`, trailing
  dots and spaces) that this Linux-oriented check does not cover.

## Run
```bash
python -m unittest -v test_solution.py
```
