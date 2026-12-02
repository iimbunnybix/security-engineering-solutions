# 088 · Shared "invoice_exe.pdf" turned out to be a program, and staff who opened it got ransomware

## Problem
A B2B file-sharing portal lets suppliers upload documents for a customer's
accounts-payable team. A file appeared in the shared folder listed as
`invoice_exe.pdf`. It looked like a PDF with an odd name, so two clerks
downloaded and double-clicked it. It was a Windows executable. Their
laptops were encrypted, and the portal had to block all supplier uploads
while every stored file was re-checked.

## Root cause
**Unicode bidirectional override in a displayed file name (CWE-451, UI
misrepresentation).** The uploaded name was really

```
"invoice_" + U+202E + "fdp.exe"
```

U+202E RIGHT-TO-LEFT OVERRIDE is invisible and tells the renderer to draw
the following characters right to left, so `fdp.exe` is shown as `exe.pdf`.
The upload handler only removed directory parts (`os.path.basename`), so the
override was stored and every browser, email notification and OS download
dialog applied it. The real extension, `.exe`, was never visible.
The tests reproduce both halves: the approximated display is
`invoice_exe.pdf` while `os.path.splitext` returns `.exe`.

## Solution
In `solution.py`:

1. `validate_upload_name` rejects any name containing a Unicode **format
   character** (category `Cf`). That category holds every bidi override,
   embedding and isolate control, the LRM/RLM marks and zero-width
   characters, while real right-to-left *letters* (Hebrew, Arabic) are
   category `Lo` and still allowed (tested). Rejecting, rather than quietly
   stripping, tells the uploader why and keeps the audit trail honest.
2. `escape_for_display` renders names stored before the fix with each
   hidden character replaced by a visible marker, e.g.
   `invoice_[U+202E]fdp.exe`, so the disguise is obvious.
3. `real_extension` / `needs_executable_warning` decide the type from the
   actual code points (with invisible characters removed), so `.EXE` or
   `.e<zero-width space>xe` still trigger a "this is a program" warning.

## Trade-offs
- Rejecting all `Cf` characters also refuses a few legitimate uses, such as
  the zero-width joiner used in some emoji and Indic scripts. If those
  matter, allow-list specific code points (U+200C/U+200D) rather than
  allowing bidi controls.
- This does not stop look-alike characters (see problem 063, homoglyph
  usernames) or a plain double extension like `invoice.pdf.exe`; showing
  the real extension separately from the name helps with both.
- An extension check is a hint, not malware detection: content-type
  sniffing, antivirus scanning and serving downloads with
  `Content-Disposition: attachment` are still needed.
- Escaping for display must happen everywhere names are shown, including
  email notifications and CSV exports, not only the web UI.

## Run
```bash
python -m unittest -v test_solution.py
```
