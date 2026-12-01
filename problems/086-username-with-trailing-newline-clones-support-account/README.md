# 086 · A second "support" account appeared in the user list and its audit-log rows broke onto two lines

## Problem
A marketplace lets anyone register a username and shows it next to every
message. Customers began receiving messages from **support** asking them to
"confirm" their payout details on an outside site. The real support team had
not sent them. The admin user list showed two accounts that both rendered
as `support`, and the nightly audit-log CSV import failed on rows like:

```
support
,refund_approved
```

## Root cause
Sign-up checked the name with:

```python
re.match(r"^[a-z0-9_]{3,20}$", name)
```

In Python's `re`, `$` matches at the end of the string **or just before a
newline at the end**. So `"support\n"` matched, and the app stored it
as-is. It is a different string from `"support"`, so the uniqueness check
passed. In HTML the trailing newline collapses to nothing, so both accounts
looked identical, and the newline split each audit row written as
`f"{username},{action}"` into two lines.

`"admin\r"` and `"ad\nmin"` were already rejected. Only a single trailing
`\n` gets through, which is why nobody noticed in testing. Adding
`re.MULTILINE` to "be safe" makes it worse: `^` and `$` then match at every
line, so `"support\nrole_admin"` is accepted too.

## Solution
- `is_valid_username` uses `USERNAME_PATTERN.fullmatch(name)`. `fullmatch`
  must consume the whole string, so any trailing character fails. The
  equivalent anchors are `\A...\Z`; `\Z` matches only at the very end.
- The character class is written out as `[a-z0-9_]` instead of `\w` or `\d`,
  which match Unicode letters and digits such as `"٣"` (Arabic-Indic
  three). No `re.IGNORECASE`: with it, `[a-z]` also matches the Kelvin sign
  `"K"`, which looks like `K`.
- `validate_username` **rejects** a bad value instead of stripping it.
  Stripping would make `"support\n"` and `"support"` the same account, and any
  code that used the raw value before the strip would still see the newline.
- Non-string input (`None`, `bytes`) is rejected instead of crashing `re`.

## Trade-offs
- Existing accounts with a trailing newline must be found and renamed; the
  fix only stops new ones. A migration can list them with
  `not is_valid_username(name)`.
- A strict ASCII allowlist rejects names in other scripts. Supporting them
  needs Unicode normalisation and confusable checks (see problem 063), not
  a looser regex.
- Validation at sign-up is not output encoding. The audit log should still
  use the `csv` module, which quotes newlines (see problem 025 on log
  injection), and the UI should still escape names, because other fields
  will contain newlines.
- Any regex used for validation anywhere has the same `$` trap; grep for
  `re.match(` and `re.search(` with `$` and switch them to `fullmatch`.

## Run
```bash
python -m unittest -v test_solution.py
```
