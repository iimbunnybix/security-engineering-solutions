# 098 · Employees were logged in to the HR portal by someone whose username was "*"

## Problem
A company's HR and payroll portal (about 4,000 employees) authenticates
against the corporate LDAP directory. The login handler looks the user up
with the filter `(&(uid=<username>)(objectClass=person))`, checks the
password against each matching entry, and logs in as the first entry whose
password matches. A per-username lockout (5 failures) is meant to stop
password guessing.

The SOC noticed successful logins to several employees' accounts whose audit
records showed the submitted username as `*`. Payslips and bank details were
viewed. Investigation found that one request with username `*` and a common
seasonal password logged the attacker in as *whichever* employee used that
password: one request sprayed the password across the whole directory, and
the lockout, keyed on the literal username `*`, never triggered for the
real accounts. A follow-up test also showed that a backup service account,
excluded from the portal by the `objectClass=person` clause, could log in on
the staging directory with the username `svc-backup))(|(uid=*`.

## Root cause
**LDAP filter injection (CWE-90).** The username was concatenated into the
filter string, so its characters were parsed as filter syntax:

- `*` is the LDAP wildcard. `(uid=*)` matches every entry with a uid, and
  `b*` matches every uid starting with `b`, so the attacker can also probe
  which usernames exist.
- `(` and `)` change the filter's structure.
  `svc-backup))(|(uid=*` turns the filter into
  `(&(uid=svc-backup))(|(uid=*)(objectClass=person))`. Servers or libraries
  that evaluate only the first complete filter and ignore the rest run
  `(&(uid=svc-backup))`, so the `person` check disappears. Strict parsers
  reject the trailing text, and unbalanced payloads such as
  `admin)(|(uid=*` produce a syntax error, which the original code did not
  handle (an HTTP 500 rather than a failed login).
- Looping over *all* matches and accepting any whose password fits turned a
  lookup that should return one user into a search across many.

## Solution
`solution.py` keeps `naive_login` and adds `login`, plus a tiny
`FakeDirectory` whose filter evaluator supports `&`, `|`, `=`, `*` and
`\XX` escapes (and an `ignores_trailing_text` switch for lenient servers):

1. **RFC 4515 escaping.** `escape_filter_value` turns `\` `*` `(` `)` and NUL
   into `\5c` `\2a` `\28` `\29` `\00`. Each character is mapped once, so the
   backslashes it adds are not escaped again. The username can then only be
   a literal value: `*` means a uid that is literally `*`, and a user whose
   uid really is `o(neil)*\` can still log in.
2. **Exactly one entry.** If the search returns zero entries or more than
   one, login fails. `uid` is meant to be unique; two matches mean bad data
   or an attack, and guessing is never safe.
3. **Empty username refused** before any search; every failure raises the
   same `LoginFailed` so responses do not reveal which check failed.

The tests show `*`, `b*`, and the early-closing payload logging in with the
original code, and the same inputs failing with the fix on both strict and
lenient directories.

## Trade-offs
- Escaping is the right fix only for **filter values**. A DN built from user
  input (`uid=<name>,ou=people,...`) needs different escaping (RFC 4514); use
  your LDAP library's helpers, e.g. `ldap3.utils.conv.escape_filter_chars`
  or `ldap.filter.escape_filter_chars` in python-ldap, rather than your own.
- Validating usernames against an allow-list pattern (e.g. `[a-z0-9._-]+`)
  is a good extra layer, but it cannot replace escaping if the directory
  has uids outside that pattern.
- A better design is search-then-bind: find the single DN with a service
  account, then *bind* as that DN with the user's password, so the directory
  enforces its own password policy and lockout instead of the app comparing
  hashes.
- Lockout keyed on the submitted username is weak against spraying even
  without injection; count failures per source and per real account
  (see 018 and 081).

## Run
```bash
python -m unittest -v test_solution.py
```
