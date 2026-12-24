# 131 · Attacker's weekly report listed other companies' orders because a saved display name was pasted into SQL

## Problem
A multi-tenant B2B ordering platform emails every user a "your orders this week" report,
built by a nightly job. A security researcher signed up a free account with the display
name `x' OR '1'='1`. Signup accepted it, the profile page showed it correctly, and nothing
was logged. The next morning the researcher's report contained the orders of **every
company on the platform**: customer names, amounts and order ids from tenants they had
never heard of. In the tests, with three companies, the attacker's report returns all
4 orders instead of their own 1. The leak was reported through the bug bounty programme;
the platform had to notify every affected customer.

Honest users' reports looked fine, and a name with an apostrophe such as `Seán O'Brien`
just made that one report fail with a SQL syntax error, which had been written off as a
"flaky report job".

## Root cause
This is **second-order SQL injection**. The signup endpoint used bound parameters, so
storing the name was safe. The report job read the name back and trusted it because it
came from the platform's own database:

```python
query = f"... WHERE tenant_id = '{tenant_id}' AND customer_name = '{display_name}'"
```

The quote in the stored name closes the string literal, and because `AND` binds tighter
than `OR`, the condition becomes `(tenant_id = 'evilcorp' AND customer_name = 'x') OR
'1'='1'`, which is true for every row. Input validation at signup would not have been a
reliable fix: the payload was a valid string, and the bug was in a different program that
ran later.

## Solution
- `weekly_report` sends every value as a **bound parameter** (`?`), so the driver passes
  it as data and it can never become SQL syntax, wherever the value came from.
- It filters orders by `user_id`, a key the user cannot choose, instead of by a free-text
  name; two users called "Sam" in the same company no longer see each other's orders.
- The stored name is left exactly as the user typed it (tests check it round-trips), so
  names with apostrophes work everywhere instead of being mangled by escaping.

## Trade-offs
- The general rule is "parameterize every query", including internal jobs, admin tools and
  reports. A lint rule or code review check that rejects SQL built with f-strings,
  `%` or `+` catches most cases; an ORM or query builder makes the safe way the default.
- Identifiers (table or column names) cannot be bound as parameters; they must come from
  an allowlist.
- Least privilege limits the damage: a report job that only needs one tenant's rows can
  run with row-level security or a per-tenant view, so even an injected query could not
  read other tenants.

## Run
```bash
python -m unittest -v test_solution.py
```
