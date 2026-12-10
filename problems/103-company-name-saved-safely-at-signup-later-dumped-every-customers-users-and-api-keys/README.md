# 103 · A company name saved safely at signup later dumped every customer's users and API keys

## Problem
A B2B analytics SaaS has a "My team" page that lists everyone at the
signed-in user's company. A bug bounty researcher signed up with the company
name `x' OR '1'='1`, opened "My team", and saw the email address of every
user of every customer. A second account with
`x' UNION SELECT secret FROM api_keys --` as its company name returned all
customers' API keys in the same list. Every key had to be rotated, customers
were notified, and the security team had to explain why their SQL injection
scanner and code review had both marked the app clean: every query that
touched request input was parameterized.

The same bug had been showing up as a support ticket for months: users at
"O'Reilly Media" got a 500 error on "My team".

## Root cause
This is **second-order** SQL injection. The signup `INSERT` was
parameterized, so the payload was stored as harmless text. The "My team"
handler then read the company name back from the database and built the
next query with an f-string:

```python
sql = f"SELECT email FROM users WHERE company = '{company}'"
```

The developers treated values from their own database as trusted. But that
value was typed by a user; storing it first did not make it safe. Scanners
that send payloads and look at the immediate response, and reviews that
only trace request parameters, both miss this, because the injection runs
in a different request than the one that delivered it.

## Solution
`team_members` in `solution.py` passes the company name as a bound
parameter, like every other value. The tests show both payloads now return
only the attacker's own row, and "O'Reilly Media" works.

To stop the next f-string, all queries go through `run_query`, which
**rejects SQL text containing a quote character**: values belong in
parameters, so a quote in the SQL means one was pasted in. A test shows
`WHERE company = 'Acme'` is refused, so string-built SQL fails in unit tests
rather than in production.

## Trade-offs
- The quote check is a cheap guard, not a parser. It does not catch pasted
  numbers or identifiers (`ORDER BY {column}`, see problem 009), and it
  forbids legitimate constant strings in SQL (pass those as parameters too).
  Linters such as Bandit (B608) and Semgrep rules for string-built SQL catch
  more patterns in review.
- Validating company names at signup (no quotes) would block this payload
  but break real names like O'Reilly, and it does nothing for other stored
  fields. Parameterizing at every use is the fix; input validation is a
  secondary layer.
- The same principle applies to other interpreters: stored values reused in
  shell commands, LDAP filters, HTML or log lines need the same encoding at
  the point of use.
- A least-privilege database user for the web app (no access to `api_keys`
  from the team page's connection) would have limited the damage.

## Run
```bash
python -m unittest -v test_solution.py
```
