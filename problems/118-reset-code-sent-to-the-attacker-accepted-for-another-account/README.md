# 118 · Attackers took over accounts with a password reset code from their own mailbox

## Problem
To reset a password, users of an online shop enter their email address, get a six-digit code
by email and type it in together with a new password.

Several customers reported that they could no longer log in. The logs showed a correct reset
with a valid code for each of them, and the customers insisted they had never asked for one.
That was true. The attacker had:

1. asked for a reset of **his own** account and received a code in his own mailbox,
2. sent the reset form with that code, but with the **victim's** email address.

The server accepted it and changed the victim's password.

## Root cause
The server kept all valid codes in one set and asked only: "does this code exist?" It never
asked: "does this code belong to this account?" The code was created for one account, but
this link was not stored anywhere, so a code was valid for everyone.

The same mistake made guessing easier. With 20,000 open codes in the set, about 2% of all
possible six-digit numbers were right at any moment, for any account.

## Solution
- `CodeStore` saves each code **under its account and its purpose**. A check looks only at the
  one code of that account. The attacker's code is not even compared.
- The purpose counts too. A code for confirming an email address cannot reset a password.
- A code works once, expires after 10 minutes, and is replaced when a new one is requested.
- After 5 wrong attempts the code is thrown away. A guesser then has a chance of about
  5 in 1,000,000 per code.

## Trade-offs
- Somebody can enter 5 wrong codes for another person and make that person's code useless.
  The person only has to ask for a new one, but limit the number of requests as well.
- An attacker can request new codes again and again to get more guesses. Limit the codes per
  account and day (see problem 028 for limits on login codes).
- The example keeps codes in memory as plain text. With several servers use a shared store,
  and save only a keyed hash of the code, so a leaked database does not reveal open codes.
- A long random link instead of a short code cannot be guessed. It must be tied to the
  account in exactly the same way.

## Run
```bash
python -m unittest -v test_solution.py
```
