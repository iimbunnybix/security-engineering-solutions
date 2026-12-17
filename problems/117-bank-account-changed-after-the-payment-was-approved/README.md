# 117 · An approved supplier payment went to an employee's private bank account

## Problem
In a company, every payment needs the approval of a second person. An employee entered a
real supplier invoice for 4,800.00. His manager checked the name, the account and the amount,
and approved it.

Then the employee opened the payment again and replaced the supplier's bank account with his
own. The payment kept its green "approved" mark, and the night run paid it. The fraud was
found weeks later, when the supplier asked for the money.

All records looked correct: the manager had approved **this payment number**.

## Root cause
The approval was a flag (`approved = True`) on the payment. The flag says *that* somebody
approved, but not **what**. Editing the payment did not touch the flag, so the approval of
the old content was used for the new content.

The rule "nobody approves their own payment" was in place and did not help. The employee
never had to approve anything himself.

## Solution
- `approve` stores a **fingerprint** (SHA-256) of payee, bank account and amount.
- `pay` calculates the fingerprint again just before the payout. If a single character is
  different, no money moves and the payment needs a new approval.
- The approver's page sends back the fingerprint of what it **displayed**. If somebody edits
  the payment between opening the page and the click, the approval is refused.
- Whoever created **or edited** a payment cannot approve it. Otherwise a second employee could
  change the account and approve the change.

## Trade-offs
- Every field that matters has to be part of the fingerprint. If a new field such as
  "currency" is added and forgotten here, it can be changed without notice.
- Small corrections need a new approval as well, even a typing error in the payee's name.
- In a real system, `pay` must check and mark the payment as paid in one database
  transaction. Otherwise an edit can slip in between the check and the payout.
- The fingerprint does not protect against somebody who can write to the database directly,
  as they can replace the fingerprint too. That needs a signature with a key the database
  does not have.
- Two employees who work together can still cheat. Alerts for changed supplier accounts help.

## Run
```bash
python -m unittest -v test_solution.py
```
