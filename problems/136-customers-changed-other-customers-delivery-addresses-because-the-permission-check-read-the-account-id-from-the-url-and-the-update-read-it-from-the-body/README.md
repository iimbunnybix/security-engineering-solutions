# 136 · Customers changed other customers' delivery addresses, because the permission check read the account id from the URL and the update read it from the body

## Problem
A grocery delivery app lets customers change their delivery address with
`PUT /accounts/{account_id}/address`. A fraud ring discovered that they could redirect
other people's paid orders to a drop address: victims reported that their weekly order
never arrived, and the order history showed an address they had never entered. Dozens of
accounts were affected before the pattern was noticed, each costing a refund and a
redelivery, and the victims' trust.

## Root cause
Authorization and the write used **two different copies of the account id**. A shared
middleware for all `/accounts/{account_id}/...` routes checked that the caller owns the
`account_id` in the URL. The handler, written later, updated the account named in the
JSON body, because the mobile app sends the whole account object including its id. An
attacker put their own account in the URL, which passed the check, and the victim's
account in the body, which was written. The test shows a direct attack on the URL is
correctly forbidden while the mixed-ids request succeeds and overwrites the victim's
address.

## Solution
- **One source of truth for the target**: `target_account_id` takes the id from the URL.
  If the body also contains `account_id`, it must equal the URL id (numbers and strings
  are compared as text); otherwise the request is rejected with 400 instead of guessing
  which one the client meant.
- **Authorize the exact id that is written, right before writing it** (`update_address`):
  resolve the target, check it exists (404), check ownership (403), then update that same
  variable. No later line can switch to another id.
- Input is validated (a non-empty string address) before anything is changed.

## Trade-offs
- Rejecting a mismatched body id may break a buggy client that sends stale objects; that
  is the point (it would otherwise update the wrong account), but announce it to client
  teams before release.
- Middleware checks are convenient but far from the code that uses the data. Prefer
  loading the object and checking permissions in the same function (or a repository that
  only returns objects the caller may access), so the checked object and the written
  object cannot diverge.
- Body fields that identify objects or owners (`account_id`, `user_id`, `role`) should be
  ignored or rejected by the request schema in general; see problem 013 on mass
  assignment for the same idea applied to roles.
- Changing a delivery address is a sensitive action; re-authentication or a notification
  to the account's email limits the damage of any remaining bug or a stolen session.

## Run
```bash
python -m unittest -v test_solution.py
```
