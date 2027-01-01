# 148 · Anyone could create an admin account on freshly deployed instances because the first-run setup endpoint never closed

## Problem
A self-hosted project-management app ships with a `/setup` page: on a new
install it asks for a username and creates the first admin. Customers deploy
it on cloud VMs with a public IP and often leave the setup step "for later".
Internet-wide scanners look for exactly these pages, and several customers
found admin accounts they had never created: on new instances that the
scanners reached before the owner, and on old ones too, because `/setup`
kept working after the first admin existed. An attacker-created admin can
read every project and add users at will.

In the tests the original endpoint lets `scanner-bot` become an admin on a
fresh install and lets `attacker` become a second admin after the owner has
already finished setup.

## Root cause
`/setup` trusted *whoever reached it first*, and it had no end state:
- no proof that the caller is the person who installed the instance;
- no check that setup already happened, so it stayed open forever;
- no atomic claim, so even a "has an admin?" check followed by a separate
  create would let two racing requests both pass.

## Solution
`SetupGate`:
1. At install time, if no admin exists, it generates a **one-time setup
   token** (`secrets.token_urlsafe(32)`, 43 characters, 256 bits) and prints
   it only to the operator's console / server log. Whoever can read the
   console owns the machine; a scanner on the internet cannot.
2. `create_first_admin` compares the presented token with
   `hmac.compare_digest`, so response timing does not leak it.
3. Check-and-create runs under **one lock**: with 8 threads racing the same
   valid token, exactly 1 admin is created and the others get `SetupClosed`.
4. After success the token is forgotten and the endpoint is **closed
   permanently**. An instance that already has an admin (for example after
   an upgrade) starts closed and never prints a token.

## Trade-offs
- The operator needs console or log access to finish setup. Images for
  one-click marketplaces can instead take the token (or the admin password)
  from cloud-init user data, which is what many vendors do.
- The in-process lock protects one process. With several app replicas the
  claim must be atomic in the database, e.g. a unique "setup_completed" row
  inserted in the same transaction as the admin user.
- A wrong token leaves setup open so the real operator is not locked out;
  with 256 bits, guessing is hopeless, but failed attempts should still be
  logged as an early sign of scanning.
- Alternative: no web setup at all, and a CLI command (`app create-admin`)
  run on the server. Simpler and safer, less friendly.

## Run
```bash
python -m unittest -v test_solution.py
```
