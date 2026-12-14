# 111 · Read-only API key deleted customer records by wrapping the call in the batch endpoint

## Problem
A B2B CRM exposes a REST API to about 2,000 integrations. Each API key has
scopes: the analytics vendor's dashboard key holds only `customers:read`.
To save round trips, the API also offers `POST /batch`, which takes a list of
operations (`{"method": "DELETE", "path": "/customers/c-1"}`, ...) and runs
them in one request.

A customer opened a ticket because 300 of their customer records had
vanished. The access log showed a single `POST /batch` from the analytics
vendor's key — a key that gets `403` for every direct `DELETE`. The vendor's
key had leaked from a public CI log, and someone found that the batch
endpoint did not care about scopes.

## Root cause
Authorization lived in the request entry point: look up the route, check
the key's scope, call the handler. The batch endpoint was registered with
"any valid key" and then, for each inner operation, looked up the handler
and **called it directly** (`naive_handle` in `solution.py`). The scope
check was never on that path. The same pattern appears in GraphQL resolvers,
bulk/"multi" endpoints, RPC routers and internal "replay" tools: any second
way to reach a handler that does not go through the checking code.

## Solution
- **One choke point.** `dispatch` is the only function that calls a
  handler, and it always looks up the route and checks the scope first.
  Single requests and batch operations both go through it, so they cannot
  drift apart.
- **Per-operation results.** A forbidden operation gets its own `403` in the
  results; permitted operations in the same batch still run, exactly as if
  they had been sent one by one.
- **Limits.** Nested batches are refused (they would multiply the size cap),
  and a batch over `MAX_BATCH_OPERATIONS` (20) is rejected before any
  operation runs.

The tests show the read-only key getting `403` on a direct delete but
deleting two of three customers through `naive_handle`'s batch, and the
fixed `handle` refusing the same batch while still running its permitted
`GET`.

## Trade-offs
- Partial success means callers must check every result. If operations must
  succeed or fail together, check all operations' scopes first and reject the
  whole batch, then run them in one transaction.
- Putting the check inside each handler (or a decorator on it) is another way
  to make it impossible to skip, at the cost of repeating it on every handler.
  Either way, a test that walks every route and asserts it has a scope catches
  new routes that forgot one (see 073).
- Rate limits and audit logs must also count each inner operation, or the
  batch endpoint becomes a way around them too.

## Run
```bash
python -m unittest -v test_solution.py
```
