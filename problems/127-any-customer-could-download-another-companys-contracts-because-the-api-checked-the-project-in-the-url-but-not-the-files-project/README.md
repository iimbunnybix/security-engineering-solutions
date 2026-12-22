# 127 · Any customer could download another company's contracts because the API checked the project in the URL but not the file's project

## Problem
A B2B document-sharing product organises files into projects. Its API serves files at
`GET /projects/{project_id}/files/{file_id}` and deletes them with the same path and `DELETE`.
File ids are sequential integers.

A security researcher on a free trial reported that she could read any customer's files.
She created her own project, then requested `/projects/<her project>/files/1`,
`/projects/<her project>/files/2`, and so on. Every request returned a file, most of them from
other companies: contracts, invoices, HR documents. The same trick worked for `DELETE`. The
endpoint had passed a penetration test a year earlier, because the tester had only tried other
customers' project ids, which correctly returned 403.

## Root cause
The handler did two separate things:

1. checked that the caller is a member of `project_id` from the URL, and
2. loaded the file by `file_id` alone.

Nothing connected them. The authorisation check was about the project in the URL, but the data
returned was about whatever project the file really belonged to. The URL looks hierarchical,
yet the code treated the two ids as independent, so a caller could pair *her own* project with
*anyone's* file id. This is a variant of an insecure direct object reference (IDOR) that
passes a naive "is the user allowed in this project?" test.

## Solution
- `get_file_in_project` is the only way handlers load a file: by `file_id` **and** `project_id`
  together (in SQL, `WHERE id = ? AND project_id = ?`). A file of another project is not found.
- Both `download` and `delete` use it, after the membership check.
- A file in another project raises the **same `NotFound`** as a missing one, so the API does not
  confirm which ids exist elsewhere.

## Trade-offs
- The scoped lookup has to be used everywhere: every nested route, export, thumbnail and
  search result. Putting it in the data-access layer (a repository that requires the parent
  id, or row-level security in PostgreSQL keyed on the tenant) is safer than relying on every
  handler.
- Random, non-sequential ids (UUIDs) make guessing harder but are not access control: ids leak
  through shared links, logs and browser history.
- Returning 404 rather than 403 hides existence but makes debugging permission problems harder
  for legitimate users; log the real reason on the server.
- Tests should include the "own parent, foreign child" pair explicitly; checking only "foreign
  parent" (the year-old penetration test) misses this bug.

## Run
```bash
python -m unittest -v test_solution.py
```
