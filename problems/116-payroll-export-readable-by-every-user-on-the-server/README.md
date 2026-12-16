# 116 · A web developer's account had a copy of every salary, although the payroll file was set to owner-only

## Problem
A nightly job exports salaries to `payroll.csv` on a server that several teams share.
The file had the correct permissions, `600`: only the payroll account can read it. Even
so, the salaries of the whole company turned up in a web developer's home folder.

His account had been taken over. The attacker ran a small script that waited for new
files in the export folder and opened them at once. The export takes a few minutes, and
in that time the file was readable by **every user on the server**.

## Root cause
The job created the file first and protected it afterwards:

1. `open(path, "w")` creates the file with the default permissions. With the usual umask
   `022` that is `644`: everybody can read it.
2. The job writes the salaries.
3. `os.chmod(path, 0o600)` restricts it.

Between steps 1 and 3 the file is open to all. Step 3 does not end the problem, because
**permissions are checked only when a file is opened**. Somebody who opened it earlier
can keep reading, which one of the tests shows.

Whoever checked the result saw `600` and found nothing wrong.

## Solution
- `open_private_file` passes the permissions to `os.open`, so the file is **created** as
  `600`. There is no moment at which others can open it. A umask can only remove
  permissions, never add them, so this holds on every server.
- `O_EXCL` refuses a file that already exists, because an old file would keep its old
  permissions.
- If the export fails halfway, the unfinished file is removed.
- `find_exposed_files` lists files that other users can access, to find older exports.

## Trade-offs
- The root account can still read the file. If that matters, encrypt the export.
- The export now fails if the file exists. Put the date in the name, or write to a new
  private file and then replace the old one with `os.replace`.
- Protect the folder as well (`700`). Then a mistake in one file does not matter, and
  nobody can see the file names.
- Copies lose this protection. Backups, uploads and `cp` create new files with their own
  permissions.
- These permissions are for Linux and macOS. Windows uses access control lists, and the
  mode given to `os.open` has almost no effect there.
- For temporary files, `tempfile.mkstemp` already creates files as `600`.

## Run
```bash
python -m unittest -v test_solution.py
```
