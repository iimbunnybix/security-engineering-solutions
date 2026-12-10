"""Second-order SQL injection: a value stored safely is unsafe when reused.

Signup inserted the company name with a parameterized query, so the
injection payload in it was stored as plain text and the code looked safe.
Later, the "my team" page read that company name back from the database and
pasted it into a new SQL string, on the assumption that data from our own
database is trusted. The stored payload then ran as SQL and returned every
customer's users and API keys. The fix parameterizes the second query too,
and runs all SQL through a helper that refuses queries with inline string
literals, so string-built SQL fails in tests instead of in production.
"""
from __future__ import annotations

import sqlite3

SCHEMA = """
CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    company TEXT NOT NULL
);
CREATE TABLE api_keys (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    secret TEXT NOT NULL
);
"""


class UnsafeQuery(Exception):
    """A query was built with inline literals instead of parameters."""


def connect() -> sqlite3.Connection:
    """In-memory database with the schema loaded."""
    connection = sqlite3.connect(":memory:")
    connection.executescript(SCHEMA)
    return connection


def register_user(connection: sqlite3.Connection, email: str, company: str) -> int:
    """Signup: parameterized, so the company name is stored as plain text.

    This step was never the bug; it is why the bug was hard to see.
    """
    cursor = connection.execute(
        "INSERT INTO users (email, company) VALUES (?, ?)", (email, company))
    return cursor.lastrowid


def add_api_key(connection: sqlite3.Connection, user_id: int, secret: str) -> None:
    connection.execute(
        "INSERT INTO api_keys (user_id, secret) VALUES (?, ?)", (user_id, secret))


def company_of(connection: sqlite3.Connection, user_id: int) -> str:
    """Look up the signed-in user's company (parameterized)."""
    row = connection.execute("SELECT company FROM users WHERE id = ?", (user_id,)).fetchone()
    if row is None:
        raise LookupError(f"no user {user_id}")
    return row[0]


# --------------------------------------------------------------------------
# ORIGINAL: the value read back from the database is pasted into SQL
# --------------------------------------------------------------------------

def naive_team_members(connection: sqlite3.Connection, user_id: int) -> list[str]:
    """The "my team" page: emails of everyone in the same company."""
    company = company_of(connection, user_id)
    # "It came from our own database, so it is safe" - it is not: it came
    # from a user, it was just stored first.
    sql = f"SELECT email FROM users WHERE company = '{company}' ORDER BY email"
    return [row[0] for row in connection.execute(sql).fetchall()]


# --------------------------------------------------------------------------
# FIX: parameters everywhere, enforced by one query helper
# --------------------------------------------------------------------------

def run_query(connection: sqlite3.Connection, sql: str, params: tuple) -> list[tuple]:
    """Run a query whose values are all passed as parameters.

    A quote character in the SQL text means a value was pasted in. This
    rejects it even when the value looks harmless today, because the next
    value through the same code may not be.
    """
    if "'" in sql or '"' in sql:
        raise UnsafeQuery("inline literal in SQL; pass values as parameters")
    return connection.execute(sql, params).fetchall()


def team_members(connection: sqlite3.Connection, user_id: int) -> list[str]:
    """Fixed "my team" page: the company name is a bound parameter."""
    company = company_of(connection, user_id)
    rows = run_query(connection,
                     "SELECT email FROM users WHERE company = ? ORDER BY email",
                     (company,))
    return [row[0] for row in rows]
