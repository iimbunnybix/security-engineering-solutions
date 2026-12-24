"""Second-order SQL injection: a safely stored display name broke a later query.

The signup endpoint stored each user's display name with a parameterized INSERT,
so a name like ``x' OR '1'='1`` was saved as plain text and nothing went wrong.
Weeks later the nightly "your weekly orders" report job read that name back and
pasted it into a SQL string with an f-string. The quote in the name ended the
string literal and the ``OR '1'='1'`` condition matched every order of every
company, which was then emailed to the attacker.

The fix treats values read from our own database as untrusted too: the report
query uses bound parameters, and it filters by the user's id (a key the user
cannot choose) instead of by a free-text name.
"""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass

SCHEMA = """
CREATE TABLE users (
    user_id      INTEGER PRIMARY KEY,
    tenant_id    TEXT NOT NULL,
    display_name TEXT NOT NULL
);
CREATE TABLE orders (
    order_id      INTEGER PRIMARY KEY,
    tenant_id     TEXT NOT NULL,
    customer_name TEXT NOT NULL,
    user_id       INTEGER NOT NULL,
    amount_cents  INTEGER NOT NULL
);
"""


@dataclass(frozen=True)
class OrderRow:
    order_id: int
    tenant_id: str
    amount_cents: int


def create_database() -> sqlite3.Connection:
    """An in-memory database with the users and orders tables."""
    connection = sqlite3.connect(":memory:")
    connection.executescript(SCHEMA)
    return connection


def register_user(connection: sqlite3.Connection, tenant_id: str, display_name: str) -> int:
    """Signup: stores the name with bound parameters, so storing it is safe."""
    cursor = connection.execute(
        "INSERT INTO users (tenant_id, display_name) VALUES (?, ?)",
        (tenant_id, display_name),
    )
    return int(cursor.lastrowid)


def add_order(connection: sqlite3.Connection, user_id: int, amount_cents: int) -> int:
    """Checkout: copies the user's tenant and current name onto the order."""
    tenant_id, display_name = load_user(connection, user_id)
    cursor = connection.execute(
        "INSERT INTO orders (tenant_id, customer_name, user_id, amount_cents)"
        " VALUES (?, ?, ?, ?)",
        (tenant_id, display_name, user_id, amount_cents),
    )
    return int(cursor.lastrowid)


def load_user(connection: sqlite3.Connection, user_id: int) -> tuple[str, str]:
    """Return (tenant_id, display_name) for a user."""
    row = connection.execute(
        "SELECT tenant_id, display_name FROM users WHERE user_id = ?", (user_id,)
    ).fetchone()
    if row is None:
        raise KeyError(f"unknown user {user_id}")
    return row[0], row[1]


def naive_weekly_report(connection: sqlite3.Connection, user_id: int) -> list[OrderRow]:
    """Original report job: trusts the stored name and formats it into the SQL text."""
    tenant_id, display_name = load_user(connection, user_id)
    # The name came from our own table, so the author assumed it was "clean".
    query = (
        "SELECT order_id, tenant_id, amount_cents FROM orders"
        f" WHERE tenant_id = '{tenant_id}' AND customer_name = '{display_name}'"
        " ORDER BY order_id"
    )
    return [OrderRow(*row) for row in connection.execute(query).fetchall()]


def weekly_report(connection: sqlite3.Connection, user_id: int) -> list[OrderRow]:
    """Fixed report job: bound parameters, and filter by ids the user cannot choose.

    Data read back from the database is still user input. Binding it as a
    parameter means the driver sends it as a value, never as SQL syntax.
    Filtering by user_id also stops two users who share a name from seeing
    each other's orders.
    """
    tenant_id, _display_name = load_user(connection, user_id)
    rows = connection.execute(
        "SELECT order_id, tenant_id, amount_cents FROM orders"
        " WHERE tenant_id = ? AND user_id = ? ORDER BY order_id",
        (tenant_id, user_id),
    ).fetchall()
    return [OrderRow(*row) for row in rows]
