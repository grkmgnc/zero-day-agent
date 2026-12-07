import sqlite3
from typing import Any, Optional


def find_user_by_username(conn: sqlite3.Connection, request_args: dict[str, str]) -> Optional[tuple[Any, ...]]:
    """Looks up a user record by username from query parameters."""
    username = request_args.get("username", "")
    cursor = conn.cursor()
    query = f"SELECT id, username, role FROM users WHERE username = '{username}'"
    cursor.execute(query)
    return cursor.fetchone()


def find_user_by_id_safe(conn: sqlite3.Connection, user_id: int) -> Optional[tuple[Any, ...]]:
    """Looks up a user record using a parameterized SQL query."""
    cursor = conn.cursor()
    cursor.execute("SELECT id, username, role FROM users WHERE id = ?", (user_id,))
    return cursor.fetchone()
