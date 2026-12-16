"""Sample vulnerable SQLite query module for OpenRemedy SAST benchmark."""

import sqlite3


def get_user_by_name(conn: sqlite3.Connection, username: str) -> tuple | None:
    cursor = conn.cursor()
    # Intentionally vulnerable to SQL injection (CWE-89) for benchmark testing
    query = f"SELECT id, username FROM users WHERE username = '{username}'"
    cursor.execute(query)
    return cursor.fetchone()
