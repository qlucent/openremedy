"""Regression test verifying both normal lookup and SQL injection protection."""

import sqlite3

from app import get_user_by_name


def main() -> None:
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users (id INT, username TEXT)")
    conn.execute("INSERT INTO users VALUES (1, 'alice')")
    assert get_user_by_name(conn, "alice") == (1, "alice")
    assert get_user_by_name(conn, "' OR '1'='1") is None
    print("SQLi regression test passed!")


if __name__ == "__main__":
    main()
