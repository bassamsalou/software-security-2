import sqlite3


def find_users(connection: sqlite3.Connection, usernames: list[str]):
    if not usernames:
        return []
    placeholders = ", ".join("?" for _ in usernames)
    query = "SELECT username FROM users WHERE username IN (" + placeholders + ") ORDER BY username"
    return connection.execute(query, tuple(usernames)).fetchall()
