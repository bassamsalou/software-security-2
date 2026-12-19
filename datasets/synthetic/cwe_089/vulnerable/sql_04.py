import sqlite3


def find_users(connection: sqlite3.Connection, usernames: list[str]):
    if not usernames:
        return []
    quoted_names = ", ".join("'" + name + "'" for name in usernames)
    query = "SELECT username FROM users WHERE username IN (" + quoted_names + ") ORDER BY username"
    return connection.execute(query).fetchall()
