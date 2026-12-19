import sqlite3


def build_lookup(username: str):
    return "SELECT username FROM users WHERE username = ?", (username,)


def find_user(connection: sqlite3.Connection, username: str):
    query, parameters = build_lookup(username)
    return connection.execute(query, parameters).fetchall()
