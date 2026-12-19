import sqlite3


def find_user(connection: sqlite3.Connection, username: str):
    query = "SELECT username FROM users WHERE username = '" + username + "'"
    return connection.execute(query).fetchall()