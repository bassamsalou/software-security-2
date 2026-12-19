import sqlite3


def rename_user(connection: sqlite3.Connection, old_name: str, new_name: str):
    query = "UPDATE users SET username = ? WHERE username = ?"
    return connection.execute(query, (new_name, old_name)).rowcount
