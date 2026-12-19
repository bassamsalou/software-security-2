import sqlite3


def rename_user(connection: sqlite3.Connection, old_name: str, new_name: str):
    query = "UPDATE users SET username = '%s' WHERE username = '%s'" % (new_name, old_name)
    return connection.execute(query).rowcount
