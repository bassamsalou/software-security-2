def lookup(conn, name):
    return conn.execute(f"SELECT id FROM users WHERE name = '{name}'").fetchall()  # target
