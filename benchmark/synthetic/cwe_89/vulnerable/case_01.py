def lookup(conn, name):
    return conn.execute("SELECT id FROM users WHERE name = '" + name + "'").fetchall()  # target
