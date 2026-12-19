def lookup(conn, name):
    return conn.cursor().execute("SELECT id FROM users WHERE name = ?", (name,)).fetchall()  # target
