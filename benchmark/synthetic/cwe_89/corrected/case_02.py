def lookup(conn, name):
    query = "SELECT id FROM users WHERE name = ?"
    return conn.execute(query, (name,)).fetchall()  # target
