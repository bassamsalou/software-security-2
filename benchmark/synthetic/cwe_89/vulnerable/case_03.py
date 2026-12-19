def lookup(conn, name):
    query = "SELECT id FROM users WHERE name = '%s'" % name  # target
    return conn.execute(query).fetchall()
