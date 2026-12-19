def make_query(name):
    return "SELECT id FROM users WHERE name = ?", (name,)  # target

def lookup(conn, name):
    query, params = make_query(name)
    return conn.execute(query, params).fetchall()
