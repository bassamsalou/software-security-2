def make_query(name):
    return "SELECT id FROM users WHERE name = '" + name + "'"  # target

def lookup(conn, name):
    return conn.execute(make_query(name)).fetchall()
