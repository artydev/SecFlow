import sqlite3

conn = sqlite3.connect("users.db")


def vulnerable(nom):
    # ruleid: secflow.python.cwe-89.sql-construite
    conn.execute("SELECT * FROM users WHERE name = '" + nom + "'")
    # ruleid: secflow.python.cwe-89.sql-construite
    conn.execute(f"SELECT * FROM users WHERE name = '{nom}'")
    # ruleid: secflow.python.cwe-89.sql-construite
    conn.execute("SELECT * FROM users WHERE name = '%s'" % nom)
    # ruleid: secflow.python.cwe-89.sql-construite
    conn.execute("SELECT * FROM users WHERE name = '{}'".format(nom))


def sur(nom):
    # ok: secflow.python.cwe-89.sql-construite
    conn.execute("SELECT * FROM users WHERE name = ?", (nom,))
    # ok: secflow.python.cwe-89.sql-construite
    conn.execute("SELECT COUNT(*) FROM users")
