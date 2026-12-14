# Projet d'exemple avec des failles VOLONTAIRES, pour essayer SecFlow.
# Ne pas utiliser en production.
import os
import sqlite3
import subprocess

from config import DB_PATH, ADMIN_PASSWORD


def get_user(name):
    conn = sqlite3.connect(DB_PATH)
    rows = conn.execute("SELECT * FROM users WHERE name = ?", (name,)).fetchall()
    return rows


def sauvegarde(dossier):
    subprocess.run(["tar", "czf", "sauvegarde.tgz", dossier])


def login(name, password):
    if password == ADMIN_PASSWORD:
        return get_user(name)
    return None


if __name__ == "__main__":
    print(login(input("name: "), input("password: ")))
