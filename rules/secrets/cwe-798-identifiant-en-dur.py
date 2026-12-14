import os

# ruleid: secflow.python.cwe-798.identifiant-en-dur
ADMIN_PASSWORD = "admin123"
# ruleid: secflow.python.cwe-798.identifiant-en-dur
api_key = "sk-0123456789"
# ruleid: secflow.python.cwe-798.identifiant-en-dur
mot_de_passe_bdd = "secret"

# ok: secflow.python.cwe-798.identifiant-en-dur
ADMIN_PASSWORD_ENV = os.environ["ADMIN_PASSWORD"]
# ok: secflow.python.cwe-798.identifiant-en-dur
password = ""
# ok: secflow.python.cwe-798.identifiant-en-dur
DB_PATH = "users.db"
