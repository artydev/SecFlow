# Configuration d'exemple — le secret est lu depuis l'environnement, plus en clair.
import os

DB_PATH = "users.db"
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD")
DEBUG = True
