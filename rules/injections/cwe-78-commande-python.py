import os
import subprocess


def vulnerable(dossier):
    # ruleid: secflow.python.cwe-78.commande-shell
    os.system("ls " + dossier)
    # ruleid: secflow.python.cwe-78.commande-shell
    os.popen(f"du -sh {dossier}")
    # ruleid: secflow.python.cwe-78.commande-shell
    subprocess.run("tar czf sauvegarde.tgz " + dossier, shell=True)
    commande = "rm -rf " + dossier
    # ruleid: secflow.python.cwe-78.commande-shell
    subprocess.call(commande, shell=True)


def sur(dossier):
    # ok: secflow.python.cwe-78.commande-shell
    subprocess.run(["ls", dossier])
    # ok: secflow.python.cwe-78.commande-shell
    os.system("uptime")
    # ok: secflow.python.cwe-78.commande-shell
    subprocess.run("df -h", shell=True)
