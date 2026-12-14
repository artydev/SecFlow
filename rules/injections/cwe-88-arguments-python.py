import subprocess


def vulnerable(dossier, url):
    # ruleid: secflow.python.cwe-88.injection-arguments
    subprocess.run(["tar", "czf", "sauvegarde.tgz", dossier])
    # ruleid: secflow.python.cwe-88.injection-arguments
    subprocess.check_call(["curl", "-o", "page.html", url])
    # ruleid: secflow.python.cwe-88.injection-arguments
    subprocess.run(["git", "clone", url], check=True)


def sur(dossier, url):
    # ok: secflow.python.cwe-88.injection-arguments
    subprocess.run(["tar", "czf", "sauvegarde.tgz", "--", dossier])
    # ok: secflow.python.cwe-88.injection-arguments
    subprocess.run(["git", "clone", "--", url], check=True)
    # ok: secflow.python.cwe-88.injection-arguments
    subprocess.run(["tar", "--version"])
    # ok: secflow.python.cwe-88.injection-arguments
    subprocess.run(["python", "outil.py", dossier])
