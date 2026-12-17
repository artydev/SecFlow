#!/usr/bin/env python3
"""
secflow.py — lanceur de SecFlow (distribution de FlowPortal dédiée à la sécurité).

    python secflow.py                    ouvre le portail SecFlow
    python secflow.py run <workflow> [--input cle=valeur ...]
                                         exécute un workflow en console (ex. workflows/scan_regles_seules.yaml)
    python secflow.py check              valide tous les workflows de SecFlow
    python secflow.py test-regles        teste chaque règle sur ses exemples (semgrep --test)
    python secflow.py noeuds             liste les types d'étape autorisés
    python secflow.py build              compile SecFlow avec Nuitka : un seul fichier build/SecFlow.exe

Le lanceur ne modifie pas FlowPortal : il lui passe trois variables d'environnement
(FLOWPORTAL_HOME, FLOWPORTAL_EXTRA_NODES, FLOWPORTAL_ALLOWED_NODES) définies dans secflow.yaml.
"""

import glob
import os
import shutil
import subprocess
import sys
from pathlib import Path

try:
    import yaml
except ImportError:
    sys.exit("PyYAML manquant : lancez d'abord le script setup (ou pip install -r requirements.txt).")

ROOT = Path(__file__).resolve().parent


def load_config() -> dict:
    cfg = yaml.safe_load((ROOT / "secflow.yaml").read_text(encoding="utf-8")) or {}
    cfg.setdefault("flowportal", "flowportal")
    cfg.setdefault("noeuds_supplementaires", ["nodes"])
    cfg.setdefault("noeuds_autorises", [])
    return cfg


def flowportal_dir(cfg: dict) -> Path:
    fp = (ROOT / cfg["flowportal"]).resolve()
    if not (fp / "engine.py").exists():
        sys.exit(f"FlowPortal introuvable dans {fp}.\nLancez scripts/setup.bat (Windows) ou scripts/setup.sh (Linux).")
    manquants = []
    for ligne in (ROOT / "patches" / "marqueurs.txt").read_text(encoding="utf-8").splitlines():
        if not ligne.strip() or ligne.startswith("#"):
            continue
        patch, fichier, marqueur = ligne.split("|", 2)
        if marqueur not in (fp / fichier).read_text(encoding="utf-8"):
            manquants.append(patch)
    if manquants:
        sys.exit("FlowPortal n'a pas les points d'extension requis : " + ", ".join(manquants) +
                 "\nLancez scripts/setup.bat (Windows) ou scripts/setup.sh (Linux), qui applique les patches.")
    return fp


def environment(cfg: dict) -> dict:
    env = dict(os.environ)
    # Les outils installés par pip (semgrep, opengrep…) vont dans le dossier Scripts de CE Python,
    # souvent absent du PATH sous Windows : on l'ajoute pour les étapes shell des workflows.
    import sysconfig
    scripts = []
    for scheme in (None, f"{os.name}_user"):
        try:
            p = sysconfig.get_path("scripts", scheme) if scheme else sysconfig.get_path("scripts")
        except KeyError:
            continue
        if p and Path(p).is_dir() and p not in scripts:
            scripts.append(p)
    env["PATH"] = os.pathsep.join(scripts + [env.get("PATH", "")])
    env["FLOWPORTAL_HOME"] = str(ROOT)
    env["FLOWPORTAL_NOM"] = str(cfg.get("nom", "SecFlow"))            # nom affiché par l'interface
    env["FLOWPORTAL_SOUS_TITRE"] = str(cfg.get("sous_titre", ""))
    env["FLOWPORTAL_EXTRA_NODES"] = os.pathsep.join(str((ROOT / p).resolve()) for p in cfg["noeuds_supplementaires"])
    if cfg["noeuds_autorises"]:
        env["FLOWPORTAL_ALLOWED_NODES"] = ",".join(cfg["noeuds_autorises"])
    # Semgrep / Opengrep : aucune connexion sortante (statistiques, vérification de version)
    env.setdefault("SEMGREP_SEND_METRICS", "off")
    env.setdefault("SEMGREP_ENABLE_VERSION_CHECK", "0")
    return env


# ── Compilation Nuitka ────────────────────────────────────────────────────────
# Modules de la bibliothèque standard disponibles pour les étapes `python` dans l'exe compilé :
# ceux de build_nuitka.bat de FlowPortal, plus ceux qu'utilisent les workflows et outils de SecFlow.
MODULES_STDLIB = [
    "runpy", "csv", "json", "datetime", "re", "math", "statistics", "collections", "itertools",
    "decimal", "fractions", "random", "textwrap", "argparse", "pathlib", "sqlite3", "hashlib",
    "zipfile", "string", "smtplib", "ssl",
    # SecFlow : outils/rapport_html.py, étapes copie et diff de scan_cwe.yaml
    "html", "webbrowser", "difflib", "shutil", "importlib.util",
]
PAQUETS_STDLIB = ["unittest", "email"]
MODULES_FLOWPORTAL = ["mcp_server", "ui_launcher", "audio_client", "mcp_client", "portal", "csagent_worker", "assist"]
# Dossiers embarqués dans SecFlow.exe et copiés à côté de lui au premier lancement (sans jamais écraser).
A_EMBARQUER = ["rules", "outils", "nodes", "exemples", "skills"]


def distribution(cfg: dict) -> dict:
    """Contenu de distribution.json, lu par FlowPortal au démarrage de l'exe (patch 0002)."""
    windows = os.name == "nt"
    if windows:
        scripts = ["%APPDATA%/Python/Python3*/Scripts", "%LOCALAPPDATA%/Programs/Python/Python3*/Scripts",
                   "C:/Python3*/Scripts"]
    else:
        scripts = ["$HOME/.local/bin"]
    return {
        "nom": cfg.get("nom", "SecFlow"),
        "sous_titre": cfg.get("sous_titre", ""),
        "copier": A_EMBARQUER,
        "env": {
            "SEMGREP_SEND_METRICS": "off",
            "SEMGREP_ENABLE_VERSION_CHECK": "0",
        },
        # Imposés : ni une variable d'environnement ni un fichier modifié ne peuvent les élargir.
        "env_verrouille": {
            "FLOWPORTAL_EXTRA_NODES": os.pathsep.join("{app}/" + d for d in cfg["noeuds_supplementaires"]),
            "FLOWPORTAL_ALLOWED_NODES": ",".join(cfg["noeuds_autorises"]),
        },
        # Analyseur : opengrep.exe dans outils/, sinon semgrep installé par pip.
        "path": ["{app}/outils", *scripts],
    }


def build(cfg: dict, fp: Path, options: list) -> int:
    import json
    py = sys.executable
    if subprocess.call([py, "-m", "nuitka", "--version"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) != 0:
        sys.exit(f"Nuitka n'est pas installé : {py} -m pip install nuitka")
    windows = os.name == "nt"
    exe = "SecFlow.exe" if windows else "SecFlow"
    sortie = ROOT / "build"
    travail = sortie / "nuitka"
    travail.mkdir(parents=True, exist_ok=True)
    dist_json = travail / "distribution.json"
    dist_json.write_text(json.dumps(distribution(cfg), ensure_ascii=False, indent=2), encoding="utf-8")

    cmd = [py, "-m", "nuitka", "--onefile", "--assume-yes-for-downloads", "--remove-output",
           f"--jobs={os.cpu_count() or 2}", "--lto=no",
           f"--output-dir={travail}", f"--output-filename={exe}",
           f"--include-data-dir={fp / 'ui'}=ui",
           f"--include-data-dir={ROOT / 'workflows'}=workflows",
           f"--include-data-dir={ROOT / 'library'}=library",
           f"--include-data-files={dist_json}=distribution.json",
           "--include-package=eel", "--include-package-data=eel", "--include-package=yaml", "--include-package=nodes"]
    # --include-raw-dir : copie telle quelle, fichiers .py compris (les règles, outils et nœuds en contiennent).
    cmd += [f"--include-raw-dir={ROOT / d}={d}" for d in A_EMBARQUER]
    if windows:
        # hide : pas de fenêtre de console au double-clic, mais lancé depuis une invite de commandes,
        # l'exe y écrit et l'invite attend la fin (SecFlow.exe --run, --check, --mcp).
        cmd.append("--windows-console-mode=hide")
        if (ROOT / "secflow.ico").is_file():
            cmd.append(f"--windows-icon-from-ico={ROOT / 'secflow.ico'}")
    for f in ("csflow.schema.json", "CSFLOW_LLM_GUIDE.md", "REFERENCE.md"):
        cmd.append(f"--include-data-files={fp / f}={f}")
    cmd += [f"--include-module={m}" for m in MODULES_FLOWPORTAL + MODULES_STDLIB]
    cmd += [f"--include-package={p}" for p in PAQUETS_STDLIB]
    cmd += options                          # options Nuitka supplémentaires, ex. --msvc=latest ou --mingw64
    cmd.append(str(fp / "app.py"))

    print("Compilation Nuitka (plusieurs minutes la première fois)…", flush=True)
    code = subprocess.call(cmd, cwd=fp)
    if code != 0:
        print("\nÉchec de la compilation Nuitka (voir les messages ci-dessus).")
        return code

    shutil.copy2(travail / exe, sortie / exe)
    print(f"\nSecFlow compilé : {sortie / exe}")
    print("  Un seul fichier à distribuer. Copiez-le dans un dossier vide et lancez-le : au premier lancement,")
    print("  il crée à côté de lui workflows, rules, outils, nodes, exemples, tmp et output.")
    print("  Python n'est pas nécessaire sur le poste ; l'analyseur l'est : opengrep.exe dans outils,")
    print("  ou semgrep installé par pip.")
    return 0


def main(argv: list) -> int:
    cfg = load_config()
    cmd = argv[0] if argv else "portal"

    if cmd == "test-regles":
        env = environment(cfg)
        scanner = next(filter(None, (shutil.which(n, path=env["PATH"])
                                     for n in (cfg.get("analyseur", "semgrep"), "semgrep", "opengrep"))), None)
        if not scanner:
            sys.exit(f"Ni semgrep ni opengrep n'est installé : {sys.executable} -m pip install semgrep")
        if os.name != "nt":
            return subprocess.call([scanner, "--test", "--metrics=off", str(ROOT / "rules")], env=env)
        # Sous Windows, `semgrep --test` lance un processus par règle en parallèle ; ils se disputent
        # ~/.semgrep/settings.yml, que Windows verrouille (PermissionError). On teste donc une règle à la fois.
        echecs = []
        regles = sorted((ROOT / "rules").rglob("*.yaml"))
        for regle in regles:
            exemples = [p for p in regle.parent.glob(regle.stem + ".*") if p.suffix not in (".yaml", ".yml")]
            if not exemples:
                print(f"  ?  {regle.relative_to(ROOT)} : aucun fichier d'exemples")
                continue
            # semgrep --test n'accepte qu'un fichier cible : un appel par fichier d'exemples
            # (une règle peut en avoir plusieurs, ex. un .config et un .json).
            sorties, ok = [], True
            for exemple in sorted(exemples):
                r = subprocess.run([scanner, "--test", "--metrics=off", "--config", str(regle), str(exemple)],
                                   env=env, capture_output=True, text=True, encoding="utf-8", errors="replace")
                if not (r.returncode == 0 and "All tests passed" in (r.stdout + r.stderr)):
                    ok = False
                    sorties.append(f"[{exemple.name}]\n" + (r.stdout + r.stderr).strip())
            print(f"  {'✓' if ok else '✗'}  {regle.relative_to(ROOT)}")
            if not ok:
                echecs.append(regle)
                print("\n".join(sorties))
        print(f"\n{len(regles) - len(echecs)}/{len(regles)} fichiers de règles OK")
        return 1 if echecs else 0

    fp = flowportal_dir(cfg)
    env = environment(cfg)
    py = sys.executable

    if cmd == "portal":
        return subprocess.call([py, str(fp / "app.py"), *argv[1:]], env=env)
    if cmd == "run":
        if len(argv) < 2:
            sys.exit("Usage : python secflow.py run workflows/<fichier>.yaml")
        analyseur = cfg.get("analyseur", "semgrep")
        if analyseur in Path(argv[1]).read_text(encoding="utf-8") and not shutil.which(analyseur, path=env["PATH"]):
            sys.exit(f"{analyseur} est introuvable. Installez-le avec :\n  {py} -m pip install {analyseur}")
        # Même code que SecFlow.exe --run : entrées (--input cle=valeur), code retour, étapes humaines.
        return subprocess.call([py, str(fp / "app.py"), "--run", str(Path(argv[1]).resolve()), *argv[2:]], env=env)
    if cmd == "check":
        files = argv[1:] or sorted(glob.glob(str(ROOT / "workflows" / "*.yaml")))
        return subprocess.call([py, str(fp / "engine.py"), "--check", *files], env=env, cwd=ROOT)
    if cmd == "noeuds":
        return subprocess.call([py, str(fp / "engine.py"), "--nodes"], env=env, cwd=ROOT)
    if cmd == "build":
        return build(cfg, fp, argv[1:])

    print(__doc__)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
