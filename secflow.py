#!/usr/bin/env python3
"""
secflow.py — lanceur de SecFlow (distribution de FlowPortal dédiée à la sécurité).

    python secflow.py                    ouvre le portail SecFlow
    python secflow.py run <workflow>     exécute un workflow en console (ex. workflows/scan_regles_seules.yaml)
    python secflow.py check              valide tous les workflows de SecFlow
    python secflow.py test-regles        teste chaque règle sur ses exemples (semgrep --test)
    python secflow.py noeuds             liste les types d'étape autorisés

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
    if "FLOWPORTAL_EXTRA_NODES" not in (fp / "nodes" / "__init__.py").read_text(encoding="utf-8"):
        sys.exit("FlowPortal n'a pas les points d'extension requis.\n"
                 "Appliquez patches/0001-flowportal-points-extension.patch (le script setup le fait).")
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
    env["FLOWPORTAL_EXTRA_NODES"] = os.pathsep.join(str((ROOT / p).resolve()) for p in cfg["noeuds_supplementaires"])
    if cfg["noeuds_autorises"]:
        env["FLOWPORTAL_ALLOWED_NODES"] = ",".join(cfg["noeuds_autorises"])
    # Semgrep / Opengrep : aucune connexion sortante (statistiques, vérification de version)
    env.setdefault("SEMGREP_SEND_METRICS", "off")
    env.setdefault("SEMGREP_ENABLE_VERSION_CHECK", "0")
    env.setdefault("PYTHONUTF8", "1")
    return env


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
            r = subprocess.run([scanner, "--test", "--metrics=off", "--config", str(regle), *map(str, exemples)],
                               env=env, capture_output=True, text=True, encoding="utf-8", errors="replace")
            ok = r.returncode == 0 and "All tests passed" in (r.stdout + r.stderr)
            print(f"  {'✓' if ok else '✗'}  {regle.relative_to(ROOT)}")
            if not ok:
                echecs.append(regle)
                print((r.stdout + r.stderr).strip())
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
        return subprocess.call([py, str(fp / "engine.py"), str(Path(argv[1]).resolve())], env=env, cwd=ROOT)
    if cmd == "check":
        files = argv[1:] or sorted(glob.glob(str(ROOT / "workflows" / "*.yaml")))
        return subprocess.call([py, str(fp / "engine.py"), "--check", *files], env=env, cwd=ROOT)
    if cmd == "noeuds":
        return subprocess.call([py, str(fp / "engine.py"), "--nodes"], env=env, cwd=ROOT)

    print(__doc__)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))