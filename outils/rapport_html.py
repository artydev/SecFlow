"""SecFlow — page HTML du résultat d'une analyse, ouverte dans le navigateur.

Utilisé par les workflows (étape `python` avec `script: outils/rapport_html.py`). Tout le contenu
est échappé. Avec --apres, la page compare avant et après correction et signale les résultats
NOUVEAUX : ceux qu'une correction a introduits.

    python outils/rapport_html.py --depot exemples/mon-projet --avant tmp/scan/resultats.sarif
                                  --sortie output/<lancement>/rapport.html [--apres …] [--diff …]
                                  [--tri …] [--mode …] [--date …] [--pas-ouvrir | --ouvrir oui|non]
"""

import argparse
import html
import json
import os
import pathlib
import re
import sys
import webbrowser
from collections import defaultdict

e = html.escape

CSS = """
body { font-family: system-ui, sans-serif; margin: 2rem auto; max-width: 1100px; padding: 0 1rem; color: #1f2328; }
h1 { font-size: 1.6rem; margin-bottom: .2rem; }
.meta { color: #59636e; margin-top: 0; }
h2 { font-size: 1.3rem; margin-top: 2.5rem; border-bottom: 1px solid #d1d9e0; padding-bottom: .3rem; }
h3 { font-size: 1.05rem; margin-top: 1.6rem; }
h3 a { color: inherit; }
.n { background: #cf222e; color: #fff; border-radius: 1rem; padding: .05rem .6rem; font-size: .85rem; }
.chiffres { display: flex; gap: 1rem; margin: 1.5rem 0; flex-wrap: wrap; }
.chiffre { background: #f6f8fa; border: 1px solid #d1d9e0; border-radius: .5rem; padding: .8rem 1.2rem; min-width: 9rem; }
.chiffre b { display: block; font-size: 1.8rem; }
.chiffre.alerte { background: #ffebe9; border-color: #ff8182; }
.chiffre.ok { background: #dafbe1; border-color: #aceebb; }
table { border-collapse: collapse; width: 100%; font-size: .92rem; }
th, td { text-align: left; vertical-align: top; padding: .45rem .6rem; border-bottom: 1px solid #d1d9e0; }
th { background: #f6f8fa; }
td:first-child { white-space: nowrap; }
tr.nouveau td { background: #fff8c5; }
.badge { background: #bf8700; color: #fff; border-radius: .3rem; padding: 0 .35rem; font-size: .75rem; margin-left: .4rem; }
code { font-size: .85rem; }
.vide { background: #dafbe1; border: 1px solid #aceebb; border-radius: .5rem; padding: 1rem; }
.note { background: #fff8c5; border: 1px solid #d4a72c; border-radius: .5rem; padding: 1rem; }
pre { background: #f6f8fa; border: 1px solid #d1d9e0; border-radius: .5rem; padding: 1rem; overflow-x: auto;
      font-size: .85rem; white-space: pre-wrap; }
pre.diff { white-space: pre; }
.add { background: #dafbe1; display: block; }
.del { background: #ffebe9; display: block; }
.hunk { color: #8250df; display: block; }
.fich { font-weight: bold; display: block; }
details summary { cursor: pointer; font-weight: 600; margin-top: 1rem; }
"""


def _cwes(valeurs) -> list:
    return sorted({"CWE-" + m for v in valeurs or [] for m in re.findall(r"CWE-(\d+)", str(v))},
                  key=lambda c: int(c[4:]))


def lire_sarif(chemin) -> tuple:
    """Retourne (résultats, nombre de règles). Résultat : dict cwe, uri, ligne, regle, message, cle."""
    p = pathlib.Path(chemin)
    if not chemin or not p.is_file():
        return None, 0
    sarif = json.loads(p.read_text(encoding="utf-8"))
    resultats, nb_regles = [], 0
    for run in sarif.get("runs", []):
        regles_run = run.get("tool", {}).get("driver", {}).get("rules") or []
        nb_regles += len(regles_run)
        regles = {r.get("id"): _cwes((r.get("properties") or {}).get("tags")) for r in regles_run}
        for res in run.get("results", []):
            loc = (res.get("locations") or [{}])[0].get("physicalLocation", {})
            uri = loc.get("artifactLocation", {}).get("uri", "?")
            regle = res.get("ruleId") or "?"
            for cwe in _cwes((res.get("properties") or {}).get("tags")) or regles.get(regle) or ["CWE ?"]:
                resultats.append({
                    "cwe": cwe, "uri": uri, "ligne": loc.get("region", {}).get("startLine", "?"),
                    "regle": regle, "court": regle.split(".")[-1],
                    "message": " ".join((res.get("message") or {}).get("text", "").split()),
                    "cle": (regle, uri),    # sans la ligne : une correction déplace les lignes
                })
    return resultats, nb_regles


def _lien(uri: str) -> str:
    fichier = pathlib.Path(uri.replace("%20", " ")).resolve()
    return fichier.as_uri() if fichier.exists() else ""


def table_par_cwe(resultats: list, nouveaux: set = frozenset()) -> str:
    groupes = defaultdict(list)
    for r in resultats:
        groupes[r["cwe"]].append(r)
    blocs = []
    for cwe in sorted(groupes, key=lambda c: int(c[4:]) if c[4:].isdigit() else 99999):
        num = cwe[4:]
        titre = (f'<a href="https://cwe.mitre.org/data/definitions/{num}.html">{e(cwe)}</a>'
                 if num.isdigit() else e(cwe))
        lignes = []
        for r in sorted(groupes[cwe], key=lambda r: (r["uri"], str(r["ligne"]))):
            lien = _lien(r["uri"])
            emplacement = (f'<a href="{e(lien)}">{e(r["uri"])}</a>' if lien else e(r["uri"])) + f':{e(str(r["ligne"]))}'
            nouveau = r["cle"] in nouveaux
            badge = '<span class="badge">nouveau</span>' if nouveau else ""
            lignes.append(f'<tr{" class=nouveau" if nouveau else ""}><td>{emplacement}{badge}</td>'
                          f'<td><code>{e(r["court"])}</code></td><td>{e(r["message"])}</td></tr>')
        blocs.append(f'<h3>{titre} <span class="n">{len(groupes[cwe])}</span></h3>'
                     '<table><tr><th>Emplacement</th><th>Règle</th><th>Problème et correction</th></tr>'
                     + "".join(lignes) + "</table>")
    return "".join(blocs)


def diff_html(texte: str) -> str:
    out = []
    for ligne in texte.splitlines():
        if ligne.startswith(("+++", "---")):
            cls = "fich"
        elif ligne.startswith("+"):
            cls = "add"
        elif ligne.startswith("-"):
            cls = "del"
        elif ligne.startswith("@@"):
            cls = "hunk"
        else:
            out.append(e(ligne) + "\n")
            continue
        out.append(f'<span class="{cls}">{e(ligne)}</span>')
    return '<pre class="diff">' + "".join(out) + "</pre>"


def construire(a) -> str:
    avant, nb_regles = lire_sarif(a.avant)
    apres, _ = lire_sarif(a.apres) if a.apres else (None, 0)
    avant = avant or []
    parties = []

    if apres is None:
        parties.append(f'<div class="chiffres"><div class="chiffre{" alerte" if avant else " ok"}">'
                       f'<b>{len(avant)}</b>résultat(s)</div>'
                       f'<div class="chiffre"><b>{len({r["cwe"] for r in avant})}</b>type(s) de faille</div></div>')
        if avant:
            parties.append(table_par_cwe(avant))
        else:
            parties.append(f'<p class="vide">Aucune règle ne s\'est déclenchée. {nb_regles} règle(s) appliquée(s) à '
                           f'<code>{e(a.depot)}</code>. Vérifiez que ce dossier contient bien du code dans un langage '
                           'couvert par les règles (C, C#, Python).</p>')
    else:
        cles_avant = {r["cle"] for r in avant}
        nouveaux = {r["cle"] for r in apres if r["cle"] not in cles_avant}
        nb_nouveaux = sum(1 for r in apres if r["cle"] in nouveaux)
        parties.append(
            '<div class="chiffres">'
            f'<div class="chiffre"><b>{len(avant)}</b>avant correction</div>'
            f'<div class="chiffre{" alerte" if apres else " ok"}"><b>{len(apres)}</b>après correction</div>'
            f'<div class="chiffre{" alerte" if nb_nouveaux else " ok"}"><b>{nb_nouveaux}</b>introduit(s) par la correction</div>'
            '</div>')
        if nb_nouveaux:
            parties.append('<p class="note">Des résultats marqués <span class="badge">nouveau</span> n\'existaient pas avant '
                           'la correction : la correction a créé ces failles. Ne gardez pas le diff tel quel.</p>')
        parties.append("<h2>Après correction</h2>")
        parties.append(table_par_cwe(apres, nouveaux) if apres
                       else '<p class="vide">Plus aucune règle ne se déclenche sur la copie corrigée.</p>')
        parties.append(f"<details><summary>Avant correction ({len(avant)})</summary>{table_par_cwe(avant)}</details>")

    tri = pathlib.Path(a.tri) if a.tri else None
    if tri and tri.is_file() and tri.read_text(encoding="utf-8").strip():
        parties.append("<h2>Tri par CSAgent</h2><pre>" + e(tri.read_text(encoding="utf-8")) + "</pre>")

    diff = pathlib.Path(a.diff) if a.diff else None
    if diff and diff.is_file():
        texte = diff.read_text(encoding="utf-8")
        parties.append("<h2>Corrections (diff)</h2>")
        parties.append(diff_html(texte) if texte.strip() else '<p class="vide">Aucune modification.</p>')
        parties.append(f'<p class="meta">Fichier : <code>{e(str(diff))}</code> — à appliquer à l\'original après relecture, '
                       'depuis le dossier analysé : <code>git apply &lt;chemin du diff&gt;</code></p>')

    meta = " · ".join(filter(None, [a.date, a.mode]))
    return ('<!DOCTYPE html>\n<html lang="fr"><head><meta charset="utf-8">'
            f"<title>Analyse CWE de {e(a.depot)}</title><style>{CSS}</style></head><body>"
            f"<h1>Analyse CWE de {e(a.depot)}</h1><p class=\"meta\">{e(meta)}</p>"
            + "".join(parties) + "</body></html>")


def ouvrir(chemin: pathlib.Path) -> None:
    try:
        if sys.platform.startswith("win"):
            os.startfile(str(chemin))
        elif not webbrowser.open(chemin.as_uri()):
            print("Aucun navigateur lancé ; ouvrez : " + chemin.as_uri())
    except Exception as exc:
        print("Ouverture impossible (" + str(exc) + ") ; ouvrez : " + chemin.as_uri())


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--depot", required=True)
    p.add_argument("--avant", required=True, help="SARIF de l'analyse (avant correction)")
    p.add_argument("--apres", help="SARIF de la nouvelle analyse, après correction")
    p.add_argument("--diff", help="fichier diff des corrections")
    p.add_argument("--tri", help="texte du tri par CSAgent")
    p.add_argument("--sortie", required=True)
    p.add_argument("--mode", default="")
    p.add_argument("--date", default="")
    p.add_argument("--pas-ouvrir", action="store_true")
    p.add_argument("--ouvrir", default="oui", help="oui / non (non = comme --pas-ouvrir ; pour les workflows)")
    a = p.parse_args()

    sortie = pathlib.Path(a.sortie).resolve()
    sortie.parent.mkdir(parents=True, exist_ok=True)
    sortie.write_text(construire(a), encoding="utf-8")
    print("Page écrite : " + str(sortie))
    if not (a.pas_ouvrir or a.ouvrir.strip().lower() in ("non", "no", "false", "0")):
        ouvrir(sortie)
    return 0


if __name__ == "__main__":
    sys.exit(main())
