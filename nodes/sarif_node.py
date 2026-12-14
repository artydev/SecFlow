"""SecFlow — nœud `sarif_summary` : lit un rapport SARIF et regroupe les résultats par CWE.

Chargé par FlowPortal grâce à FLOWPORTAL_EXTRA_NODES (voir secflow.py).
Fonctionne avec le SARIF de Semgrep, d'Opengrep, de Bandit ou de tout moteur maison (Icon…) :
la CWE est cherchée dans les tags du résultat, puis dans ceux de la règle, puis dans properties.cwe.
"""

import json
import re
from collections import defaultdict
from pathlib import Path

from nodes import register

_CWE = re.compile(r"CWE-(\d+)", re.IGNORECASE)


def _cwes(values) -> list:
    found = []
    for v in values or []:
        for m in _CWE.finditer(str(v)):
            cwe = f"CWE-{m.group(1)}"
            if cwe not in found:
                found.append(cwe)
    return found


@register("sarif_summary", summary="Lit un rapport SARIF et regroupe les résultats par CWE ; sorties : output (Markdown), total, par_cwe.", params={
    "path": ("chemin du fichier SARIF à lire", True),
    "summary_path": ("fichier JSON où écrire le bilan par CWE (facultatif, pour les cartes du portail)", False),
})
def sarif_summary(params: dict) -> dict:
    """
    Output fields:
        output:  résultats groupés par CWE, en Markdown (pour une étape `agent` ou un rapport)
        total:   nombre de résultats (entier, utilisable dans next_if)
        par_cwe: {"CWE-89": 2, ...} en JSON
    """
    path = Path(params.get("path", ""))
    try:
        sarif = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {"output": f"Rapport SARIF introuvable : {path}", "status": "error"}
    except json.JSONDecodeError as exc:
        return {"output": f"Rapport SARIF illisible ({path}) : {exc}", "status": "error"}

    groups = defaultdict(list)
    for run in sarif.get("runs", []):
        rules = {}
        for rule in (run.get("tool", {}).get("driver", {}).get("rules") or []):
            props = rule.get("properties") or {}
            rules[rule.get("id")] = _cwes(props.get("tags")) or _cwes(props.get("cwe"))
        for res in run.get("results", []):
            props = res.get("properties") or {}
            cwes = _cwes(props.get("tags")) or rules.get(res.get("ruleId")) or ["CWE inconnue"]
            loc = ((res.get("locations") or [{}])[0]).get("physicalLocation", {})
            uri = loc.get("artifactLocation", {}).get("uri", "?")
            line = loc.get("region", {}).get("startLine", "?")
            msg = " ".join((res.get("message") or {}).get("text", "").split())
            for cwe in cwes:
                groups[cwe].append(f"{uri}:{line} [{res.get('ruleId', '?')}] {msg}")

    counts = {cwe: len(items) for cwe, items in sorted(groups.items())}
    total = sum(len(set(items)) for items in groups.values())
    if not groups:
        text = "Aucun résultat : aucune règle ne s'est déclenchée."
    else:
        parts = []
        for cwe, items in sorted(groups.items()):
            parts.append(f"## {cwe} ({len(items)})")
            parts += [f"- {i}" for i in items]
        text = "\n".join(parts)

    if params.get("summary_path"):
        out = Path(params["summary_path"])
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps({"total": total, "par_cwe": counts}, ensure_ascii=False, indent=2), encoding="utf-8")

    return {"output": text, "total": total, "par_cwe": json.dumps(counts, ensure_ascii=False), "status": "ok"}
