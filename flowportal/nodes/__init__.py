"""
nodes/__init__.py
Node registry — each node module self-registers by importing this and
using the @register() decorator.
"""

REGISTRY: dict = {}
SUMMARIES: dict = {}   # {type: résumé en une ligne}
PARAMS:   dict = {}     # {type: {param: (description, requis)}} — alimente --nodes, --check, --schema


def register(*names, params=None, summary=""):
    """
    Decorator: bind one or more node type names to a handler function.

    params declares the YAML keys the node understands, as
        {"cle": ("description", True/False pour « obligatoire »)}
    It is the single source of truth for validation and documentation.
    """
    def decorator(fn):
        for name in names:
            REGISTRY[name] = fn
            PARAMS[name]   = dict(params or {})
            SUMMARIES[name] = summary
        return fn
    return decorator


# Import every node module so they run their @register() decorators.
from . import (   # noqa: E402, F401
    file_node,
    shell_node,
    python_node,
    http_node,
    agent_node,
    log_node,
    transform_node,
    human_approval_node,
    user_input_node,
    mcp_node,
)


# ── Points d'extension (facultatifs, désactivés par défaut) ──────────────────
# FLOWPORTAL_EXTRA_NODES : fichiers .py ou dossiers de nœuds supplémentaires, séparés par os.pathsep
#   (« ; » sous Windows, « : » ailleurs). Chaque module s'enregistre avec @register(), comme les nœuds livrés.
# FLOWPORTAL_ALLOWED_NODES : liste des types d'étape autorisés, séparés par des virgules. Les autres sont retirés
#   du registre : un workflow qui les utilise est refusé à la validation. Sert à réduire la surface d'un déploiement.
def _load_extensions() -> None:
    import importlib.util
    import os
    from pathlib import Path

    for entry in filter(None, os.environ.get("FLOWPORTAL_EXTRA_NODES", "").split(os.pathsep)):
        path = Path(entry).expanduser()
        files = sorted(path.glob("*.py")) if path.is_dir() else [path]
        for f in files:
            if f.name.startswith("_") or f.suffix != ".py" or not f.is_file():
                continue
            spec = importlib.util.spec_from_file_location(f"flowportal_ext_{f.stem}", f)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)

    allowed = {n.strip() for n in os.environ.get("FLOWPORTAL_ALLOWED_NODES", "").split(",") if n.strip()}
    if allowed:
        for name in list(REGISTRY):
            if name not in allowed:
                REGISTRY.pop(name, None)
                PARAMS.pop(name, None)
                SUMMARIES.pop(name, None)


_load_extensions()
