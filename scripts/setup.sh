#!/usr/bin/env sh
# Installe SecFlow : récupère FlowPortal (sous-module), applique les points d'extension, installe les dépendances.
# Réseau avec proxy : export HTTPS_PROXY=http://proxy:port avant de lancer ce script.
set -e
cd "$(dirname "$0")/.."

PATCH=patches/0001-flowportal-points-extension.patch

if [ ! -f flowportal/engine.py ]; then
  echo "Récupération de FlowPortal…"
  git submodule update --init flowportal
fi

if grep -q FLOWPORTAL_EXTRA_NODES flowportal/nodes/__init__.py; then
  echo "Points d'extension déjà présents dans FlowPortal."
else
  echo "Application de $PATCH…"
  git -C flowportal apply "../$PATCH"
fi

PY=${PYTHON:-python3}
"$PY" -m pip install -q -r requirements.txt -r flowportal/requirements.txt

echo
echo "SecFlow est prêt."
echo "  Tester les règles :      $PY secflow.py test-regles"
echo "  Valider les workflows :  $PY secflow.py check"
echo "  Analyse sans IA :        $PY secflow.py run workflows/scan_regles_seules.yaml"
echo "  Ouvrir le portail :      $PY secflow.py"
