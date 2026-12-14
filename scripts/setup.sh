#!/usr/bin/env sh
# Installe SecFlow : récupère FlowPortal (sous-module), applique les points d'extension, installe les dépendances.
# Réseau avec proxy : export HTTPS_PROXY=http://proxy:port avant de lancer ce script.
set -e
cd "$(dirname "$0")/.."

if [ ! -f flowportal/engine.py ]; then
  echo "Récupération de FlowPortal…"
  git submodule update --init flowportal
fi

# Applique chaque patch listé dans patches/marqueurs.txt, sauf s'il est déjà appliqué.
grep -v '^#' patches/marqueurs.txt | while IFS='|' read -r patch fichier marqueur; do
  [ -z "$patch" ] && continue
  if grep -qF "$marqueur" "flowportal/$fichier"; then
    echo "Déjà appliqué : $patch"
  else
    echo "Application de $patch…"
    git -C flowportal apply "../patches/$patch" || { echo "Impossible d'appliquer $patch : la version de FlowPortal ne correspond pas."; exit 1; }
  fi
done || exit 1

PY=${PYTHON:-python3}
"$PY" -m pip install -q -r requirements.txt -r flowportal/requirements.txt

echo
echo "SecFlow est prêt."
echo "  Tester les règles :      $PY secflow.py test-regles"
echo "  Valider les workflows :  $PY secflow.py check"
echo "  Analyse sans IA :        $PY secflow.py run workflows/scan_regles_seules.yaml"
echo "  Ouvrir le portail :      $PY secflow.py"
