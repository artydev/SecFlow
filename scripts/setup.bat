@echo off
rem Installe SecFlow : récupère FlowPortal (sous-module), applique les points d'extension, installe les dépendances.
rem Réseau avec proxy : set HTTPS_PROXY=http://proxy:port avant de lancer ce script.
setlocal
chcp 65001 >nul
cd /d "%~dp0.."

set PATCH=patches\0001-flowportal-points-extension.patch

if not exist flowportal\engine.py (
  echo Récupération de FlowPortal...
  git submodule update --init flowportal || goto :erreur
)

findstr /c:"FLOWPORTAL_EXTRA_NODES" flowportal\nodes\__init__.py >nul
if errorlevel 1 (
  echo Application de %PATCH%...
  git -C flowportal apply "..\%PATCH%" || goto :erreur
) else (
  echo Points d'extension déjà présents dans FlowPortal.
)

if "%PYTHON%"=="" set PYTHON=python
%PYTHON% -m pip install -r requirements.txt -r flowportal\requirements.txt || goto :erreur

echo.
echo SecFlow est prêt.
echo   Tester les règles :      %PYTHON% secflow.py test-regles
echo   Valider les workflows :  %PYTHON% secflow.py check
echo   Analyse sans IA :        %PYTHON% secflow.py run workflows\scan_regles_seules.yaml
echo   Ouvrir le portail :      %PYTHON% secflow.py
exit /b 0

:erreur
echo.
echo L'installation a échoué. Vérifiez le réseau (proxy) et relancez ce script.
exit /b 1
