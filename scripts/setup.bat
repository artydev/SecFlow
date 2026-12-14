@echo off
rem Installe SecFlow : récupère FlowPortal (sous-module), applique les points d'extension, installe les dépendances.
rem Réseau avec proxy : set HTTPS_PROXY=http://proxy:port avant de lancer ce script.
setlocal
chcp 65001 >nul
cd /d "%~dp0.."

if not exist flowportal\engine.py (
  echo Récupération de FlowPortal...
  git submodule update --init flowportal || goto :erreur
)

rem Applique chaque patch listé dans patches\marqueurs.txt, sauf s'il est déjà appliqué.
for /f "usebackq eol=# tokens=1,2,* delims=|" %%a in ("patches\marqueurs.txt") do (
  findstr /l /c:"%%c" "flowportal\%%b" >nul
  if errorlevel 1 (
    echo Application de %%a...
    git -C flowportal apply "..\patches\%%a" || goto :erreur
  ) else (
    echo Déjà appliqué : %%a
  )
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
