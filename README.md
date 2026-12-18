# SecFlow

Analyse de sécurité du code, mappée sur les CWE, avec tri et correction assistés par IA et validation humaine.

SecFlow est une **distribution de [FlowPortal](https://github.com/artydev/FlowPortal)** dédiée à la sécurité. Il ne copie pas FlowPortal : il l'utilise comme sous-module git, à une version fixée, et lui ajoute ses propres règles, workflows et nœuds.

```
Règles CWE ──► Analyse Opengrep ─► SARIF ──► Regroupement par CWE ──► Tri par CSAgent
                                                                         │
       Portail (cartes, historique) ◄── Nouvelle analyse ◄── Correction ◄┴─ Validation humaine
```

- **La détection est déterministe** : ce sont les règles qui trouvent les failles, pas l'IA. La même analyse donne le même résultat.
- **L'IA annote, elle ne décide pas** : CSAgent trie et propose des corrections ; rien n'est modifié sans accord humain.
- **Mode sans IA** pour le code sensible : rien ne quitte la machine.

## Installation

Prérequis : Git, Python 3.10 ou plus récent.

```bash
git clone --recurse-submodules <url-de-votre-dépôt>/SecFlow.git
cd SecFlow
sh scripts/setup.sh          # Linux / WSL
scripts\setup.bat            # Windows
```

Le script récupère FlowPortal (sous-module `flowportal/`), lui applique les points d'extension (`patches/`) et installe les dépendances (PyYAML, Eel).

**Analyseur** : SecFlow utilise [Opengrep](https://github.com/opengrep/opengrep), fork libre de Semgrep (licence LGPL 2.1), qui se présente sous la forme d'un **programme autonome, sans Python**. Pour le télécharger dans `outils/` :

```
python secflow.py opengrep
```

Sans accès à GitHub, téléchargez `opengrep_windows_x86.exe` sur la [page des versions](https://github.com/opengrep/opengrep/releases) depuis un autre poste, renommez-le `opengrep.exe` et posez-le dans `outils/`. Gardez sa licence (LGPL) avec lui si vous le redistribuez.

**Réseau avec proxy** : définissez `HTTPS_PROXY` avant le script, ou pour git seul : `git -c http.proxy=http://proxy:port submodule update --init`. Sur l'intranet sans proxy, retirez la variable.

## Utilisation

| Commande | Effet |
|---|---|
| `python secflow.py` | ouvre le portail SecFlow |
| `python secflow.py run workflows/scan_regles_seules.yaml` | analyse sans IA, en console |
| `python secflow.py run workflows/scan_regles_seules.yaml --input repository=C:\mon\projet` | analyse un autre dossier |
| `python secflow.py check` | valide les workflows |
| `python secflow.py test-regles` | teste chaque règle sur ses exemples |
| `python secflow.py noeuds` | liste les types d'étape autorisés |
| `python secflow.py opengrep` | télécharge Opengrep dans `outils/` |

Les résultats sont écrits dans `tmp/scan/` : `resultats.sarif` (lisible par VS Code, GitHub, GitLab), `bilan.json` (nombre de résultats par CWE) et `rapport.md`.

Essai rapide : `python secflow.py run workflows/scan_regles_seules.yaml` analyse `exemples/mon-projet`, qui contient dix failles volontaires en Python, C et C# (CWE-89, 78, 798, 327, 120, 134).

## Compiler SecFlow.exe (Nuitka)

```
python -m pip install nuitka
python secflow.py build
```

Produit **un seul fichier**, `build/SecFlow.exe`, à distribuer tel quel. Copié dans un dossier vide et lancé, il crée à côté de lui, au premier lancement, `workflows/`, `rules/`, `outils/`, `nodes/`, `exemples/`, `tmp/` et `output/`, sans jamais écraser un fichier existant.

- **Configuration intégrée** : `secflow.yaml` est lu à la compilation et embarqué (`distribution.json`). Les types d'étape autorisés sont **imposés** par l'exe : ni une variable d'environnement ni un fichier modifié ne peuvent les élargir. Modifier `secflow.yaml` demande de recompiler.
- **Python n'est pas nécessaire** sur le poste cible, l'analyseur si : `opengrep.exe` dans `outils/`. S'il y est au moment de la compilation, il est **embarqué dans SecFlow.exe** et copié à côté de lui au premier lancement : un seul fichier à distribuer, rien d'autre à installer.
- **Mise à jour** : un nouvel `SecFlow.exe` ne remplace pas les dossiers déjà créés. Pour reprendre les règles ou workflows livrés, renommez l'ancien dossier (`rules` → `rules.ancien`) avant de relancer.
- **Compilateur C** : Nuitka télécharge MinGW64 s'il n'en trouve pas (passer par le proxy si besoin). Les options après `build` sont transmises à Nuitka, par exemple `python secflow.py build --msvc=latest`.
- **Ligne de commande** : l'exe exécute un workflow sans ouvrir l'interface, par exemple dans un script ou une tâche planifiée :

  ```
  SecFlow.exe --run workflows\scan_regles_seules.yaml --input repository=C:\mon\projet
  SecFlow.exe --check workflows\*.yaml
  ```

  Code retour : 0 succès, 1 échec d'une étape, 2 commande invalide. Hors console (Visual Studio, redirection, tâche planifiée), la sortie est en texte simple, dans le code page du système ; `--sortie journal.txt` en garde aussi une copie. `--input cle=valeur` remplace une entrée déclarée dans le bloc `inputs:` du workflow (répétable) ; un chemin relatif est pris depuis le dossier où la commande est lancée. Un workflow avec une étape humaine (`scan_cwe`) pose la question dans la console, et il est refusé si personne ne peut répondre (tâche planifiée, entrée redirigée). L'exe est compilé en mode console « caché » : pas de fenêtre noire au double-clic, mais lancé depuis une invite de commandes, il y écrit et l'invite attend la fin.
- **Visual Studio** : *Outils > Outils externes…*, commande `C:\SecFlow\SecFlow.exe`, arguments `--run workflows\scan_regles_seules.yaml --input repository=$(SolutionDir).` (le point final évite que le `\` de `$(SolutionDir)` casse l'argument), répertoire initial `C:\SecFlow`, *Utiliser la fenêtre Sortie* coché. Le résultat s'affiche dans la fenêtre Sortie et la page HTML s'ouvre dans le navigateur.
- **Icône** : un fichier `secflow.ico` à la racine du dépôt est utilisé s'il existe.
- La compilation nécessite les patches de `patches/` appliqués à FlowPortal (le script setup le fait).

## Workflows

| Workflow | IA | Usage |
|---|---|---|
| `scan_regles_seules.yaml` | non | code sensible, intégration continue, premier essai |
| `scan_cwe.yaml` | oui (CSAgent) | tri des résultats, correction sur une copie, relecture du diff, nouvelle analyse |

Le dépôt analysé est un paramètre (`repository`), relatif au dossier SecFlow ou absolu (`'C:\dev\mon-appli'`).

`scan_cwe.yaml` ne modifie **jamais** le dépôt d'origine : il le copie dans `travail/<lancement>/` et CSAgent corrige cette copie. Le diff des corrections (`output/<lancement>/corrections.diff`) est présenté pour relecture avant d'être gardé, car une correction peut créer une nouvelle faille ; la nouvelle analyse de la copie le vérifie. Pour appliquer les corrections à l'original après relecture : placez-vous dans le dossier analysé et lancez `git apply <chemin du diff>`.

## Règles

```
rules/
├── c-memoire/    CWE-120 (copie non bornée), CWE-134 (format non contrôlé)
├── csharp/       CWE-13 (mot de passe dans web.config / appsettings.json), CWE-89 (SQL), CWE-78 (commande), CWE-88 (arguments), CWE-798 (secrets, chaînes de connexion), CWE-327 (crypto faible), CWE-636 (contrôle qui échoue ouvert)
├── injections/   CWE-89 (SQL, Python), CWE-78 (commande shell, Python), CWE-88 (arguments, Python)
└── secrets/      CWE-798 (identifiants en dur, Python)
```

Chaque règle `xxx.yaml` a un fichier d'exemples du même nom (`xxx.c`, `xxx.py`) annoté `ruleid:` (doit être détecté) et `ok:` (ne doit pas l'être). `python secflow.py test-regles` vérifie les deux.

**Ajouter une règle** :
1. Écrivez d'abord le fichier d'exemples `rules/<famille>/cwe-<n>-<nom>.<ext>` : au moins 3 lignes vulnérables annotées `ruleid:`, au moins 2 lignes sûres annotées `ok:` (dont la correction que recommande le message).
2. Écrivez la règle `rules/<famille>/cwe-<n>-<nom>.yaml`, avec `metadata.cwe` au format `"CWE-<n>: <titre officiel>"` : c'est ce qui regroupe les résultats par CWE.
3. Lancez `python secflow.py test-regles` : chaque ligne doit être `✓`. Corrigez la règle, pas le test.
4. Vérifiez qu'elle ne se déclenche pas à tort sur `exemples/`, puis ajoutez la CWE à l'arborescence ci-dessus.

Pour qu'un assistant IA écrive la règle, donnez-lui le skill **`skills/secflow-regle-cwe.md`** : il décrit cette procédure, le modèle de règle, les conventions et les pièges déjà rencontrés. CSAgent le trouve tout seul s'il est lancé depuis le dossier SecFlow (`skills/INDEX.md`).

Exemples de demandes à faire à l'assistant, et réponses attendues : [`docs/demandes-regles.html`](docs/demandes-regles.html).

Ces règles sont écrites pour SecFlow et publiées sous licence MIT. Les règles officielles de Semgrep sont sous la *Semgrep Rules License* : utilisables en interne, mais pas dans un produit ou un service distribué. N'en copiez pas ici.

## Sécurité du déploiement

`secflow.yaml` liste les **types d'étape autorisés**. Par défaut, ni appels HTTP ni MCP : un workflow qui en utilise est refusé à la validation. Ajoutez-les seulement si un workflow en a besoin.

Pour l'homologation, retenez aussi :
- Opengrep n'envoie pas de statistiques d'usage : aucune connexion sortante pendant l'analyse ;
- CSAgent doit tourner avec un compte aux droits limités, sur une copie du code ;
- l'IA (Albert API ou modèle interne) n'est appelée que par `scan_cwe.yaml`.

**Semgrep** peut remplacer Opengrep : même format de règles, même SARIF. Mettez `analyseur: semgrep` dans `secflow.yaml` et `semgrep scan … --metrics=off` dans les workflows. Attention : Semgrep ignore par défaut les dossiers `build`, `dist`, `vendor` et `node_modules`, même avec `--no-git-ignore` ; il demande aussi Python et pip sur le poste.

## Organisation du dépôt

```
SecFlow/
├── flowportal/        FlowPortal (sous-module, version fixée)
├── patches/           points d'extension appliqués à FlowPortal
├── nodes/             nœuds propres à SecFlow (sarif_summary)
├── workflows/         workflows de sécurité
├── library/           modèles de workflows (vide pour l'instant)
├── rules/             règles CWE et leurs exemples
├── exemples/          projet avec failles volontaires, pour essayer
├── scripts/           installation
├── secflow.py         lanceur
└── secflow.yaml       configuration
```

## Points d'extension de FlowPortal

`patches/0001-flowportal-points-extension.patch` ajoute à FlowPortal trois variables d'environnement, sans effet quand elles sont absentes :

| Variable | Rôle |
|---|---|
| `FLOWPORTAL_HOME` | dossier des données (workflows, library, tmp) |
| `FLOWPORTAL_EXTRA_NODES` | fichiers ou dossiers de nœuds supplémentaires |
| `FLOWPORTAL_ALLOWED_NODES` | types d'étape autorisés |

Une fois ce patch intégré à FlowPortal et une version taguée, faites pointer le sous-module dessus (`git -C flowportal checkout <tag>`, puis commit) : le patch local devient inutile et le script setup le détecte.

Les autres patches : `0002` configuration embarquée (`distribution.json`), `0003` nom affiché dans l'interface, `0004` correctif d'encodage Windows, `0005` ligne de commande (`--run`, `--check`).

## Licence

MIT, voir [LICENSE](LICENSE). FlowPortal est sous licence MIT ; le moteur Semgrep sous LGPL 2.1.
