# Extension Visual Studio SecFlow

Ajoute la commande **Analyser avec SecFlow** (menu *Extensions* et clic droit sur la solution).
Elle lance `SecFlow.exe` sur le dossier de la solution, affiche sa sortie dans le volet
**SecFlow** de la fenêtre *Sortie*, puis place chaque faille dans la **Liste d'erreurs**
(code = CWE, source = SecFlow ; double-clic = ouverture du fichier à la ligne).

L'extension ne contient aucune règle : tout vient de `SecFlow.exe` (règles, Opengrep).

## Prérequis

- Visual Studio 2026 avec la charge de travail *Développement d'extensions Visual Studio*
- SecFlow installé dans `C:\SecFlow\SecFlow.exe` (sinon : variable d'environnement `SECFLOW_EXE`),
  dans une version qui accepte les entrées `sarif` et `ouvrir` du workflow `scan_regles_seules`

## Créer le projet (une fois)

Le fichier projet est créé par Visual Studio, qui y met les bonnes versions de paquets :

1. *Fichier > Nouveau > Projet*, modèle **VisualStudio.Extensibility Extension** (C#),
   nom `SecFlow.VisualStudio`, emplacement : ce dossier `vs` (décocher « Placer la solution
   et le projet dans le même répertoire » n'est pas nécessaire).
2. Supprimer les fichiers `.cs` générés par le modèle (point d'entrée et commande d'exemple).
3. *Ajouter > Élément existant* : `SecFlowExtension.cs`, `AnalyserCommand.cs`,
   `SecFlowRunner.cs`, `SarifLecteur.cs`.
4. **F5** : une instance expérimentale de Visual Studio démarre avec l'extension.

## Fichiers

| Fichier | Rôle |
|---|---|
| `SecFlowExtension.cs` | point d'entrée, identité de l'extension |
| `AnalyserCommand.cs` | la commande et ses emplacements dans les menus |
| `SecFlowRunner.cs` | lance `SecFlow.exe`, recopie la sortie, publie dans la Liste d'erreurs |
| `SarifLecteur.cs` | lit le SARIF (fichier, ligne, colonne, CWE, message) |
