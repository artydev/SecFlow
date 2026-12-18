namespace SecFlow.VisualStudio;

using System;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;
using System.Text.RegularExpressions;

/// <summary>Un résultat d'analyse, prêt pour la Liste d'erreurs (ligne et colonne à partir de 0).</summary>
internal sealed record ResultatSecFlow(string Fichier, int Ligne, int Colonne, string Cwe, string Message, string Regle);

/// <summary>Lit le SARIF produit par SecFlow (Opengrep).</summary>
internal static class SarifLecteur
{
    private static readonly Regex Cwe = new(@"CWE-\d+", RegexOptions.CultureInvariant);

    /// <param name="chemin">Fichier SARIF.</param>
    /// <param name="dossierBase">Dossier de SecFlow, pour les chemins relatifs (si l'analyseur en écrit).</param>
    public static IReadOnlyList<ResultatSecFlow> Lire(string chemin, string dossierBase)
    {
        using var doc = JsonDocument.Parse(File.ReadAllBytes(chemin));
        var resultats = new List<ResultatSecFlow>();

        foreach (var run in Tableau(doc.RootElement, "runs"))
        {
            // Règle → CWE (tags « CWE-89: … » des métadonnées des règles), à défaut l'identifiant de la règle.
            var cweParRegle = new Dictionary<string, string>(StringComparer.Ordinal);
            if (run.TryGetProperty("tool", out var outil) && outil.TryGetProperty("driver", out var pilote))
            {
                foreach (var regle in Tableau(pilote, "rules"))
                {
                    string id = Texte(regle, "id");
                    if (regle.TryGetProperty("properties", out var props))
                    {
                        foreach (var tag in Tableau(props, "tags"))
                        {
                            var m = Cwe.Match(tag.GetString() ?? string.Empty);
                            if (m.Success)
                            {
                                cweParRegle[id] = m.Value;
                                break;
                            }
                        }
                    }
                }
            }

            foreach (var r in Tableau(run, "results"))
            {
                string regle = Texte(r, "ruleId");
                string message = r.TryGetProperty("message", out var msg) ? Texte(msg, "text") : string.Empty;
                string cwe = cweParRegle.TryGetValue(regle, out var c) ? c : (Cwe.Match(regle) is { Success: true } m2 ? m2.Value : "SecFlow");

                foreach (var loc in Tableau(r, "locations"))
                {
                    if (!loc.TryGetProperty("physicalLocation", out var phys))
                    {
                        continue;
                    }

                    string uri = phys.TryGetProperty("artifactLocation", out var art) ? Texte(art, "uri") : string.Empty;
                    if (uri.Length == 0)
                    {
                        continue;
                    }

                    int ligne = 1, colonne = 1;
                    if (phys.TryGetProperty("region", out var region))
                    {
                        ligne = Entier(region, "startLine", 1);
                        colonne = Entier(region, "startColumn", 1);
                    }

                    resultats.Add(new ResultatSecFlow(
                        CheminComplet(uri, dossierBase),
                        Math.Max(0, ligne - 1),
                        Math.Max(0, colonne - 1),
                        cwe,
                        $"[{cwe}] {message}",
                        regle));
                    break;   // une ligne par résultat dans la Liste d'erreurs
                }
            }
        }

        return resultats;
    }

    /// <summary>Chemin absolu Windows à partir de l'URI SARIF : absolu, file://… ou relatif au dossier de SecFlow.</summary>
    internal static string CheminComplet(string uri, string dossierBase)
    {
        if (uri.StartsWith("file:", StringComparison.OrdinalIgnoreCase) && Uri.TryCreate(uri, UriKind.Absolute, out var u))
        {
            return u.LocalPath;
        }

        string chemin = Uri.UnescapeDataString(uri).Replace('/', Path.DirectorySeparatorChar);
        return Path.GetFullPath(Path.IsPathRooted(chemin) ? chemin : Path.Combine(dossierBase, chemin));
    }

    private static IEnumerable<JsonElement> Tableau(JsonElement e, string nom) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(nom, out var t) && t.ValueKind == JsonValueKind.Array
            ? t.EnumerateArray()
            : Array.Empty<JsonElement>();

    private static string Texte(JsonElement e, string nom) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(nom, out var t) && t.ValueKind == JsonValueKind.String
            ? t.GetString() ?? string.Empty
            : string.Empty;

    private static int Entier(JsonElement e, string nom, int defaut) =>
        e.TryGetProperty(nom, out var t) && t.ValueKind == JsonValueKind.Number && t.TryGetInt32(out int v) ? v : defaut;
}
