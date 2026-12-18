namespace SecFlow.VisualStudio;

// La fenêtre Sortie (OutputChannel) est une API « preview » du SDK : on l'accepte explicitement.
// Si Visual Studio signale un autre code pour ces avertissements (colonne Code de la Liste d'erreurs),
// remplacez VSEXTPREVIEW_OUTPUTWINDOW par ce code ici.
#pragma warning disable VSEXTPREVIEW_OUTPUTWINDOW

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft;
using Microsoft.VisualStudio.Extensibility;
using Microsoft.VisualStudio.Extensibility.Documents;
using Microsoft.VisualStudio.Extensibility.Helpers;
using Microsoft.VisualStudio.Extensibility.Languages;

/// <summary>
/// Lance SecFlow.exe, recopie sa sortie dans le volet « SecFlow » de la fenêtre Sortie,
/// puis publie les résultats du SARIF dans la Liste d'erreurs.
/// Une seule analyse à la fois.
/// </summary>
internal sealed class SecFlowRunner : DisposableObject
{
    private const string NomVolet = "SecFlow";
    private const string Workflow = @"workflows\scan_regles_seules.yaml";

#pragma warning disable CA2213 // objet fourni par Visual Studio, pas possédé par ce service
    private readonly VisualStudioExtensibility extensibility;
#pragma warning restore CA2213
    private readonly SemaphoreSlim uneSeule = new(1, 1);
    private readonly HashSet<Uri> fichiersSignales = new();
    private readonly Task initialisation;
    private OutputChannel? sortie;
    private DiagnosticsReporter? diagnostics;

    public SecFlowRunner(VisualStudioExtensibility extensibility)
    {
        this.extensibility = Requires.NotNull(extensibility, nameof(extensibility));
        this.initialisation = Task.Run(this.InitialiserAsync);
    }

    /// <summary>
    /// Chemin de SecFlow.exe : variable d'environnement SECFLOW_EXE, sinon C:\SecFlow\SecFlow.exe.
    /// (Une page d'options viendra en phase 3.)
    /// </summary>
    private static string CheminSecFlow =>
        Environment.GetEnvironmentVariable("SECFLOW_EXE") is { Length: > 0 } chemin ? chemin : @"C:\SecFlow\SecFlow.exe";

    public async Task AnalyserAsync(string dossier, CancellationToken cancellationToken)
    {
        await this.initialisation;
        if (!await this.uneSeule.WaitAsync(0, cancellationToken))
        {
            await this.EcrireAsync("Une analyse SecFlow est déjà en cours.");
            return;
        }

        try
        {
            await this.AnalyserEnSerieAsync(dossier, cancellationToken);
        }
        finally
        {
            this.uneSeule.Release();
        }
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        if (disposing)
        {
            this.sortie?.Dispose();
            this.diagnostics?.Dispose();
            this.uneSeule.Dispose();
        }
    }

    private async Task InitialiserAsync()
    {
        this.sortie = await this.extensibility.Views().Output.CreateOutputChannelAsync(NomVolet, default);
        this.diagnostics = this.extensibility.Languages().GetDiagnosticsReporter(nameof(SecFlowExtension));
    }

    private async Task AnalyserEnSerieAsync(string dossier, CancellationToken cancellationToken)
    {
        string exe = CheminSecFlow;
        await this.EcrireAsync($"=== SecFlow : analyse de {dossier} ({DateTime.Now:HH:mm:ss}) ===");

        if (!File.Exists(exe))
        {
            await this.EcrireAsync($"SecFlow.exe introuvable : {exe}");
            await this.EcrireAsync("Installez SecFlow dans C:\\SecFlow, ou indiquez son chemin dans la variable d'environnement SECFLOW_EXE puis redémarrez Visual Studio.");
            return;
        }

        string sarif = Path.Combine(Path.GetTempPath(), "SecFlow", $"vs-{Guid.NewGuid():N}.sarif");

        var info = new ProcessStartInfo(exe)
        {
            WorkingDirectory = Path.GetDirectoryName(exe)!,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        info.ArgumentList.Add("--run");
        info.ArgumentList.Add(Workflow);
        info.ArgumentList.Add("--input");
        info.ArgumentList.Add($"repository={dossier}");
        info.ArgumentList.Add("--input");
        info.ArgumentList.Add($"sarif={sarif}");
        info.ArgumentList.Add("--input");
        info.ArgumentList.Add("ouvrir=non");
        info.Environment["SECFLOW_SORTIE_ENCODAGE"] = "utf-8";   // sortie texte simple, lue ici en UTF-8
        info.Environment["CSFLOW_NO_BROWSER"] = "1";

        int code;
        using (var processus = new Process { StartInfo = info })
        {
            try
            {
                processus.Start();
            }
            catch (Exception ex)
            {
                await this.EcrireAsync($"Impossible de lancer SecFlow.exe : {ex.Message}");
                return;
            }

            using var arret = cancellationToken.Register(() =>
            {
                try
                {
                    processus.Kill(entireProcessTree: true);
                }
                catch (InvalidOperationException)
                {
                    // déjà terminé
                }
            });

            await Task.WhenAll(
                this.RecopierAsync(processus.StandardOutput),
                this.RecopierAsync(processus.StandardError));
            await processus.WaitForExitAsync(CancellationToken.None);
            code = processus.ExitCode;
        }

        if (cancellationToken.IsCancellationRequested)
        {
            await this.EcrireAsync("Analyse annulée.");
            return;
        }

        if (code != 0)
        {
            await this.EcrireAsync($"SecFlow s'est terminé avec le code {code} (1 = une étape a échoué, 2 = commande invalide).");
        }

        if (!File.Exists(sarif))
        {
            await this.EcrireAsync("Aucun fichier SARIF produit : la Liste d'erreurs n'est pas mise à jour.");
            return;
        }

        try
        {
            var resultats = SarifLecteur.Lire(sarif, Path.GetDirectoryName(exe)!);
            await this.PublierAsync(resultats, cancellationToken);
            await this.EcrireAsync($"=== {resultats.Count} résultat(s) dans la Liste d'erreurs (source : SecFlow) ===");
        }
        catch (Exception ex) when (ex is IOException or System.Text.Json.JsonException or UnauthorizedAccessException)
        {
            await this.EcrireAsync($"Lecture du SARIF impossible ({sarif}) : {ex.Message}");
        }
        finally
        {
            try
            {
                File.Delete(sarif);
            }
            catch (IOException)
            {
                // fichier temporaire : sans gravité
            }
        }
    }

    private async Task PublierAsync(IReadOnlyList<ResultatSecFlow> resultats, CancellationToken cancellationToken)
    {
        if (this.diagnostics is null)
        {
            return;
        }

        // Efface les résultats de l'analyse précédente, fichier par fichier.
        foreach (var uri in this.fichiersSignales)
        {
            await this.diagnostics.ClearDiagnosticsAsync(uri, cancellationToken);
        }

        this.fichiersSignales.Clear();

        var liste = new List<DocumentDiagnostic>(resultats.Count);
        foreach (var r in resultats)
        {
            var uri = new Uri(r.Fichier);
            this.fichiersSignales.Add(uri);
            liste.Add(new DocumentDiagnostic(
                uri,
                new Microsoft.VisualStudio.RpcContracts.Utilities.Range(startLine: r.Ligne, startColumn: r.Colonne),
                r.Message)
            {
                ErrorCode = r.Cwe,
                Severity = Microsoft.VisualStudio.RpcContracts.DiagnosticManagement.DiagnosticSeverity.Warning,
                ProviderName = "SecFlow",
            });
        }

        if (liste.Count > 0)
        {
            await this.diagnostics.ReportDiagnosticsAsync(liste, cancellationToken);
        }
    }

    private async Task RecopierAsync(StreamReader flux)
    {
        string? ligne;
        while ((ligne = await flux.ReadLineAsync()) is not null)
        {
            await this.EcrireAsync(ligne);
        }
    }

    private async Task EcrireAsync(string texte)
    {
        if (this.sortie is not null)
        {
            await this.sortie.WriteLineAsync(texte);
        }
    }
}
