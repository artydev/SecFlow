namespace SecFlow.VisualStudio;

using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft;
using Microsoft.VisualStudio.Extensibility;
using Microsoft.VisualStudio.Extensibility.Commands;
using Microsoft.VisualStudio.Extensibility.Shell;
using Microsoft.VisualStudio.ProjectSystem.Query;

/// <summary>
/// Commande « Analyser avec SecFlow » : menu Extensions et clic droit sur la solution.
/// </summary>
[VisualStudioContribution]
internal class AnalyserCommand : Command
{
#pragma warning disable CA2213 // service fourni par l'extension
    private readonly SecFlowRunner runner;
#pragma warning restore CA2213

    public AnalyserCommand(SecFlowRunner runner)
    {
        this.runner = Requires.NotNull(runner, nameof(runner));
    }

    /// <inheritdoc />
    public override CommandConfiguration CommandConfiguration => new("Analyser avec SecFlow")
    {
        Placements =
        [
            CommandPlacement.KnownPlacements.ExtensionsMenu,
            CommandPlacement.VsctParent(new Guid("{d309f791-903f-11d0-9efc-00a0c911004f}"), id: 537, priority: 0), // menu contextuel de la solution
        ],
        EnabledWhen = ActivationConstraint.SolutionState(SolutionState.FullyLoaded),
    };

    /// <inheritdoc />
    public override async Task ExecuteCommandAsync(IClientContext context, CancellationToken cancellationToken)
    {
        var solutions = await this.Extensibility.Workspaces().QuerySolutionAsync(
            solution => solution.With(s => s.Path),
            cancellationToken);
        string? solutionPath = solutions.FirstOrDefault()?.Path;
        string? dossier = string.IsNullOrEmpty(solutionPath) ? null : Path.GetDirectoryName(solutionPath);

        if (string.IsNullOrEmpty(dossier) || !Directory.Exists(dossier))
        {
            await this.Extensibility.Shell().ShowPromptAsync(
                "SecFlow : aucune solution ouverte. Ouvrez une solution (.sln ou .slnx) puis relancez l'analyse.",
                PromptOptions.OK,
                cancellationToken);
            return;
        }

        await this.runner.AnalyserAsync(dossier, cancellationToken);
    }
}
