namespace SecFlow.VisualStudio;

using Microsoft.Extensions.DependencyInjection;
using Microsoft.VisualStudio.Extensibility;

/// <summary>
/// Point d'entrée de l'extension SecFlow : lance SecFlow.exe sur la solution et affiche les résultats
/// dans la fenêtre Sortie et la Liste d'erreurs. L'extension ne contient aucune règle d'analyse :
/// tout vient de SecFlow.exe (règles, Opengrep, rapports).
/// </summary>
[VisualStudioContribution]
public class SecFlowExtension : Extension
{
    /// <inheritdoc/>
    public override ExtensionConfiguration ExtensionConfiguration => new()
    {
        Metadata = new(
            id: "SecFlow.VisualStudio.5c1f7a2e-8d43-4b6e-9a0f-3e7d2b9c4a61",
            version: this.ExtensionAssemblyVersion,
            publisherName: "SecFlow",
            displayName: "SecFlow – Analyse CWE",
            description: "Analyse la solution avec SecFlow (règles CWE, Opengrep) et affiche les failles dans la Liste d'erreurs."),
    };

    /// <inheritdoc/>
    protected override void InitializeServices(IServiceCollection serviceCollection)
    {
        base.InitializeServices(serviceCollection);
        serviceCollection.AddScoped<SecFlowRunner>();
    }
}
