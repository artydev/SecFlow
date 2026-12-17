using System;

public class Vulnerable
{
    // ruleid: secflow.csharp.cwe-636.echec-ouvert
    private static string AdminPassword => Environment.GetEnvironmentVariable("ADMIN_PASSWORD");
    private static readonly string ApiKey = Environment.GetEnvironmentVariable("API_KEY");

    // Comparaison avec la propriété : non signalée ici (limite de l'analyseur C#), c'est la déclaration
    // de AdminPassword, plus haut, qui l'est.
    public bool Connecter(string motDePasse) => motDePasse == AdminPassword;

    public bool VerifierCle(string cle)
    {
        // ruleid: secflow.csharp.cwe-636.echec-ouvert
        return cle == ApiKey;
    }

    // ruleid: secflow.csharp.cwe-636.echec-ouvert
    public bool Jeton(string t) => t == Environment.GetEnvironmentVariable("TOKEN");

    // ruleid: secflow.csharp.cwe-636.echec-ouvert
    public bool Egal(string motDePasse) => string.Equals(motDePasse, ApiKey);
}

public class Sur
{
    // ok: secflow.csharp.cwe-636.echec-ouvert
    private static string AdminPassword =>
        Environment.GetEnvironmentVariable("ADMIN_PASSWORD")
        ?? throw new InvalidOperationException("ADMIN_PASSWORD non configuré");

    // ok: secflow.csharp.cwe-636.echec-ouvert
    public bool Connecter(string motDePasse) => motDePasse == AdminPassword;

    public bool VerifierCle(string cle)
    {
        var attendue = Environment.GetEnvironmentVariable("API_KEY");
        if (string.IsNullOrEmpty(attendue)) return false;
        // ok: secflow.csharp.cwe-636.echec-ouvert
        return cle == attendue;
    }

    // ok: secflow.csharp.cwe-636.echec-ouvert
    public bool Mode(string m) => m == "production";

    // ok: secflow.csharp.cwe-636.echec-ouvert
    private static string Niveau => Environment.GetEnvironmentVariable("LOG_LEVEL");
}
