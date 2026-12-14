using System;

public class Config
{
    // ruleid: secflow.csharp.cwe-798.identifiant-en-dur
    private const string AdminPassword = "admin123";
    // ruleid: secflow.csharp.cwe-798.identifiant-en-dur
    public static string ApiKey = "sk-0123456789";

    // ruleid: secflow.csharp.cwe-798.mot-de-passe-chaine-connexion
    private const string Connexion = "Server=srv-bdd;Database=Rh;User Id=app;Password=Secret42;";

    // ok: secflow.csharp.cwe-798.identifiant-en-dur
    private static readonly string AdminPasswordEnv = Environment.GetEnvironmentVariable("ADMIN_PASSWORD");
    // ok: secflow.csharp.cwe-798.identifiant-en-dur
    private string password = "";
    // ok: secflow.csharp.cwe-798.mot-de-passe-chaine-connexion
    private const string ConnexionWindows = "Server=srv-bdd;Database=Rh;Integrated Security=true;";

    public void Ouvrir()
    {
        // ok: secflow.csharp.cwe-798.mot-de-passe-chaine-connexion
        var conn = new System.Data.SqlClient.SqlConnection(Connexion);
    }
}
