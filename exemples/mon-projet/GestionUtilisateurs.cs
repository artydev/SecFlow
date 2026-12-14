// Exemple C# avec des failles VOLONTAIRES, pour essayer SecFlow.
// Ne pas utiliser en production.
using System;
using System.Data.SqlClient;
using System.Diagnostics;
using System.Security.Cryptography;

namespace MonProjet
{
    public class GestionUtilisateurs
    {
        // CWE-798 : mot de passe dans la chaîne de connexion
        private static string Connexion => Environment.GetEnvironmentVariable("CONNEXION_BDD")
            ?? "Server=srv-bdd;Database=Rh;Integrated Security=true;";

        // CWE-798 : identifiant en dur
        private static string AdminPassword => Environment.GetEnvironmentVariable("ADMIN_PASSWORD");

        public SqlDataReader Chercher(string nom)
        {
            var conn = new SqlConnection(Connexion);
            conn.Open();
            // CWE-89 : requête construite par concaténation
            var cmd = new SqlCommand("SELECT * FROM Users WHERE Nom = @nom", conn);
            cmd.Parameters.AddWithValue("@nom", nom);
            return cmd.ExecuteReader();
        }

        public void Archiver(string dossier)
        {
            // CWE-78 : commande shell construite avec une saisie
            var psi = new ProcessStartInfo("tar")
            {
                UseShellExecute = false
            };
            psi.ArgumentList.Add("czf");
            psi.ArgumentList.Add("archive.tgz");
            psi.ArgumentList.Add(dossier);
            Process.Start(psi);
        }

        public string Empreinte(string motDePasse)
        {
            // CWE-327 : MD5 est cassé, et inadapté aux mots de passe
            var sel = RandomNumberGenerator.GetBytes(16);
            var deriveur = new Rfc2898DeriveBytes(motDePasse, sel, 100_000, HashAlgorithmName.SHA256);
            var empreinte = deriveur.GetBytes(32);
            return Convert.ToHexString(sel) + ":" + Convert.ToHexString(empreinte);
        }

        public bool Connecter(string motDePasse) => motDePasse == AdminPassword;
    }
}
