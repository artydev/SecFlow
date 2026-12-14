// Exemple C# avec des failles VOLONTAIRES, pour essayer SecFlow.
// Ne pas utiliser en production.
using System;
using System.Data.SqlClient;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;

namespace MonProjet
{
    public class GestionUtilisateurs
    {
        // CWE-798 : mot de passe dans la chaîne de connexion
        private const string Connexion = "Server=srv-bdd;Database=Rh;User Id=app;Password=Secret42;";

        // CWE-798 : identifiant en dur
        private const string AdminPassword = "admin123";

        public SqlDataReader Chercher(string nom)
        {
            var conn = new SqlConnection(Connexion);
            conn.Open();
            // CWE-89 : requête construite par concaténation
            var cmd = new SqlCommand("SELECT * FROM Users WHERE Nom = '" + nom + "'", conn);
            return cmd.ExecuteReader();
        }

        public void Archiver(string dossier)
        {
            // CWE-78 : commande shell construite avec une saisie
            Process.Start("cmd.exe", "/c tar -czf archive.tgz " + dossier);
        }

        public string Empreinte(string motDePasse)
        {
            // CWE-327 : MD5 est cassé, et inadapté aux mots de passe
            using var md5 = MD5.Create();
            var octets = md5.ComputeHash(Encoding.UTF8.GetBytes(motDePasse));
            return Convert.ToHexString(octets);
        }

        public bool Connecter(string motDePasse) => motDePasse == AdminPassword;
    }
}
