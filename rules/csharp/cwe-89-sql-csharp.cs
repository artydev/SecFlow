using System;
using System.Data.SqlClient;

public class Exemples
{
    public void Vulnerable(SqlConnection conn, string nom)
    {
        // ruleid: secflow.csharp.cwe-89.sql-construite
        var c1 = new SqlCommand("SELECT * FROM Users WHERE Nom = '" + nom + "'", conn);
        // ruleid: secflow.csharp.cwe-89.sql-construite
        var c2 = new SqlCommand($"SELECT * FROM Users WHERE Nom = '{nom}'", conn);
        // ruleid: secflow.csharp.cwe-89.sql-construite
        var c3 = new SqlCommand(String.Format("SELECT * FROM Users WHERE Nom = '{0}'", nom), conn);
        var c4 = conn.CreateCommand();
        // ruleid: secflow.csharp.cwe-89.sql-construite
        c4.CommandText = "DELETE FROM Users WHERE Nom = '" + nom + "'";
    }

    public void Sur(SqlConnection conn, string nom)
    {
        // ok: secflow.csharp.cwe-89.sql-construite
        var c1 = new SqlCommand("SELECT * FROM Users WHERE Nom = @nom", conn);
        c1.Parameters.AddWithValue("@nom", nom);
        var c2 = conn.CreateCommand();
        // ok: secflow.csharp.cwe-89.sql-construite
        c2.CommandText = "SELECT COUNT(*) FROM Users";
    }
}
