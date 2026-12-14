using System.Diagnostics;

public class Exemples
{
    public void Vulnerable(string dossier)
    {
        // ruleid: secflow.csharp.cwe-78.commande-construite
        Process.Start("cmd.exe", "/c dir " + dossier);
        // ruleid: secflow.csharp.cwe-78.commande-construite
        Process.Start("cmd.exe", $"/c del {dossier}");
        var psi = new ProcessStartInfo("powershell.exe");
        // ruleid: secflow.csharp.cwe-78.commande-construite
        psi.Arguments = "-Command Get-ChildItem " + dossier;
    }

    public void Sur(string dossier)
    {
        // ok: secflow.csharp.cwe-78.commande-construite
        Process.Start("notepad.exe", "readme.txt");
        var psi = new ProcessStartInfo("robocopy.exe");
        psi.ArgumentList.Add(dossier);
        // ok: secflow.csharp.cwe-78.commande-construite
        psi.Arguments = "/MIR";
    }
}
