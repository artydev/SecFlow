using System.Diagnostics;

public class Exemples
{
    public void Vulnerable(string dossier, string url)
    {
        var psi = new ProcessStartInfo("tar") { UseShellExecute = false };
        psi.ArgumentList.Add("czf");
        psi.ArgumentList.Add("archive.tgz");
        // ruleid: secflow.csharp.cwe-88.injection-arguments
        psi.ArgumentList.Add(dossier);
        Process.Start(psi);

        var git = new ProcessStartInfo("git.exe");
        git.ArgumentList.Add("clone");
        // ruleid: secflow.csharp.cwe-88.injection-arguments
        git.ArgumentList.Add(url);
    }

    public void Sur(string dossier)
    {
        var psi = new ProcessStartInfo("tar") { UseShellExecute = false };
        psi.ArgumentList.Add("czf");
        psi.ArgumentList.Add("archive.tgz");
        psi.ArgumentList.Add("--");
        // ok: secflow.csharp.cwe-88.injection-arguments
        psi.ArgumentList.Add(dossier);

        var outil = new ProcessStartInfo("monoutil.exe");
        // ok: secflow.csharp.cwe-88.injection-arguments
        outil.ArgumentList.Add(dossier);
    }
}
