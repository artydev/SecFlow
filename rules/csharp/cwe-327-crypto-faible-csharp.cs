using System.Security.Cryptography;

public class Exemples
{
    public void Vulnerable()
    {
        // ruleid: secflow.csharp.cwe-327.algorithme-faible
        using var md5 = MD5.Create();
        // ruleid: secflow.csharp.cwe-327.algorithme-faible
        using var sha1 = new SHA1CryptoServiceProvider();
        // ruleid: secflow.csharp.cwe-327.algorithme-faible
        using var des = DES.Create();
    }

    public void Sur()
    {
        // ok: secflow.csharp.cwe-327.algorithme-faible
        using var sha = SHA256.Create();
        // ok: secflow.csharp.cwe-327.algorithme-faible
        using var aes = Aes.Create();
    }
}
