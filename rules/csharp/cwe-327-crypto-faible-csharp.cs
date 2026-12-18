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
        // ruleid: secflow.csharp.cwe-327.algorithme-faible
        var h = System.Security.Cryptography.MD5.Create();
        // ruleid: secflow.csharp.cwe-327.algorithme-faible
        using var tdes = new System.Security.Cryptography.TripleDESCryptoServiceProvider();
    }

    public void Sur()
    {
        // ok: secflow.csharp.cwe-327.algorithme-faible
        using var sha = SHA256.Create();
        // ok: secflow.csharp.cwe-327.algorithme-faible
        using var aes = Aes.Create();
        // ok: secflow.csharp.cwe-327.algorithme-faible
        var h256 = System.Security.Cryptography.SHA256.Create();
    }
}
