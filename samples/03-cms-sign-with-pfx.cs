#:project ../src/OneCrypto/OneCrypto.csproj

// Task 3: CMS sign and verify with a PFX.
// Usage: dotnet run samples/03-cms-sign-with-pfx.cs -- [file signer.pfx password ca.pem] [--cnsa2]
// With no arguments it makes a dev CA, a signer and a PFX in a temporary folder first.
using System.Linq;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Policy;

CryptoPolicy policy = args.Contains("--cnsa2") ? CryptoPolicy.Cnsa2 : CryptoPolicy.Standard;
string[] a = [.. args.Where(x => !x.StartsWith("--", StringComparison.Ordinal))];

string folder = Path.Combine(Path.GetTempPath(), "onecrypto-sample-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(folder);
string filePath, pfxPath, password;
Certificate trusted;
if (a.Length >= 4)
{
    (filePath, pfxPath, password) = (a[0], a[1], a[2]);
    trusted = Crypto.Load(a[3]).Certificates[0];
}
else
{
    using PkiIdentity ca = Pki.CreateCa("Sample CA", policy);
    using PkiIdentity signer = Pki.IssueSigner(ca, "signer@example.org", policy);
    (filePath, pfxPath, password) = (Path.Combine(folder, "report.txt"), Path.Combine(folder, "signer.pfx"), "correct horse");
    File.WriteAllText(filePath, "Quarterly report\n");
    File.WriteAllBytes(pfxPath, signer.ToPkcs12(password));
    trusted = ca.Certificate;
}

byte[] data = File.ReadAllBytes(filePath);

// The two lines.
byte[] signature = Cms.SignDetached(data, pfxPath, password, policy);
SignedDataReport report = Cms.VerifyDetached(signature, data, [trusted], policy: policy);

File.WriteAllBytes(filePath + ".p7s", signature);
SignedData parsed = SignedData.Parse(signature);
Console.WriteLine($"signature algorithm: {parsed.Signers[0].SignatureAlgorithm.Oid}");
// Offline nothing says whether the signer's certificate was revoked, so a good signature from a trusted CA reports RevocationUnknown, never Valid.
Console.WriteLine($"outcome: {report.Outcome}");
foreach (CmsCheck c in report.Signers[0].Checks.Where(c => c.Status != CmsCheckStatus.Passed))
{
    Console.WriteLine($"  {c.Status}: {c.Rule}: {c.Reason}");
}

Directory.Delete(folder, true);
return report.Outcome is VerificationOutcome.Valid or VerificationOutcome.RevocationUnknown ? 0 : 1;
