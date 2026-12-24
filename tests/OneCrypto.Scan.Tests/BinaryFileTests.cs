using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Cli.Scan;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Scanning;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Scan.Tests;

/// <summary>A binary file is read as what it is, whatever text stands in one of its fields.</summary>
public sealed class BinaryFileTests
{
    [Theory]
    [InlineData("CERTIFICATE")]
    [InlineData("PGP PUBLIC KEY BLOCK")]
    public void ADerCertificateWithABeginLineInsideIsReadAsDer(string label)
    {
        var at = new DateTimeOffset(2026, 12, 4, 0, 0, 0, TimeSpan.Zero);
        var value = new Asn1Writer();
        value.WriteOctetString(Encoding.ASCII.GetBytes($"\n-----BEGIN {label}-----\nAAAA\n-----END {label}-----\n"));
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Certificate certificate = CertificateBuilder.CreateSelfSigned(new CertificateOptions
        {
            Subject = DistinguishedName.Parse("CN=Partner"), NotBefore = at.AddDays(-5), NotAfter = at.AddDays(300),
            Extensions = [Extension.Create("1.3.6.1.4.1.99999.1", false, value.Encode())],
        }, X509Signer.FromECDsa(key));
        string dir = Path.Combine(Path.GetTempPath(), "onecrypto-binary-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            File.WriteAllBytes(Path.Combine(dir, "partner.cer"), certificate.Encoded.ToArray());
            var scanner = new InventoryScanner(new ScanOptions { ReferenceTime = at, Detectors = ScanCommand.Detectors() });
            scanner.ScanPath(dir);
            InventoryReport report = scanner.Build();
            Assert.Empty(report.Issues);
            Assert.Contains("Partner", Assert.Single(report.Assets).Name, StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    [Fact]
    public void KeyLikeTextInsideAQuotedFieldIsNotTheKeyOfALine()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var quotedKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        SshPublicKey real = SshPublicKey.FromPublicKeyInfo(X509Signer.FromECDsa(key).PublicKey);
        string quoted = SshPublicKey.FromPublicKeyInfo(X509Signer.FromECDsa(quotedKey).PublicKey).ToAuthorizedKey(string.Empty);
        string dir = Path.Combine(Path.GetTempPath(), "onecrypto-quoted-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            File.WriteAllText(Path.Combine(dir, "authorized_keys"), $"command=\"echo \\\" {quoted}\",no-pty {real.ToAuthorizedKey("me")}\n");
            File.WriteAllText(Path.Combine(dir, "allowed_signers"), $"me@example.test namespaces=\"git,a\\\"b\" {real.ToAuthorizedKey(string.Empty)}\n");
            var scanner = new InventoryScanner(new ScanOptions { ReferenceTime = new DateTimeOffset(2026, 12, 4, 0, 0, 0, TimeSpan.Zero), Detectors = ScanCommand.Detectors() });
            scanner.ScanPath(dir);
            InventoryReport report = scanner.Build();
            Assert.Empty(report.Issues);
            Assert.Equal(2, report.Assets.Count);
            Assert.All(report.Assets, a => Assert.Equal(real.Fingerprint, a.Properties["fingerprint"]));
            Assert.Equal("git,a\"b", report.Assets.Single(static a => a.Format == "ssh-allowed-signer").Properties["namespaces"]);
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }
}
