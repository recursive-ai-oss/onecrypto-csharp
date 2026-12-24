using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Scanning;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Scan.Tests;

public sealed class CountersignatureTests
{
    [Fact]
    public void ACountersignersAlgorithmsAreListed()
    {
        using ECDsa first = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using RSA second = RSA.Create(2048);
        DateTimeOffset at = new(2026, 12, 4, 0, 0, 0, TimeSpan.Zero);
        using X509Certificate2 a = new CertificateRequest("CN=first", first, HashAlgorithmName.SHA256).CreateSelfSigned(at.AddDays(-1), at.AddDays(30));
        using X509Certificate2 b = new CertificateRequest("CN=second", second, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).CreateSelfSigned(at.AddDays(-1), at.AddDays(30));
        SignedData sd = SignedData.Create("content"u8.ToArray(), [new CmsSignerSpec { Certificate = Certificate.FromX509Certificate2(a), Key = PrivateKey.FromECDsa(first) }]);
        SignedData countered = sd.WithUnsignedAttribute(0, SignedData.CreateCountersignature(sd.Signers[0], new CmsSignerSpec { Certificate = Certificate.FromX509Certificate2(b), Key = PrivateKey.FromRsa(second) }));
        var scanner = new InventoryScanner(new ScanOptions { ReferenceTime = at });
        scanner.ScanBytes("m.p7s", countered.Encoded.ToArray());
        CryptoAsset counter = Assert.Single(scanner.Build().Assets, static x => x.Properties.ContainsKey("countersigns"));
        Assert.Contains(counter.Algorithms, static u => u.Name.StartsWith("RSA", StringComparison.Ordinal));
    }
}
