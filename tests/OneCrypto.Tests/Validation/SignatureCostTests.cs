using System.Security.Cryptography;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.X509;
using static OneCrypto.Tests.Validation.RNode;

namespace OneCrypto.Tests.Validation;

// Signature checks are limited by what they cost, and the cost depends on the key.
public class SignatureCostTests
{
    [Theory]
    [InlineData(2048, 65537, 1)]
    [InlineData(4096, 65537, 1)]
    [InlineData(4096, 3, 1)]
    [InlineData(8192, 65537, 4)]
    [InlineData(16384, 65537, 16)]
    [InlineData(8192, 0x7fffffff, 15)]
    [InlineData(16384, 0x7fffffff, 57)]
    public void AnRsaCheckCostsWhatItsKeyMakesIt(int modulusBits, long exponent, int units)
    {
        PublicKeyInfo key = UnheldRsaKey.Create(modulusBits, exponent);
        Assert.Equal(units, SignatureBudget.Units(key, modulusBits / 8, 0));
        // A signature of another length is refused before any arithmetic.
        Assert.Equal(1, SignatureBudget.Units(key, (modulusBits / 8) - 1, 0));
    }

    [Fact]
    public void SignedDataAddsAUnitForEachFull256KiB()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP521);
        PublicKeyInfo ec = PublicKeyInfo.FromAsymmetricAlgorithm(key);
        Assert.Equal(1, SignatureBudget.Units(ec, 132, (256 * 1024) - 1));
        Assert.Equal(5, SignatureBudget.Units(ec, 132, 1024 * 1024));
    }

    [Fact]
    public void ACheckThatDoesNotFitIsNotCharged()
    {
        var budget = new SignatureBudget();
        Assert.True(budget.TryCharge(16, 20));
        Assert.False(budget.TryCharge(5, 20));
        Assert.True(budget.TryCharge(4, 20));
        Assert.False(budget.TryCharge(1, 20));
        Assert.Equal(20, budget.Used);
    }

    // Certificates of the issuer's name with keys that are dear to use, ahead of the issuer and with its key identifier: the issuer is still tried first.
    [Fact]
    public void DearKeysUnderTheIssuersNameDoNotUseUpItsChecks()
    {
        using var caKey = RSA.Create(4096);
        using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        X509Signer caSigner = X509Signer.FromRsa(caKey, HashAlgorithmName.SHA256);
        using RNode root = Make("Root", null, true);
        var name = DistinguishedName.FromString("CN=CA");
        Certificate Issue(PublicKeyInfo key, params Extension[] extensions) => CertificateBuilder.Create(
            new CertificateOptions { Subject = name, PublicKey = key, NotBefore = Now.AddYears(-1), NotAfter = Now.AddYears(1), Extensions = extensions },
            root.Certificate, root.Signer);
        Certificate ca = Issue(PublicKeyInfo.FromAsymmetricAlgorithm(caKey), CaBasic, CaUsage);
        Extension identifier = ca.Extensions.Single(x => x.Oid == KnownOids.SubjectKeyIdentifier);
        Certificate[] others = [.. Enumerable.Range(0, 8).Select(_ => Issue(UnheldRsaKey.Create(4096, 0x7fffffff), CaBasic, CaUsage, identifier))];
        Certificate leaf = CertificateBuilder.Create(
            new CertificateOptions { Subject = DistinguishedName.FromString("CN=leaf"), PublicKey = PublicKeyInfo.FromAsymmetricAlgorithm(leafKey), NotBefore = Now.AddYears(-1), NotAfter = Now.AddYears(1) },
            ca, caSigner);

        ValidationReport r = PathValidator.Validate(leaf, new ValidationOptions
        {
            TrustAnchors = [TrustAnchor.FromCertificate(root.Certificate)],
            Intermediates = [.. others, ca],
            ReferenceTime = Now,
            Limits = new ValidationLimits { MaxSignatureChecks = 8 },
        });
        Assert.True(r.IsValid, r.ToString());
    }

    [Fact]
    public void ALongChainPassesAtTheDefaults()
    {
        var chain = new List<RNode> { Make("Root", null, true) };
        for (int i = 1; i <= 12; i++)
        {
            chain.Add(Make("CA " + i, chain[^1], true));
        }

        chain.Add(Make("leaf", chain[^1], false));
        ValidationReport r = PathValidator.Validate(chain[^1].Certificate, new ValidationOptions
        {
            TrustAnchors = [TrustAnchor.FromCertificate(chain[0].Certificate)],
            Intermediates = [.. chain.Skip(1).SkipLast(1).Select(n => n.Certificate)],
            ReferenceTime = Now,
        });
        chain.ForEach(n => n.Dispose());
        Assert.True(r.IsValid, r.ToString());
        Assert.False(r.LimitReached);
    }
}
