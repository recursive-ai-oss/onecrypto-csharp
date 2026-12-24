using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Fixing;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Fix.Tests;

/// <summary>A detached signature of an empty file is re-signed like any other.</summary>
public sealed class ReSignEmptyFileTests
{
    [Fact]
    public void AnEmptyFileIsContentAndOnlyTheDefaultValueIsNone()
    {
        DateTimeOffset now = Workdir.Now;
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Certificate cert = CertificateBuilder.CreateSelfSigned(new CertificateOptions
        {
            Subject = DistinguishedName.Parse("CN=Me"),
            NotBefore = now.AddDays(-5),
            NotAfter = now.AddDays(300),
            Extensions = [Extension.Create(new KeyUsageExtension(KeyUsages.DigitalSignature), critical: true)],
        }, X509Signer.FromECDsa(ecdsa));
        ISigningKey key = PrivateKey.FromECDsa(ecdsa);
        byte[] message = SignedData.Create(ReadOnlySpan<byte>.Empty, [new CmsSignerSpec { Certificate = cert, Key = key, SigningTime = now.AddDays(-1) }],
            new SignedDataOptions { Detached = true }).Encoded.ToArray();

        FixResult result = CmsFix.ReSign(message, cert, key, new ReSignOptions { Now = now, DetachedContent = Array.Empty<byte>() });
        Assert.NotNull(result);

        FixException none = Assert.Throws<FixException>(() => CmsFix.ReSign(message, cert, key, new ReSignOptions { Now = now }));
        Assert.Equal(FixFailure.MissingInput, none.Failure);
    }
}
