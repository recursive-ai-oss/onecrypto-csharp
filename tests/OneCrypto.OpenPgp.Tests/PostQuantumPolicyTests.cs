using System.Text;
using RecursiveAI.OneCrypto.Policy;
using Xunit;

namespace RecursiveAI.OneCrypto.OpenPgp.Tests;

public class PostQuantumPolicyTests
{
    private static readonly DateTimeOffset T0 = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset T1 = T0.AddDays(10);

    private static PgpCertificate Generate(PgpKeyProfile p) =>
        PgpKeyGenerator.Generate(new PgpKeyGenerationOptions { Now = T0, Profile = p, UserIds = ["Alice <alice@example.org>"] });

    [Fact]
    public void TheProfileFollowsThePolicy()
    {
        Assert.Equal(PgpKeyProfile.Rfc9980Pqc, PgpKeyGenerator.ProfileFor(CryptoPolicy.Standard));
        Assert.Equal(PgpKeyProfile.Rfc9980Pqc, PgpKeyGenerator.ProfileFor(CryptoPolicy.Strict));
        Assert.Equal(PgpKeyProfile.Rfc9980PqcHigh, PgpKeyGenerator.ProfileFor(CryptoPolicy.Cnsa2));
        Assert.Equal(PgpKeyProfile.Rfc9580, PgpKeyGenerator.ProfileFor(CryptoPolicy.Standard with { PostQuantum = PostQuantumMode.Off }));
    }

    [Fact]
    public void AClassicalSignatureIsNotedAsQuantumVulnerableAndAPostQuantumOneIsNot()
    {
        foreach ((PgpKeyProfile profile, bool noted) in new[] { (PgpKeyProfile.Rfc9580, true), (PgpKeyProfile.Rfc9980SlhDsa128f, false) })
        {
            PgpCertificate key = Generate(profile);
            using PgpSecretKey signer = PgpSecretKey.Unlock(key.Primary, []);
            using var sig = new MemoryStream();
            PgpMessageWriter.SignDetached(new MemoryStream("data"u8.ToArray()), sig, new PgpWriteOptions { Now = T1, Signers = [signer] });
            PgpReadResult r = PgpMessageReader.VerifyDetached(new MemoryStream("data"u8.ToArray()), new MemoryStream(sig.ToArray()), new PgpReadOptions { Now = T1, Certificates = [key] });
            PgpSignatureResult one = r.Signatures.Single();
            Assert.True(one.IsValid);
            Assert.Equal(noted, one.Reasons.Any(x => x.Contains("key.quantum-vulnerable", StringComparison.Ordinal)));
        }
    }

    [Fact]
    public void PostQuantumOnlyRefusesAClassicalRecipient()
    {
        PgpCertificate classical = Generate(PgpKeyProfile.Rfc9580);
        using var enc = new MemoryStream();
        var ex = Assert.Throws<PgpException>(() => PgpMessageWriter.Write(new MemoryStream("x"u8.ToArray()), enc, new PgpWriteOptions { Now = T1, Recipients = [classical], Policy = CryptoPolicy.Cnsa2 }));
        Assert.Equal(PgpFailure.PolicyViolation, ex.Failure);
        // The same recipient is fine under the hybrid default.
        PgpMessageWriter.Write(new MemoryStream("x"u8.ToArray()), enc, new PgpWriteOptions { Now = T1, Recipients = [classical] });
    }
}
