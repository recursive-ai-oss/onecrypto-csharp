using System.Text;
using RecursiveAI.OneCrypto.OpenPgp.Packets;
using RecursiveAI.OneCrypto.Policy;

namespace RecursiveAI.OneCrypto.OpenPgp.Tests.Review;

/// <summary>
/// Findings and probes from the review of the post-quantum OpenPGP paths (docs/reviews/pq.md): composite signatures must verify
/// in both components, post-quantum algorithms are bound to key versions, and recipient selection follows the policy.
/// </summary>
public class PqReviewTests
{
    private static readonly DateTimeOffset T0 = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset T1 = T0.AddDays(10);
    private static readonly bool Sweep = Environment.GetEnvironmentVariable("ONECRYPTO_PQ_SWEEP") == "1";

    private static PgpCertificate Generate(PgpKeyProfile p) =>
        PgpKeyGenerator.Generate(new PgpKeyGenerationOptions { Now = T0, Profile = p, UserIds = ["Review <review@example.org>"] });

    private static byte[] Sign(PgpCertificate cert, byte[] data)
    {
        using PgpSecretKey signer = PgpSecretKey.Unlock(cert.Primary, []);
        using var sig = new MemoryStream();
        PgpMessageWriter.SignDetached(new MemoryStream(data), sig, new PgpWriteOptions { Now = T1, Signers = [signer] });
        return sig.ToArray();
    }

    private static PgpSignatureResult Verify(PgpCertificate cert, byte[] data, byte[] signature) =>
        PgpMessageReader.VerifyDetached(new MemoryStream(data), new MemoryStream(signature), new PgpReadOptions { Now = T1, Certificates = [cert] }).Signatures.Single();

    [Theory]
    [InlineData(PgpKeyProfile.Rfc9980Pqc, 64, 3309)]
    [InlineData(PgpKeyProfile.Rfc9980PqcHigh, 114, 4627)]
    public void ACompositeSignatureNeedsBothComponents(PgpKeyProfile profile, int edLength, int mlLength)
    {
        PgpCertificate cert = Generate(profile);
        byte[] data = Encoding.UTF8.GetBytes("composite");
        byte[] good = Sign(cert, data);
        Assert.True(Verify(cert, data, good).IsValid);
        int mlStart = good.Length - mlLength;
        int edStart = mlStart - edLength;

        // Damage one component at a time: the other still verifies on its own, and the signature must be refused anyway (RFC 9980 §5.2.3).
        int stride = Sweep ? 1 : 97;
        for (int i = edStart; i < good.Length; i += i < edStart + 8 || i >= good.Length - 8 ? 1 : stride)
        {
            byte[] bad = (byte[])good.Clone();
            bad[i] ^= 0x01;
            Assert.False(Verify(cert, data, bad).IsValid, $"a flipped bit at {i} (component {(i < mlStart ? "EdDSA" : "ML-DSA")}) was accepted");
        }

        // A splice of the ML-DSA component of a signature over other data keeps both components well formed and must not verify.
        byte[] other = Sign(cert, Encoding.UTF8.GetBytes("other"));
        byte[] spliced = [.. good[..mlStart], .. other[^mlLength..]];
        Assert.False(Verify(cert, data, spliced).IsValid);
        spliced = [.. other[..mlStart], .. good[^mlLength..]];
        Assert.False(Verify(cert, data, spliced).IsValid);
    }

    [Fact]
    public void ASlhDsaSignatureIsRefusedWhenAnyByteChanges()
    {
        PgpCertificate cert = Generate(PgpKeyProfile.Rfc9980SlhDsa128f);
        byte[] data = Encoding.UTF8.GetBytes("slh");
        byte[] good = Sign(cert, data);
        Assert.True(Verify(cert, data, good).IsValid);
        int stride = Sweep ? 1 : 211;
        for (int i = good.Length - 17088; i < good.Length; i += i < good.Length - 17088 + 8 || i >= good.Length - 8 ? 1 : stride)
        {
            byte[] bad = (byte[])good.Clone();
            bad[i] ^= 0x01;
            Assert.False(Verify(cert, data, bad).IsValid, $"a flipped bit at {i} was accepted");
        }
    }

    [Theory]
    [InlineData(PublicKeyAlgorithm.MlKem768X25519, 4, true)]
    [InlineData(PublicKeyAlgorithm.MlKem768X25519, 6, true)]
    [InlineData(PublicKeyAlgorithm.MlKem768X25519, 5, false)]
    [InlineData(PublicKeyAlgorithm.MlKem768X25519, 3, false)]
    [InlineData(PublicKeyAlgorithm.MlKem1024X448, 4, false)]
    [InlineData(PublicKeyAlgorithm.MlKem1024X448, 6, true)]
    [InlineData(PublicKeyAlgorithm.MlDsa65Ed25519, 4, false)]
    [InlineData(PublicKeyAlgorithm.MlDsa87Ed448, 6, true)]
    [InlineData(PublicKeyAlgorithm.SlhDsaShake128f, 4, false)]
    [InlineData(PublicKeyAlgorithm.SlhDsaShake256s, 6, true)]
    [InlineData(PublicKeyAlgorithm.Ed25519, 4, true)]
    public void PostQuantumAlgorithmsAreBoundToKeyVersions(PublicKeyAlgorithm algorithm, byte version, bool allowed) =>
        Assert.Equal(allowed, PqcSessionKeys.KeyVersionAllowed(algorithm, version));

    [Fact]
    public void PostQuantumModeOffPrefersTheClassicalSubkeyButStillReachesAPostQuantumOnlyRecipient()
    {
        PgpCertificate both = Pgp.GenerateKey("A <a@example.org>", PgpKeyProfile.Rfc4880Curve25519PqSubkey);
        PgpCertificate pqOnly = Generate(PgpKeyProfile.Rfc9980Pqc);
        CryptoPolicy off = CryptoPolicy.Standard with { PostQuantum = PostQuantumMode.Off };
        foreach ((CryptoPolicy policy, PgpCertificate cert, PublicKeyAlgorithm expected) in new[]
        {
            (CryptoPolicy.Standard, both, PublicKeyAlgorithm.MlKem768X25519),
            (off, both, PublicKeyAlgorithm.Ecdh),
            (off, pqOnly, PublicKeyAlgorithm.MlKem768X25519),
        })
        {
            using var enc = new MemoryStream();
            PgpMessageWriter.Write(new MemoryStream("x"u8.ToArray()), enc, new PgpWriteOptions { Now = DateTimeOffset.UtcNow, Recipients = [cert], Policy = policy });
            var pkesk = (PublicKeyEncryptedSessionKeyPacket)PacketParser.ParseAll(enc.ToArray()).First(p => p is PublicKeyEncryptedSessionKeyPacket);
            Assert.Equal(expected, pkesk.Algorithm);
        }
    }
}
