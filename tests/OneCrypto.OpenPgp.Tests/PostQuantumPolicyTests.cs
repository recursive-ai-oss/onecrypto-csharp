using System.Text;
using RecursiveAI.OneCrypto.OpenPgp.Packets;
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
        Assert.Equal(PgpKeyProfile.Rfc4880Curve25519, PgpKeyGenerator.ProfileFor(CryptoPolicy.Standard));
        Assert.Equal(PgpKeyProfile.Rfc4880Curve25519, PgpKeyGenerator.ProfileFor(CryptoPolicy.Strict));
        Assert.Equal(PgpKeyProfile.Rfc9980PqcHigh, PgpKeyGenerator.ProfileFor(CryptoPolicy.Cnsa2));
        Assert.Equal(PgpKeyProfile.Rfc4880Curve25519, PgpKeyGenerator.ProfileFor(CryptoPolicy.Standard with { PostQuantum = PostQuantumMode.Off }));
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

    [Theory]
    [InlineData(PgpKeyProfile.Rfc4880Curve25519, 4)]
    [InlineData(PgpKeyProfile.Rfc9580, 6)]
    [InlineData(PgpKeyProfile.Rfc9580Ed448, 6)]
    public void AnExistingKeyGainsAPostQuantumEncryptionSubkeyThatIsPreferred(PgpKeyProfile profile, int version)
    {
        PgpCertificate key = Generate(profile);
        using PgpSecretKey primary = PgpSecretKey.Unlock(key.Primary, []);
        PgpCertificate more = PgpKeyEditor.AddSubkey(key, primary, PgpSubkeyKind.PostQuantumEncryption, T0.AddDays(1), null);
        PgpKey pq = more.Keys[^1];
        Assert.Equal(profile == PgpKeyProfile.Rfc9580Ed448 ? PublicKeyAlgorithm.MlKem1024X448 : PublicKeyAlgorithm.MlKem768X25519, pq.Algorithm);
        Assert.Equal((byte)version, pq.Packet.Version);
        PgpCertificate pub = PgpCertificate.Parse(more.ExportPublic(armor: true));
        using var enc = new MemoryStream();
        PgpMessageWriter.Write(new MemoryStream("pq"u8.ToArray()), enc, new PgpWriteOptions { Now = T1, Recipients = [pub] });
        using var dec = new MemoryStream();
        PgpMessageReader.Read(new MemoryStream(enc.ToArray()), dec, new PgpReadOptions { Now = T1, SecretKeys = [more] });
        Assert.Equal("pq", Encoding.UTF8.GetString(dec.ToArray()));
        // Only the post-quantum subkey can open it: the same message is refused by the key without it.
        Assert.ThrowsAny<PgpException>(() => PgpMessageReader.Read(new MemoryStream(enc.ToArray()), new MemoryStream(), new PgpReadOptions { Now = T1, SecretKeys = [key] }));
    }

    [Fact]
    public void APostQuantumSubkeyIsUsedUnlessTheRecipientOptsOut()
    {
        Assert.DoesNotContain(Pgp.GenerateKey("B <b@example.org>").Keys, k => k.Algorithm == PublicKeyAlgorithm.MlKem768X25519);
        PgpCertificate key = Pgp.GenerateKey("A <a@example.org>", PgpKeyProfile.Rfc4880Curve25519PqSubkey);
        Assert.Contains(key.Keys, k => k.Algorithm == PublicKeyAlgorithm.MlKem768X25519);
        Assert.Contains(key.Keys, k => k.Algorithm == PublicKeyAlgorithm.Ecdh);
        foreach ((IReadOnlyList<PgpCertificate> classical, PublicKeyAlgorithm used) in new (IReadOnlyList<PgpCertificate>, PublicKeyAlgorithm)[] { ([], PublicKeyAlgorithm.MlKem768X25519), ([key], PublicKeyAlgorithm.Ecdh) })
        {
            using var enc = new MemoryStream();
            PgpMessageWriter.Write(new MemoryStream("x"u8.ToArray()), enc, new PgpWriteOptions { Now = DateTimeOffset.UtcNow, Recipients = [key], ClassicalOnlyRecipients = classical });
            PgpPacketAlgorithms(enc.ToArray(), out PublicKeyAlgorithm alg);
            Assert.Equal(used, alg);
        }
    }

    private static void PgpPacketAlgorithms(byte[] message, out PublicKeyAlgorithm algorithm)
    {
        var pkesk = (PublicKeyEncryptedSessionKeyPacket)Packets.PacketParser.ParseAll(message).First(p => p is PublicKeyEncryptedSessionKeyPacket);
        algorithm = pkesk.Algorithm;
    }
}
