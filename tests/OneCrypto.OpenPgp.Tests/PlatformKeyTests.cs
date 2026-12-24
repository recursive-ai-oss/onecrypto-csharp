using RecursiveAI.OneCrypto.OpenPgp;
using RecursiveAI.OneCrypto.OpenPgp.Packets;
using RecursiveAI.OneCrypto.OpenPgp.Trust;

namespace RecursiveAI.OneCrypto.OpenPgp.Tests;

// Public keys in received data that a platform may be unable to import (RSA of 16384 bits on macOS, a DSA key beyond any platform's size): checking a
// signature with one says no, or reports with PgpException that it cannot be checked.
public class PlatformKeyTests
{
    private static byte[] Mpi(int bits)
    {
        byte[] v = System.Security.Cryptography.RandomNumberGenerator.GetBytes(bits / 8);
        v[0] |= 0x80;
        v[^1] |= 1;
        return [(byte)(bits >> 8), (byte)bits, .. v];
    }

    private static void Check(byte algorithm, byte[] keyFields, byte[] signatureFields)
    {
        var key = (KeyPacket)Packet.Create(6, (byte[])[4, 0x60, 0, 0, 0, algorithm, .. keyFields]);
        byte[] digest = new byte[32];
        // Version 4 binary signature over SHA-256, no subpackets, the leftmost two octets of the digest (RFC 9580 section 5.2.3).
        var signature = (SignaturePacket)Packet.Create(2, (byte[])[4, 0, algorithm, 8, 0, 0, 0, 0, 0, 0, .. signatureFields]);

        bool valid = false;
        Exception? thrown = Record.Exception(() => valid = SignatureEngine.VerifyDigest(key, signature, digest));

        Assert.False(valid);
        if (thrown is not null)
        {
            Assert.Equal(PgpFailure.Unsupported, Assert.IsType<PgpException>(thrown).Failure);
        }
    }

    [Fact]
    public void ALargeRsaKey() => Check(1, [.. Mpi(16384), 0, 17, 1, 0, 1], Mpi(16376));

    [Theory]
    [InlineData(2048, 256)]
    [InlineData(16384, 256)]
    public void ADsaKey(int p, int q) => Check(17, [.. Mpi(p), .. Mpi(q), .. Mpi(p), .. Mpi(p)], [.. Mpi(q - 8), .. Mpi(q - 8)]);

    // A DSA key whose parameters do not belong together, named as the issuer of a certification: the platform refuses it, and the certification does not count.
    [Fact]
    public void ACertificationByAnUnusableDsaKeyDoesNotCount()
    {
        const string Uid = "Target <target@example.org>";
        var at = new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero);
        PgpCertificate target = PgpKeyGenerator.Generate(new PgpKeyGenerationOptions { Now = at.AddDays(-30), Profile = PgpKeyProfile.Rfc4880Curve25519, UserIds = [Uid] }).ToPublicCertificate();
        var key = (KeyPacket)Packet.Create(6, (byte[])[4, 0x60, 0, 0, 0, 17, .. Mpi(2048), .. Mpi(160), 0, 2, 2, .. Mpi(2056)]);
        PgpCertificate issuer = PgpCertificate.FromTransferable(TransferableKey.Parse([key, Packet.Create(13, "Issuer <issuer@example.org>"u8.ToArray())]));

        // A version 4 positive certification over SHA-256 with a creation time and the issuer fingerprint (RFC 9580 section 5.2), carrying the right
        // digest prefix, so that the check reaches the key.
        uint created = (uint)at.AddDays(-1).ToUnixTimeSeconds();
        byte[] hashed = [5, 2, (byte)(created >> 24), (byte)(created >> 16), (byte)(created >> 8), (byte)created, 22, 33, 4, .. key.GetFingerprint()];
        SignaturePacket Certification(byte first, byte second) =>
            (SignaturePacket)Packet.Create(2, (byte[])[4, 0x13, 17, 8, 0, (byte)hashed.Length, .. hashed, 0, 0, first, second, .. Mpi(152), .. Mpi(152)]);
        byte[] digest = SignatureEngine.Digest(
            Certification(0, 0), SignatureEngine.KeyInput(target.Transferable.Primary), SignatureEngine.UserIdInput(target.Transferable.Users[0].Identity));
        List<Packet> packets = [.. target.Transferable.Packets];
        packets.Insert(packets.FindIndex(p => p.TagId == 13) + 2, Certification(digest[0], digest[1]));
        PgpCertificate certified = PgpCertificate.FromTransferable(TransferableKey.Parse(packets));

        Assert.False(PgpUserIds.IsCertified(certified, Uid, [issuer], at));

        TrustNetwork network = TrustNetwork.Build([certified, issuer], at);
        Assert.False(WebOfTrust.Authenticate(network, [Convert.ToHexString(issuer.Fingerprint)], Convert.ToHexString(certified.Fingerprint), Uid).IsAuthenticated);
    }
}
