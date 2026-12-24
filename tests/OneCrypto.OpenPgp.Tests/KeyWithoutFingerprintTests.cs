using System.Buffers.Binary;
using RecursiveAI.OneCrypto.OpenPgp.CertD;
using RecursiveAI.OneCrypto.OpenPgp.Packets;
using static RecursiveAI.OneCrypto.OpenPgp.Tests.Crafted;

namespace RecursiveAI.OneCrypto.OpenPgp.Tests;

/// <summary>
/// The version 4 fingerprint hashes the public body behind a two-octet length (RFC 9580 §5.5.4.2), so a longer key has none; a version 3
/// fingerprint covers the RSA values, so an unknown algorithm has none there either.
/// </summary>
public class KeyWithoutFingerprintTests
{
    private const byte UnknownAlgorithm = 99;

    // A public key or subkey whose body is exactly this long.
    private static Packet Key(PacketTag tag, byte version, int bodyLength, byte fill = 1)
    {
        byte[] body = new byte[bodyLength];
        body.AsSpan().Fill(fill);
        body[0] = version;
        BinaryPrimitives.WriteUInt32BigEndian(body.AsSpan(1), 1000);
        int at = version <= 3 ? 7 : 5;
        if (version <= 3)
        {
            body.AsSpan(5, 2).Clear();
        }

        body[at] = UnknownAlgorithm;
        if (version >= 5)
        {
            BinaryPrimitives.WriteUInt32BigEndian(body.AsSpan(6), (uint)(bodyLength - 10));
        }

        return Packet.Create((byte)tag, body);
    }

    private static PgpCertificate Original() => Generate("a", PgpKeyProfile.Rfc4880Curve25519);

    private static byte[] Bytes(IEnumerable<Packet> packets)
    {
        using var ms = new MemoryStream();
        PacketParser.Write(packets.ToList(), ms, false);
        return ms.ToArray();
    }

    [Fact]
    public void SuchASubkeyIsKeptAndTakesNoPartInAnything()
    {
        PgpCertificate good = Original();
        PgpCertificate pub = good.ToPublicCertificate();
        byte[] bytes = Bytes([.. pub.Transferable.Packets, Key(PacketTag.PublicSubkey, 4, 70_000), Key(PacketTag.PublicSubkey, 4, 70_000, 2)]);
        PgpCertificate cert = PgpCertificate.Parse(bytes);
        Assert.Equal(pub.Keys.Count, cert.Keys.Count);
        Assert.Equal(2, cert.SkippedSubkeys.Count);
        Assert.Equal(bytes, cert.Export());
        Assert.Null(cert.FindKey(new byte[20]));

        using PgpSecretKey signer = PgpSecretKey.Unlock(good.FindSigningKey(Signed)!, []);
        var signature = new MemoryStream();
        PgpMessageWriter.SignDetached(new MemoryStream(Data), signature, new PgpWriteOptions { Now = Signed, Signers = [signer] });
        Assert.Equal(PgpSignatureStatus.Valid, Assert.Single(Pgp.VerifyDetached(Data, signature.ToArray(), [cert, pub]).Signatures).Status);
        PgpMessageWriter.Write(new MemoryStream(Data), new MemoryStream(), new PgpWriteOptions { Now = Signed, Recipients = [cert, pub] });

        int packets = cert.Transferable.Packets.Count;
        Assert.Equal(packets, PgpKeyEditor.Merge(cert, cert).Transferable.Packets.Count);
        Assert.Equal(packets, PgpCertificate.Parse((byte[])[.. bytes, .. bytes]).Transferable.Packets.Count);

        string path = Path.Combine(Path.GetTempPath(), "certd-" + Guid.NewGuid().ToString("N"));
        try
        {
            var directory = CertDirectory.Open(path);
            directory.Insert(cert.Transferable);
            directory.Insert(cert.Transferable);
            Assert.Equal(bytes, directory.Get(cert.Primary.Packet.FingerprintHex.ToLowerInvariant())!.Data.ToArray());
        }
        finally
        {
            Directory.Delete(path, true);
        }
    }

    [Theory]
    [InlineData(4, 70_000)]
    [InlineData(4, 65_536)]
    [InlineData(3, 32)]
    public void SuchAPrimaryKeyIsATypedParseError(byte version, int length)
    {
        PgpCertificate pub = Original().ToPublicCertificate();
        Assert.Throws<OpenPgpParseException>(() => PgpCertificate.ParseAll(Bytes([Key(PacketTag.PublicKey, version, length), .. pub.Transferable.Packets.Skip(1)])));
    }

    [Fact]
    public void TheLongestBodyWithAFingerprintIsStillAKey()
    {
        var subkey = Assert.IsType<PublicKeyPacket>(Key(PacketTag.PublicSubkey, 4, 65_535));
        Assert.Equal(20, subkey.GetFingerprint().Length);
        Assert.IsType<PublicKeyPacket>(Key(PacketTag.PublicSubkey, 6, 70_000));
    }

    [Fact]
    public void AVersion4SignatureOverALongVersion6KeyDoesNotCrash()
    {
        var key = Assert.IsType<PublicKeyPacket>(Key(PacketTag.PublicKey, 6, 70_000));
        Assert.True(SignatureEngine.KeyInput(key, 4).Length > 70_000);
    }

    // Edits and merges put their signatures with the component they belong to, not behind a subkey that is only carried along.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ARevocationStaysWithItsKeyBesideASubkeyThatIsOnlyCarried(bool withUserId)
    {
        PgpCertificate key = Original();
        using PgpSecretKey primary = PgpSecretKey.Unlock(key.Primary, []);
        byte[] subkey = key.Keys[^1].Fingerprint;
        Packet carried = Key(PacketTag.PublicSubkey, 4, 70_000);
        PgpCertificate cert = PgpCertificate.Parse(Bytes([.. key.ToPublicCertificate().Transferable.Packets, carried]));

        PgpCertificate revoked = PgpKeyEditor.RevokeSubkey(cert, primary, subkey, PgpRevocationReason.Compromised, "x", Signed);
        Assert.False(revoked.FindKey(subkey)!.StateAt(Now).IsValid);
        Assert.Single(revoked.SkippedSubkeys);
        Assert.False(PgpKeyEditor.Merge(cert, revoked).FindKey(subkey)!.StateAt(Now).IsValid);

        if (!withUserId)
        {
            var packets = cert.Transferable.Packets;
            cert = PgpCertificate.Parse(Bytes([packets[0], carried]));
        }

        revoked = PgpKeyEditor.RevokeKey(cert, primary, PgpRevocationReason.Compromised, "x", Signed);
        Assert.Contains(revoked.Transferable.DirectSignatures, static s => s.Type == SignatureType.KeyRevocation);
    }
}
