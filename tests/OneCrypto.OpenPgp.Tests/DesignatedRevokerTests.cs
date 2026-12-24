using RecursiveAI.OneCrypto.OpenPgp.Packets;
using RecursiveAI.OneCrypto.Policy;
using Xunit;
using static RecursiveAI.OneCrypto.OpenPgp.Tests.Crafted;

namespace RecursiveAI.OneCrypto.OpenPgp.Tests;

/// <summary>Designated revokers (RFC 9580 §5.2.3.23).</summary>
public sealed class DesignatedRevokerTests
{
    public enum Namer
    {
        Nobody,
        HashedSubpacket,
        UnhashedSubpacket,
    }

    private static SignatureSubpacket RevocationKey(PgpCertificate revoker) =>
        SignatureSubpacket.Create((byte)SubpacketType.RevocationKey, false, (byte[])[0x80, (byte)revoker.Primary.Algorithm, .. revoker.Fingerprint]);

    // The victim with a direct-key signature that names the revoker (or does not), then optionally a revocation signed by signedBy.
    private static PgpCertificate Victim(PgpCertificate victim, PgpCertificate revoker, Namer namer, PgpCertificate? signedBy, byte reason = 2, bool subkey = false)
    {
        byte[] pk = SignatureEngine.KeyInput(victim.Primary.Packet);
        SignatureSubpacket name = RevocationKey(revoker);
        PgpCertificate result = Insert(victim, 1, Sign(victim, SignatureType.DirectKey, Created, null,
            namer == Namer.HashedSubpacket ? [name] : [], namer == Namer.UnhashedSubpacket ? [name] : [], pk));
        if (signedBy is null)
        {
            return result;
        }

        SignatureSubpacket[] why = [SignatureSubpacket.Create((byte)SubpacketType.ReasonForRevocation, false, new[] { reason })];
        SignatureSubpacket[] issuer = [SignatureSubpacket.Create((byte)SubpacketType.IssuerFingerprint, false, (byte[])[revoker.Primary.Packet.Version, .. revoker.Fingerprint])];
        // The issuer fingerprint in the unhashed area is only a hint; the one the signing helper adds names whoever signed, so a claim by another
        // signer is written without it.
        PgpSecretKey key = PgpSecretKey.Unlock(signedBy.Primary, []);
        byte[][] parts = subkey ? [pk, SignatureEngine.KeyInput(victim.Keys[1].Packet)] : [pk];
        PendingSignature p = KeySignatures.Begin(signedBy.Primary.Packet, subkey ? SignatureType.SubkeyRevocation : SignatureType.KeyRevocation, why, issuer,
            Created.AddDays(20), AnyHash, null, h =>
            {
                foreach (byte[] part in parts)
                {
                    h.Append(part);
                }
            });
        SignaturePacket revocation = p.Assemble(SignatureMaterialBuilder.Sign(key, p.Hash, p.Version, p.Digest));
        var list = result.Transferable.Packets.ToList();
        list.Insert(subkey ? list.Count : 1, revocation);
        return Rebuild(list);
    }

    private static PgpSignatureStatus Verify(PgpCertificate signer, params PgpCertificate[] certificates) => Check(signer, certificates).Status;

    private static PgpSignatureResult Check(PgpCertificate signer, params PgpCertificate[] certificates)
    {
        byte[] signature = Pgp.SignDetached(Data, signer, time: new At(Signed));
        return Assert.Single(Pgp.VerifyDetached(Data, signature, certificates, time: new At(Now)).Signatures);
    }

    [Theory]
    [InlineData(PgpKeyProfile.Rfc9580)]
    [InlineData(PgpKeyProfile.Rfc9580V4)]
    public void ADesignatedRevokerRevokesTheKey(PgpKeyProfile profile)
    {
        PgpCertificate alice = Generate("alice", profile), revoker = Generate("revoker", profile);
        PgpCertificate named = Victim(alice, revoker, Namer.HashedSubpacket, null);
        PgpCertificate revoked = Victim(alice, revoker, Namer.HashedSubpacket, revoker);

        Assert.True(named.Primary.StateAt(Now).IsValid);
        Assert.Null(named.Primary.StateAt(Now).Reason);
        Assert.Equal(PgpSignatureStatus.Valid, Verify(alice, named));

        Assert.Equal(PgpSignatureStatus.KeyNotValid, Verify(alice, revoked, revoker));
        Assert.False(revoked.Primary.StateAt(Now, [revoker]).IsValid);
        Assert.False(revoked.Keys[1].StateAt(Now, [revoker]).IsValid);
        Assert.Null(revoked.FindSigningKey(Now, [revoker]));
        Assert.Throws<PgpException>(() => Encrypt(revoked, revoker));

        // Without the revoker's certificate the key stays as it was, and the state and the result say what could not be checked.
        string name = Convert.ToHexString(revoker.Fingerprint);
        foreach (PgpKey key in revoked.Keys)
        {
            Assert.True(key.StateAt(Now).IsValid);
            Assert.Contains(name, key.StateAt(Now).Reason, StringComparison.Ordinal);
        }

        Assert.NotNull(revoked.FindSigningKey(Now));
        Encrypt(revoked);
        PgpSignatureResult result = Check(alice, revoked);
        Assert.Equal(PgpSignatureStatus.Valid, result.Status);
        Assert.Contains(result.Reasons, r => r.Contains(name, StringComparison.Ordinal));
    }

    private static void Encrypt(PgpCertificate recipient, params PgpCertificate[] revokers)
    {
        using var output = new MemoryStream();
        PgpMessageWriter.Write(new MemoryStream(Data), output, new PgpWriteOptions { Now = Now, Recipients = [recipient], RevokerCertificates = revokers });
    }

    [Fact]
    public void ASoftRevocationByADesignatedRevokerKeepsEarlierSignatures()
    {
        PgpCertificate alice = Generate("alice", PgpKeyProfile.Rfc9580), revoker = Generate("revoker", PgpKeyProfile.Rfc9580);
        PgpCertificate revoked = Victim(alice, revoker, Namer.HashedSubpacket, revoker, reason: 1);
        Assert.Equal(PgpSignatureStatus.Valid, Verify(alice, revoked, revoker));
        Assert.False(revoked.Primary.StateAt(Now, [revoker]).IsValid);
    }

    [Fact]
    public void ADesignatedRevokerRevokesASubkey()
    {
        PgpCertificate alice = Generate("alice", PgpKeyProfile.Rfc9580), revoker = Generate("revoker", PgpKeyProfile.Rfc9580);
        PgpCertificate revoked = Victim(alice, revoker, Namer.HashedSubpacket, revoker, subkey: true);
        Assert.True(revoked.Primary.StateAt(Now, [revoker]).IsValid);
        Assert.False(revoked.Keys[1].StateAt(Now, [revoker]).IsValid);
        Assert.True(revoked.Keys[1].StateAt(Now).IsValid);
    }

    [Theory]
    [InlineData(Namer.Nobody)]
    [InlineData(Namer.UnhashedSubpacket)]
    public void OnlyARevokerTheOwnerNamedMayRevoke(Namer namer)
    {
        PgpCertificate alice = Generate("alice", PgpKeyProfile.Rfc9580), other = Generate("other", PgpKeyProfile.Rfc9580);
        PgpCertificate certificate = Victim(alice, other, namer, other);
        Assert.True(certificate.Primary.StateAt(Now).IsValid);
        Assert.Equal(PgpSignatureStatus.Valid, Verify(alice, certificate, other));
    }

    [Fact]
    public void ARevocationTheNamedRevokerDidNotSignIsIgnoredWhenItsKeyIsAtHand()
    {
        PgpCertificate alice = Generate("alice", PgpKeyProfile.Rfc9580), revoker = Generate("revoker", PgpKeyProfile.Rfc9580), stranger = Generate("stranger", PgpKeyProfile.Rfc9580);
        Assert.Equal(PgpSignatureStatus.Valid, Verify(alice, Victim(alice, revoker, Namer.HashedSubpacket, stranger), revoker));
    }

    [Fact]
    public void ARevocationByARevokerWithARefusedKeyIsReportedAsUnchecked()
    {
        DateTimeOffset t0 = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        PgpCertificate key = PgpKeyGenerator.Generate(new PgpKeyGenerationOptions { Now = t0, Profile = PgpKeyProfile.Rfc4880Curve25519, UserIds = ["a"] });
        using PgpSecretKey primary = PgpSecretKey.Unlock(key.Primary, []);

        // An RSA revoker over 16,384 bits: no platform verifies with it.
        byte[] modulus = new byte[2051];
        Array.Fill(modulus, (byte)0xC5);
        byte[] body = [4, 0, 0, 0, 1, 1, 0x40, 0x18, .. modulus, 0, 17, 1, 0, 1];
        PgpCertificate revoker = PgpCertificate.Parse(Packet.Create((byte)PacketTag.PublicKey, body).ToArray());
        byte[] fingerprint = revoker.Fingerprint;

        SignaturePacket designation = KeySignatures.Make(primary, SignatureType.DirectKey,
            [SignatureSubpacket.Create((byte)SubpacketType.RevocationKey, false, new byte[] { 0x80, 1 }.Concat(fingerprint).ToArray())],
            t0, CryptoPolicy.Standard, SignatureEngine.KeyInput(key.Primary.Packet));
        byte[] revocation = [4, 0x20, 1, 8, 0, 29, 5, 2, 0x69, 0x55, 0xB9, 0, 22, 33, 4, .. fingerprint, 0, 0, 0, 0, 0, 8, 0xFF];
        List<Packet> packets = [.. key.ToPublicCertificate().Transferable.Packets];
        packets.InsertRange(1, [designation, Packet.Create((byte)PacketTag.Signature, revocation)]);
        PgpCertificate cert = PgpCertificate.FromTransferable(TransferableKey.Parse(packets));

        PgpKeyState state = cert.Primary.StateAt(t0.AddDays(1), [revoker]);
        Assert.True(state.IsValid);
        Assert.Contains("could not be checked", state.Reason, StringComparison.Ordinal);
    }
}
