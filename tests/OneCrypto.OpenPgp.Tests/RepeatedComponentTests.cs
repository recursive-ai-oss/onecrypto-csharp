using RecursiveAI.OneCrypto.Cli.Sop;
using RecursiveAI.OneCrypto.OpenPgp.CertD;
using RecursiveAI.OneCrypto.OpenPgp.Packets;
using RecursiveAI.OneCrypto.OpenPgp.Trust;

namespace RecursiveAI.OneCrypto.OpenPgp.Tests;

/// <summary>A subkey or User ID that a certificate carries more than once is judged once, with the signatures of all copies.</summary>
public class RepeatedComponentTests
{
    private static readonly DateTimeOffset T0 = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset T1 = T0.AddDays(10);
    private static readonly DateTimeOffset At = T0.AddDays(20);
    private const string Alice = "Alice <alice@example.org>";
    private static readonly byte[] Data = [1, 2, 3];

    private static PgpCertificate Generate(string uid = Alice) =>
        PgpKeyGenerator.Generate(new PgpKeyGenerationOptions { Now = T0, Profile = PgpKeyProfile.Rfc4880Curve25519, UserIds = [uid] });

    private static PgpCertificate Make(IEnumerable<Packet> packets) => PgpCertificate.FromTransferable(TransferableKey.Parse(packets.ToList()));

    private static List<Packet> Component(PgpCertificate c, Func<Packet, bool> head)
    {
        List<Packet> all = [.. c.Transferable.Packets];
        return [.. all.Skip(all.FindIndex(p => head(p))).TakeWhile(static (p, i) => i == 0 || p is SignaturePacket)];
    }

    private static bool IsSubkey(Packet p, byte[] fingerprint) => p is KeyPacket { IsSubkey: true } k && k.GetFingerprint().SequenceEqual(fingerprint);

    private static void Encrypt(PgpCertificate to) =>
        PgpMessageWriter.Write(new MemoryStream(Data), new MemoryStream(), new PgpWriteOptions { Now = At, Recipients = [to] });

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ARevokedSubkeyStaysRevokedWhereverItsCopiesStand(bool revokedFirst)
    {
        PgpCertificate key = Generate();
        using PgpSecretKey primary = PgpSecretKey.Unlock(key.Primary, []);
        PgpCertificate full = PgpKeyEditor.AddSubkey(key, primary, PgpSubkeyKind.Signing, T0, null);
        byte[] encryption = full.Keys[1].Fingerprint;
        byte[] signing = full.Keys[2].Fingerprint;
        var signature = new MemoryStream();
        using (PgpSecretKey signer = PgpSecretKey.Unlock(full.Keys[2], []))
        {
            PgpMessageWriter.SignDetached(new MemoryStream(Data), signature, new PgpWriteOptions { Now = T1.AddDays(1), Signers = [signer] });
        }

        PgpCertificate revoked = PgpKeyEditor.RevokeSubkey(full, primary, encryption, PgpRevocationReason.Compromised, "x", T1);
        revoked = PgpKeyEditor.RevokeSubkey(revoked, primary, signing, PgpRevocationReason.Compromised, "x", T1).ToPublicCertificate();
        PgpCertificate clean = full.ToPublicCertificate();
        (PgpCertificate first, PgpCertificate second) = revokedFirst ? (revoked, clean) : (clean, revoked);
        PgpCertificate both = Make([.. first.Transferable.Packets, .. Component(second, p => IsSubkey(p, encryption)), .. Component(second, p => IsSubkey(p, signing))]);

        Assert.Equal(3, both.Keys.Count);
        Assert.False(both.FindKey(encryption)!.StateAt(At).IsValid);
        Assert.False(both.FindKey(both.Keys[2].KeyId)!.StateAt(At).IsValid);
        Assert.Equal(PgpFailure.KeyCannotPerform, Assert.Throws<PgpException>(() => Encrypt(both)).Failure);
        Assert.False(AutocryptRecommender.CanEncrypt(both.Export(), At));
        PgpReadResult result = Pgp.VerifyDetached(Data, signature.ToArray(), [both]);
        Assert.Equal(PgpSignatureStatus.KeyNotValid, Assert.Single(result.Signatures).Status);

        // Certificates from a directory or a key server are judged the same way, and so is what sop is given.
        var directory = CertDirectory.Open(Path.Combine(Path.GetTempPath(), "rep-" + Guid.NewGuid().ToString("N")));
        PgpCertificate stored = PgpCertificate.FromTransferable(directory.Insert(both.Transferable).ReadKey());
        Assert.False(stored.FindKey(encryption)!.StateAt(At).IsValid);
        DiscoveredKeys found = KeyDiscovery.ForAddress(both.Export(), "alice@example.org");
        Assert.False(Assert.Single(found.Certificates).FindKey(encryption)!.StateAt(At).IsValid);
        string path = Path.Combine(Path.GetTempPath(), "rep-" + Guid.NewGuid().ToString("N") + ".cert");
        File.WriteAllBytes(path, both.Export());
        using var output = new MemoryStream();
        Assert.NotEqual(0, SopApp.Run(["encrypt", path], new SopIo(new MemoryStream(Data), output, TextWriter.Null, static _ => null)));
        File.Delete(path);

        // Reading and writing keeps every packet.
        Assert.Equal(both.Export(), PgpCertificate.Parse(both.Export()).Export());
        Assert.Equal(5, both.Transferable.Packets.OfType<KeyPacket>().Count());

        // Removing the subkey removes every copy of it.
        Assert.Null(PgpKeyEditor.RemoveSubkey(both, encryption).FindKey(encryption));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ARevokedUserIdStaysRevokedAndAWithdrawnCertificationStaysWithdrawn(bool revokedFirst)
    {
        PgpCertificate key = Generate();
        using PgpSecretKey primary = PgpSecretKey.Unlock(key.Primary, []);
        PgpCertificate ca = Generate("ca");
        using PgpSecretKey authority = PgpSecretKey.Unlock(ca.Primary, []);
        PgpCertificate certified = PgpKeyEditor.Certify(key.ToPublicCertificate(), Alice, authority, T1);
        PgpCertificate withdrawn = PgpKeyEditor.RevokeCertification(certified, Alice, authority, PgpRevocationReason.None, "x", T1.AddHours(1));
        PgpCertificate revoked = PgpKeyEditor.RevokeUserId(key, primary, Alice, PgpRevocationReason.UserIdNoLongerValid, "x", T1).ToPublicCertificate();

        PgpCertificate Both(PgpCertificate with, PgpCertificate without)
        {
            (PgpCertificate first, PgpCertificate second) = revokedFirst ? (with, without) : (without, with);
            List<Packet> packets = [.. first.Transferable.Packets];
            packets.InsertRange(packets.FindIndex(static p => p is KeyPacket { IsSubkey: true }), Component(second, static p => p is UserIdPacket));
            return Make(packets);
        }

        PgpCertificate uid = Both(revoked, key.ToPublicCertificate());
        Assert.False(PgpUserIds.HasSelfSignature(uid, Alice, At));
        Assert.False(uid.Primary.StateAt(At).IsValid);

        PgpCertificate authorityPublic = ca.ToPublicCertificate();
        Assert.True(PgpUserIds.IsCertified(certified, Alice, [authorityPublic], At));
        PgpCertificate certification = Both(withdrawn, certified);
        Assert.False(PgpUserIds.IsCertified(certification, Alice, [authorityPublic], At));
        Assert.Equal(
            TrustNetwork.Build([withdrawn, authorityPublic], At).Certifications.Count,
            TrustNetwork.Build([certification, authorityPublic], At).Certifications.Count);
    }

    [Fact]
    public void ACopyWithTheSecretPartKeepsItAndACopyWithBadSignaturesChangesNothing()
    {
        PgpCertificate key = Generate();
        byte[] subkey = key.Keys[1].Fingerprint;
        List<Packet> binding = Component(key.ToPublicCertificate(), p => IsSubkey(p, subkey));
        byte[] body = binding[1].Body.ToArray();
        body[^1] ^= 1;
        binding[1] = Packet.Create((byte)PacketTag.Signature, body);

        // The public copy, with a signature that does not check, stands before the secret one.
        List<Packet> packets = [.. key.Transferable.Packets];
        packets.InsertRange(packets.FindIndex(p => IsSubkey(p, subkey)), binding);
        PgpCertificate both = Make(packets);

        Assert.Equal(2, both.Keys.Count);
        Assert.IsType<SecretKeyPacket>(both.Keys[1].Packet);
        Assert.Equal(key.Keys[1].StateAt(At), both.Keys[1].StateAt(At));
        var message = new MemoryStream();
        PgpMessageWriter.Write(new MemoryStream(Data), message, new PgpWriteOptions { Now = At, Recipients = [both] });
        var plain = new MemoryStream();
        Pgp.Decrypt(new MemoryStream(message.ToArray()), plain, both);
        Assert.Equal(Data, plain.ToArray());

        PgpCertificate changed = PgpKeyEditor.SetPassword(both, [], "new"u8.ToArray());
        Assert.All(changed.Transferable.Packets.OfType<SecretKeyPacket>(), static p => Assert.True(p.Protection.IsProtected));
    }

    private static SopIo Io(byte[] input, Stream output) => new(new MemoryStream(input), output, TextWriter.Null, static _ => null);

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ARevocationInAnyCertificateOfTheCallCounts(bool revokedFirst)
    {
        PgpCertificate key = Generate();
        using PgpSecretKey primary = PgpSecretKey.Unlock(key.Primary, []);
        PgpCertificate full = PgpKeyEditor.AddSubkey(key, primary, PgpSubkeyKind.Signing, T0, null);
        byte[] encryption = full.Keys[1].Fingerprint;
        byte[] signing = full.Keys[2].Fingerprint;
        var signature = new MemoryStream();
        using (PgpSecretKey signer = PgpSecretKey.Unlock(full.Keys[2], []))
        {
            PgpMessageWriter.SignDetached(new MemoryStream(Data), signature, new PgpWriteOptions { Now = T1.AddDays(1), Signers = [signer] });
        }

        PgpCertificate clean = full.ToPublicCertificate();
        PgpCertificate ca = Generate("ca");
        using PgpSecretKey authority = PgpSecretKey.Unlock(ca.Primary, []);
        PgpCertificate certified = PgpKeyEditor.Certify(clean, Alice, authority, T1);
        PgpCertificate[] Pair(PgpCertificate revoked, PgpCertificate other) => revokedFirst ? [revoked, other] : [other, revoked];
        PgpSignatureStatus Verify(IReadOnlyList<PgpCertificate> certs) => Assert.Single(Pgp.VerifyDetached(Data, signature.ToArray(), certs).Signatures).Status;
        void EncryptTo(IReadOnlyList<PgpCertificate> certs) =>
            PgpMessageWriter.Write(new MemoryStream(Data), new MemoryStream(), new PgpWriteOptions { Now = At, Recipients = certs });

        Assert.Equal(PgpSignatureStatus.Valid, Verify([clean, clean]));

        PgpCertificate subkeys = PgpKeyEditor.RevokeSubkey(full, primary, encryption, PgpRevocationReason.Compromised, "x", T1);
        subkeys = PgpKeyEditor.RevokeSubkey(subkeys, primary, signing, PgpRevocationReason.Compromised, "x", T1).ToPublicCertificate();
        PgpCertificate whole = PgpKeyEditor.RevokeKey(full, primary, PgpRevocationReason.Compromised, "x", T1).ToPublicCertificate();
        PgpCertificate user = PgpKeyEditor.RevokeUserId(full, primary, Alice, PgpRevocationReason.UserIdNoLongerValid, "x", T1).ToPublicCertificate();
        foreach (PgpCertificate revoked in new[] { subkeys, whole, user })
        {
            Assert.Equal(PgpSignatureStatus.KeyNotValid, Verify(Pair(revoked, clean)));
            Assert.Throws<PgpException>(() => EncryptTo(Pair(revoked, clean)));
            var directory = Directory.CreateTempSubdirectory("rep").FullName;
            string one = Path.Combine(directory, "one.cert");
            string two = Path.Combine(directory, "two.cert");
            File.WriteAllBytes(one, Pair(revoked, clean)[0].Export());
            File.WriteAllBytes(two, Pair(revoked, clean)[1].Export());
            using var output = new MemoryStream();
            Assert.NotEqual(0, SopApp.Run(["encrypt", one, two], Io(Data, output)));
            string sig = Path.Combine(directory, "data.sig");
            File.WriteAllBytes(sig, signature.ToArray());
            Assert.NotEqual(0, SopApp.Run(["verify", sig, one, two], Io(Data, output)));
            Directory.Delete(directory, true);
        }

        // A certification of a revoked User ID, and a revoked certifier.
        PgpCertificate authorityPublic = ca.ToPublicCertificate();
        PgpCertificate revokedAuthority = PgpKeyEditor.RevokeKey(ca, authority, PgpRevocationReason.Compromised, "x", T1).ToPublicCertificate();
        Assert.False(PgpUserIds.IsCertified(certified, Alice, Pair(revokedAuthority, authorityPublic), At));
        Assert.False(TrustNetwork.Build(Pair(whole, clean), At).Nodes.Single().IsUsable);

        // Another certificate full of signatures that do not check breaks nothing.
        SignaturePacket revocation = subkeys.Transferable.Subkeys[0].Signatures.Single(static s => s.Type == SignatureType.SubkeyRevocation);
        byte[] body = revocation.Body.ToArray();
        List<Packet> junk = [.. Enumerable.Range(0, 600).Select(i =>
        {
            byte[] copy = [.. body];
            copy[^1] ^= (byte)(1 + (i % 200));
            copy[^2] ^= (byte)(i / 200);
            return Packet.Create((byte)PacketTag.Signature, copy);
        })];
        List<Packet> packets = [.. clean.Transferable.Packets];
        packets.InsertRange(packets.Count, junk);
        packets.InsertRange(1, junk);
        PgpCertificate stuffed = Make(packets);
        Assert.Equal(PgpSignatureStatus.Valid, Verify(Pair(stuffed, clean)));
        EncryptTo(Pair(stuffed, clean));
        Assert.True(TrustNetwork.Build(Pair(stuffed, clean), At).Nodes.Single().IsUsable);
    }
}
