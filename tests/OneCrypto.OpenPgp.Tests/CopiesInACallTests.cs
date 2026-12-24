using RecursiveAI.OneCrypto.Cli.Sop;
using RecursiveAI.OneCrypto.OpenPgp.Packets;
using RecursiveAI.OneCrypto.OpenPgp.Trust;
using Xunit;
using static RecursiveAI.OneCrypto.OpenPgp.Tests.Crafted;

namespace RecursiveAI.OneCrypto.OpenPgp.Tests;

/// <summary>Certificates with the same primary key given to one call are judged as one.</summary>
public sealed class CopiesInACallTests
{
    private static readonly DateTimeOffset Later = Signed.AddDays(-5);

    private static PgpCertificate Make(string uid = "a") => Generate(uid, PgpKeyProfile.Rfc4880Curve25519);

    private static void Encrypt(IReadOnlyList<PgpCertificate> to, IReadOnlyList<PgpSecretKey>? signers = null) =>
        PgpMessageWriter.Write(new MemoryStream(Data), new MemoryStream(), new PgpWriteOptions { Now = Now, Recipients = to, Signers = signers ?? [] });

    private static byte[] SignWith(PgpCertificate key)
    {
        using PgpSecretKey secret = PgpSecretKey.Unlock(key.FindSigningKey(Signed)!, []);
        var signature = new MemoryStream();
        PgpMessageWriter.SignDetached(new MemoryStream(Data), signature, new PgpWriteOptions { Now = Signed, Signers = [secret] });
        return signature.ToArray();
    }

    private static PgpSignatureResult Verify(byte[] signature, IReadOnlyList<PgpCertificate> certificates) =>
        Assert.Single(Pgp.VerifyDetached(Data, signature, certificates).Signatures);

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void TheNewestSelfSignatureDecidesWhicheverCertificateHoldsIt(bool newerFirst)
    {
        PgpCertificate key = Make();
        using PgpSecretKey primary = PgpSecretKey.Unlock(key.Primary, []);
        PgpCertificate stale = key.ToPublicCertificate();
        PgpCertificate expiring = PgpKeyEditor.SetExpiry(key, primary, Later, Later.AddDays(-1)).ToPublicCertificate();
        PgpCertificate unflagged = PgpKeyEditor.SetKeyFlags(key, primary, PgpKeyUsage.Certify, Later).ToPublicCertificate();
        byte[] signature = SignWith(key);
        Assert.Equal(PgpSignatureStatus.Valid, Verify(signature, [stale, stale]).Status);
        foreach (PgpCertificate newer in new[] { expiring, unflagged })
        {
            PgpCertificate[] both = newerFirst ? [newer, stale] : [stale, newer];
            Assert.Equal(PgpSignatureStatus.KeyNotValid, Verify(signature, both).Status);
        }

        PgpCertificate[] pair = newerFirst ? [expiring, stale] : [stale, expiring];
        Assert.Throws<PgpException>(() => Encrypt(pair));
    }

    [Fact]
    public void ARevocationInAnyListOfTheCallCounts()
    {
        PgpCertificate key = Make(), other = Make("b");
        using PgpSecretKey primary = PgpSecretKey.Unlock(key.Primary, []);
        PgpCertificate revoked = PgpKeyEditor.RevokeKey(key, primary, PgpRevocationReason.Compromised, "x", Later);
        using PgpSecretKey signer = PgpSecretKey.Unlock(key.Primary, []);
        byte[] signature = SignWith(key);

        // The revocation comes with the signer and stops the recipient, and the other way round.
        using PgpSecretKey revokedSigner = PgpSecretKey.Unlock(revoked.Primary, []);
        Assert.Throws<PgpException>(() => Encrypt([key.ToPublicCertificate()], [revokedSigner]));
        Assert.Throws<PgpException>(() => Encrypt([revoked.ToPublicCertificate()], [signer]));
        Assert.Throws<PgpException>(() => Encrypt([other], [revokedSigner]));
        Encrypt([other], [signer]);

        foreach (PgpReadOptions options in new[]
        {
            new PgpReadOptions { Now = Now, Certificates = [key.ToPublicCertificate()], SecretKeys = [revoked] },
            new PgpReadOptions { Now = Now, Certificates = [key.ToPublicCertificate()], ExternalKeys = [revokedSigner] },
        })
        {
            PgpReadResult read = PgpMessageReader.VerifyDetached(new MemoryStream(Data), new MemoryStream(signature), options);
            Assert.Equal(PgpSignatureStatus.KeyNotValid, Assert.Single(read.Signatures).Status);
        }
    }

    [Fact]
    public void TheReportedSignerIsTheCertificateThatWasPassedToVerify()
    {
        PgpCertificate key = Make();
        PgpCertificate published = key.ToPublicCertificate();
        PgpReadResult read = PgpMessageReader.VerifyDetached(new MemoryStream(Data), new MemoryStream(SignWith(key)),
            new PgpReadOptions { Now = Now, Certificates = [published], SecretKeys = [key] });
        PgpSignatureResult result = Assert.Single(read.Signatures);
        Assert.Equal(PgpSignatureStatus.Valid, result.Status);
        Assert.Same(published, result.Signer!.Certificate);
    }

    [Fact]
    public void ACertificateFullOfSignaturesThatDoNotCheckChangesNothing()
    {
        PgpCertificate key = Make(), stranger = Make("b");
        using PgpSecretKey primary = PgpSecretKey.Unlock(key.Primary, []);
        using PgpSecretKey wrong = PgpSecretKey.Unlock(stranger.Primary, []);
        PgpCertificate clean = key.ToPublicCertificate();
        byte[] pk = SignatureEngine.KeyInput(key.Primary.Packet);

        // Revocations that do not check: some claim the primary key, some only another key.
        List<Packet> junk = [];
        foreach (KeyPacket claimed in new[] { key.Primary.Packet, stranger.Primary.Packet })
        {
            SignaturePacket made = Sign(stranger, SignatureType.KeyRevocation, Later, null, [], [], pk);
            byte[] body = made.Body.ToArray();
            byte[] from = stranger.Fingerprint, to = claimed.GetFingerprint();
            for (int at = body.AsSpan().IndexOf(from); at >= 0; at = body.AsSpan().IndexOf(from))
            {
                to.CopyTo(body, at);
                if (from.AsSpan().SequenceEqual(to))
                {
                    break;
                }
            }

            junk.AddRange(Enumerable.Range(0, 400).Select(i =>
            {
                byte[] copy = [.. body];
                copy[^1] ^= (byte)(1 + (i % 200));
                copy[^2] ^= (byte)(i / 200);
                return Packet.Create((byte)PacketTag.Signature, copy);
            }));
        }

        List<Packet> packets = [.. clean.Transferable.Packets];
        packets.InsertRange(1, junk);
        PgpCertificate stuffed = PgpCertificate.FromTransferable(TransferableKey.Parse(packets));
        byte[] signature = SignWith(key);
        foreach (PgpCertificate[] pair in new PgpCertificate[][] { [stuffed, clean], [clean, stuffed] })
        {
            Assert.Equal(PgpSignatureStatus.Valid, Verify(signature, pair).Status);
            Encrypt(pair);
            Assert.True(TrustNetwork.Build(pair, Now).Nodes.Single().IsUsable);
        }
    }

    [Theory]
    [InlineData(PgpHashAlgorithm.Sha1, false)]
    [InlineData(null, true)]
    public void ADesignationWeDoNotAcceptDoesNotHideTheRevocation(PgpHashAlgorithm? hash, bool unknownCritical)
    {
        PgpCertificate victim = Make(), revoker = Make("revoker");
        byte[] pk = SignatureEngine.KeyInput(victim.Primary.Packet);
        SignatureSubpacket[] naming =
        [
            SignatureSubpacket.Create((byte)SubpacketType.RevocationKey, false, (byte[])[0x80, (byte)revoker.Primary.Algorithm, .. revoker.Fingerprint]),
            .. unknownCritical ? [SignatureSubpacket.Create(100, true, new byte[] { 1 })] : Array.Empty<SignatureSubpacket>(),
        ];
        PgpSecretKey by = PgpSecretKey.Unlock(revoker.Primary, []);
        PendingSignature p = KeySignatures.Begin(revoker.Primary.Packet, SignatureType.KeyRevocation, [],
            [SignatureSubpacket.Create((byte)SubpacketType.IssuerFingerprint, false, (byte[])[revoker.Primary.Packet.Version, .. revoker.Fingerprint])],
            Later, AnyHash, null, h => h.Append(pk));
        PgpCertificate revoked = Insert(victim, 1, p.Assemble(SignatureMaterialBuilder.Sign(by, p.Hash, p.Version, p.Digest)));
        revoked = Insert(revoked, 1, Sign(victim, SignatureType.DirectKey, Created, hash, naming, [], pk));

        PgpKeyState state = revoked.Primary.StateAt(Now, [revoker]);
        Assert.True(!state.IsValid || state.Reason!.Contains(Convert.ToHexString(revoker.Fingerprint), StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void EveryArmoredBlockIsRead(bool newline)
    {
        PgpCertificate one = Make(), two = Make("b");
        string first = System.Text.Encoding.ASCII.GetString(one.ExportPublic(true));
        string second = System.Text.Encoding.ASCII.GetString(two.ExportPublic(true));
        string joined = (newline ? first : first.TrimEnd()) + second;
        Assert.Equal(2, PgpCertificate.ParseAll(System.Text.Encoding.ASCII.GetBytes(joined)).Count);

        string broken = first + second.Replace("-----END", "-----", StringComparison.Ordinal);
        Assert.Throws<OpenPgpParseException>(() => PgpCertificate.ParseAll(System.Text.Encoding.ASCII.GetBytes(broken)));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ParseMergesEveryCopyOfTheFirstKey(bool armor)
    {
        PgpCertificate key = Make(), other = Make("b");
        using PgpSecretKey primary = PgpSecretKey.Unlock(key.Primary, []);
        PgpCertificate clean = key.ToPublicCertificate();
        PgpCertificate revoked = PgpKeyEditor.RevokeKey(key, primary, PgpRevocationReason.Compromised, "x", Later).ToPublicCertificate();
        byte[] File(params PgpCertificate[] certificates) => [.. certificates.SelectMany(c => c.ExportPublic(armor))];

        PgpCertificate parsed = PgpCertificate.Parse(File(clean, other, revoked));
        Assert.Equal(clean.Fingerprint, parsed.Fingerprint);
        Assert.False(parsed.Primary.StateAt(Now).IsValid);
        Assert.True(PgpCertificate.Parse(File(clean, other)).Primary.StateAt(Now).IsValid);

        // One certificate keeps its packets, and the same one twice adds nothing.
        Assert.Equal(clean.Export(), PgpCertificate.Parse(File(clean)).Export());
        Assert.Equal(clean.Export(), PgpCertificate.Parse(File(clean, clean)).Export());
        Assert.True(PgpCertificate.Parse((byte[])[.. key.Export(), .. revoked.Export()]).HasSecretKeyMaterial);
    }

    [Fact]
    public void ACertifierRevokedInTheOtherListDoesNotVouch()
    {
        PgpCertificate subject = Make("subject"), ca = Make("ca");
        using PgpSecretKey authority = PgpSecretKey.Unlock(ca.Primary, []);
        PgpCertificate certified = PgpKeyEditor.Certify(subject.ToPublicCertificate(), "subject", authority, Later);
        PgpCertificate revoked = PgpKeyEditor.RevokeKey(ca, authority, PgpRevocationReason.Compromised, "x", Later).ToPublicCertificate();
        Assert.True(PgpUserIds.IsCertified(certified, "subject", [ca.ToPublicCertificate()], Now));

        string directory = Directory.CreateTempSubdirectory("copies").FullName;
        string good = Path.Combine(directory, "ca.cert");
        File.WriteAllBytes(good, ca.ExportPublic());
        int Run(byte[] input) => SopApp.Run(["validate-userid", "subject", good], new SopIo(new MemoryStream(input), new MemoryStream(), TextWriter.Null, static _ => null));
        Assert.Equal(0, Run(certified.Export()));
        Assert.NotEqual(0, Run([.. certified.Export(), .. revoked.Export()]));
        Directory.Delete(directory, true);
    }
}
