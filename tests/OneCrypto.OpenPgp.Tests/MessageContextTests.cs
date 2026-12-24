using RecursiveAI.OneCrypto.Fixing;
using RecursiveAI.OneCrypto.Scanning;
using RecursiveAI.OneCrypto.OpenPgp.CertD;
using RecursiveAI.OneCrypto.OpenPgp.Packets;
using RecursiveAI.OneCrypto.Policy;
using static RecursiveAI.OneCrypto.OpenPgp.Tests.Crafted;

namespace RecursiveAI.OneCrypto.OpenPgp.Tests;

/// <summary>Intended recipients (RFC 9580 §5.2.3.36), signatures that stand before their data (§10.3) and local certifications (§5.2.3.19).</summary>
public class MessageContextTests
{
    private static readonly PgpCertificate Sender = Generate("sender", PgpKeyProfile.Rfc4880Curve25519);
    private static readonly PgpCertificate Bob = Generate("bob", PgpKeyProfile.Rfc4880Curve25519);
    private static readonly PgpCertificate Carol = Generate("carol", PgpKeyProfile.Rfc4880Curve25519);

    private static byte[] Bytes(params Packet[] packets)
    {
        using var ms = new MemoryStream();
        PacketParser.Write(packets.ToList(), ms, false);
        return ms.ToArray();
    }

    private static Packet Literal(byte[] data) => Packet.Create((byte)PacketTag.LiteralData, (byte[])[(byte)'b', 0, 0, 0, 0, 0, .. data]);

    private static SignaturePacket Signature(PgpCertificate? intended)
    {
        SignatureSubpacket[] hashed = intended is null ? []
            : [SignatureSubpacket.Create((byte)SubpacketType.IntendedRecipientFingerprint, false, new[] { (byte)4 }.Concat(intended.Fingerprint).ToArray())];
        return Sign(Sender, SignatureType.Binary, Signed, null, hashed, [], Data);
    }

    // One-pass header, data, signature: the usual form.
    private static byte[] OnePass(SignaturePacket s)
    {
        byte[] body = [3, s.SignatureTypeId, (byte)s.Hash, (byte)s.Algorithm, .. Sender.Primary.Packet.GetKeyId(), 1];
        return Bytes(Packet.Create((byte)PacketTag.OnePassSignature, body), Literal(Data), s);
    }

    private static byte[] Encrypt(byte[] packets, PgpCertificate? to, bool hidden = false)
    {
        using var output = new MemoryStream();
        PgpMessageWriter.Write(new MemoryStream(packets), output, new PgpWriteOptions
        {
            Now = Now,
            InnerIsPacketStream = true,
            HiddenRecipients = hidden,
            Recipients = to is null ? [] : [to],
            Passwords = to is null ? ["pw"u8.ToArray()] : [],
        });
        return output.ToArray();
    }

    private static PgpReadResult Read(byte[] message, PgpCertificate? reader = null, bool accept = false) => PgpMessageReader.Read(new MemoryStream(message), null, new PgpReadOptions
    {
        Now = Now,
        Certificates = [Sender],
        SecretKeys = reader is null ? [] : [reader],
        MessagePasswords = ["pw"u8.ToArray()],
        AcceptUnintendedRecipient = accept,
    });

    private static PgpSignatureStatus Status(PgpReadResult r) => Assert.Single(r.Signatures).Status;

    [Fact]
    public void IntendedRecipientSignatureHoldsOnlyWhenEncryptedToThatKey()
    {
        byte[] named = OnePass(Signature(Bob));
        Assert.Equal(PgpSignatureStatus.Valid, Status(Read(Encrypt(named, Bob), Bob)));

        PgpReadResult toCarol = Read(Encrypt(named, Carol), Carol);
        Assert.Equal(PgpSignatureStatus.Rejected, Status(toCarol));
        Assert.Contains("made for someone else", Assert.Single(toCarol.Signatures[0].Reasons));
        Assert.True(toCarol.Signatures[0].NotIntendedRecipient);
        Assert.Equal(PgpSignatureStatus.Rejected, Status(Read(named)));
        Assert.Equal(PgpSignatureStatus.Rejected, Status(Read(Encrypt(named, null))));

        // The session key alone does not say which key the message was encrypted to.
        byte[] sealedForBob = Encrypt(named, Bob);
        PgpReadResult opened = Read(sealedForBob, Bob);
        PgpReadResult bySessionKey = PgpMessageReader.Read(new MemoryStream(sealedForBob), null, new PgpReadOptions
        {
            Now = Now,
            Certificates = [Sender],
            SessionKeysWithCipher = [(opened.SessionKeyCipher!.Value, opened.SessionKey!)],
        });
        Assert.Equal(PgpSignatureStatus.Rejected, Status(bySessionKey));

        using var sigs = new MemoryStream(Bytes(Signature(Bob)));
        PgpReadResult detached = PgpMessageReader.VerifyDetached(new MemoryStream(Data), sigs, new PgpReadOptions { Now = Now, Certificates = [Sender] });
        Assert.Equal(PgpSignatureStatus.Rejected, Status(detached));
    }

    [Fact]
    public void TheReaderCanAcceptASignatureMadeForSomeoneElse()
    {
        byte[] named = OnePass(Signature(Bob));
        foreach (byte[] message in new[] { Encrypt(named, Carol), Encrypt(named, null), named })
        {
            PgpSignatureResult s = Assert.Single(Read(message, Carol, accept: true).Signatures);
            Assert.Equal(PgpSignatureStatus.Valid, s.Status);
            Assert.True(s.NotIntendedRecipient);
        }

        Assert.False(Assert.Single(Read(Encrypt(named, Bob), Bob, accept: true).Signatures).NotIntendedRecipient);

        // Accepting does not reach a signature that does not match its data, and that one is not reported as made for someone else.
        byte[] changed = Bytes(Signature(Bob), Literal("DATA"u8.ToArray()));
        foreach (bool accept in new[] { false, true })
        {
            PgpSignatureResult bad = Assert.Single(Read(changed, accept: accept).Signatures);
            Assert.Equal(PgpSignatureStatus.Invalid, bad.Status);
            Assert.False(bad.NotIntendedRecipient);
        }
    }

    [Fact]
    public void AHiddenRecipientTheSenderDidNotNameIsToldTheSame()
    {
        PgpReadResult r = Read(Encrypt(OnePass(Signature(Bob)), Carol, hidden: true), Carol);
        PgpSignatureResult s = Assert.Single(r.Signatures);
        Assert.Equal(PgpSignatureStatus.Rejected, s.Status);
        Assert.True(s.NotIntendedRecipient);
        Assert.Contains("made for someone else", Assert.Single(s.Reasons));
        Assert.Equal(PgpSignatureStatus.Valid, Status(Read(Encrypt(OnePass(Signature(Bob)), Bob, hidden: true), Bob)));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ReEncryptingSaysWhenASignatureDoesNotNameTheNewRecipient(bool named)
    {
        string dir = Directory.CreateTempSubdirectory("reencrypt-intended-").FullName;
        try
        {
            string message = Path.Combine(dir, "msg.pgp"), key = Path.Combine(dir, "bob.key"), to = Path.Combine(dir, "carol.pub");
            File.WriteAllBytes(message, Encrypt(OnePass(Signature(named ? Bob : null)), Bob));
            File.WriteAllBytes(key, Bob.Export(armor: true));
            File.WriteAllBytes(to, Carol.ExportPublic(armor: true));

            FixRequest Request(bool apply) => new() { Verb = FixVerb.ReEncrypt, Path = message, Now = Now, Apply = apply, DecryptionKey = key, Recipients = [to] };

            FixOutcome preview = Fix.Run(Request(false), new PgpFixHandler());
            Assert.Contains(preview.Result!.Items, i => i.Artefact == "signatures");

            FixOutcome done = Fix.Run(Request(true), new PgpFixHandler());
            Assert.True(done.Ran, done.Refusal);
            Assert.Equal(named, done.Result!.Items.Any(i => i.Artefact == "signatures" && i.Description.Contains("1 of the 1", StringComparison.Ordinal)));
            PgpReadResult read = Read(File.ReadAllBytes(Assert.Single(done.WrittenPaths)), Carol);
            Assert.Equal(named ? PgpSignatureStatus.Rejected : PgpSignatureStatus.Valid, Status(read));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void SignatureWithoutIntendedRecipientsHoldsAnywhere()
    {
        byte[] plain = OnePass(Signature(null));
        Assert.Equal(PgpSignatureStatus.Valid, Status(Read(plain)));
        Assert.Equal(PgpSignatureStatus.Valid, Status(Read(Encrypt(plain, Carol), Carol)));
        Assert.Equal(PgpSignatureStatus.Valid, Status(Read(Encrypt(plain, null))));
    }

    [Fact]
    public void SignatureBeforeTheDataIsVerified()
    {
        SignaturePacket s = Signature(null);
        Assert.Equal(PgpSignatureStatus.Valid, Status(Read(Bytes(s, Literal(Data)))));
        Assert.Equal(PgpSignatureStatus.Invalid, Status(Read(Bytes(s, Literal("DATA"u8.ToArray())))));
        Assert.Equal(PgpSignatureStatus.Valid, Status(Read(Encrypt(Bytes(s, Literal(Data)), Bob), Bob)));

        // Signature Packet, Compressed Message: the signature is over the literal data inside.
        byte[] inner = Bytes(Literal(Data));
        Packet compressed = Packet.Create((byte)PacketTag.CompressedData, (byte[])[0, .. inner]);
        Assert.Equal(PgpSignatureStatus.Valid, Status(Read(Bytes(s, compressed))));

        // Signature Packet, One-Pass Signed Message: both are verified.
        byte[] both = [.. Bytes(s), .. OnePass(Signature(null))];
        Assert.Equal([PgpSignatureStatus.Valid, PgpSignatureStatus.Valid], Read(both).Signatures.Select(r => r.Status));

        Assert.Equal(PgpFailure.MalformedMessage, Assert.Throws<PgpException>(() => Read(Bytes(s, Literal(Data), s))).Failure);
        Assert.Equal(PgpFailure.MalformedMessage, Assert.Throws<PgpException>(() => Read(Bytes(compressed, s))).Failure);
    }

    [Fact]
    public void LocalCertificationsAreKeptByTheDirectoryAndLeftOutOfExports()
    {
        PgpCertificate certified = Certify(Bob, exportable: false);
        PgpCertificate open = Certify(Bob, exportable: true);
        int own = Signatures(Bob.ExportPublic());

        Assert.Equal(own + 1, Signatures(certified.Export()));
        Assert.Equal(own, Signatures(certified.ExportPublic()));
        Assert.Equal(own + 1, Signatures(open.ExportPublic()));

        string dir = Path.Combine(Path.GetTempPath(), "certd-local-" + Guid.NewGuid().ToString("N"));
        try
        {
            CertDirectory store = CertDirectory.Open(dir);
            // The directory is a local store: it keeps them.
            Assert.Equal(own + 1, Signatures(store.Insert(certified.Transferable).Data.ToArray()));

            // What is stored already stays stored.
            Assert.Equal(own + 1, Signatures(store.Insert(Bob.Transferable).Data.ToArray()));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    private static PgpCertificate Certify(PgpCertificate target, bool exportable)
    {
        using PgpSecretKey key = PgpSecretKey.Unlock(Carol.Primary, []);
        return PgpKeyEditor.Certify(target.ToPublicCertificate(), "bob", key, Signed, new PgpCertificationOptions { Exportable = exportable });
    }

    private static int Signatures(byte[] certificate) => PgpCertificate.Parse(certificate).Transferable.Packets.OfType<SignaturePacket>().Count();

    [Fact]
    public void Cnsa2GeneratesOnlyItsOwnKeys()
    {
        PgpCertificate made = PgpKeyGenerator.Generate(new PgpKeyGenerationOptions { Now = Created, UserIds = ["pq"], Policy = CryptoPolicy.Cnsa2 });
        Assert.Equal([PublicKeyAlgorithm.MlDsa87Ed448, PublicKeyAlgorithm.MlKem1024X448], made.Keys.Select(k => k.Algorithm));

        foreach (PgpKeyProfile profile in new[] { PgpKeyProfile.Rfc4880Curve25519, PgpKeyProfile.Rfc9580, PgpKeyProfile.Rfc4880Rsa, PgpKeyProfile.Rfc9980Pqc, PgpKeyProfile.Rfc9980SlhDsa256s })
        {
            PgpException e = Assert.Throws<PgpException>(() =>
                PgpKeyGenerator.Generate(new PgpKeyGenerationOptions { Now = Created, UserIds = ["x"], Profile = profile, Policy = CryptoPolicy.Cnsa2 }));
            Assert.Equal(PgpFailure.PolicyViolation, e.Failure);
        }

        using PgpSecretKey classical = PgpSecretKey.Unlock(Bob.Primary, []);
        foreach (PgpSubkeyKind kind in new[] { PgpSubkeyKind.Encryption, PgpSubkeyKind.PostQuantumEncryption })
        {
            PgpException e = Assert.Throws<PgpException>(() => PgpKeyEditor.AddSubkey(Bob, classical, kind, Signed, null, policy: CryptoPolicy.Cnsa2));
            Assert.Equal(PgpFailure.PolicyViolation, e.Failure);
        }

        using PgpSecretKey pq = PgpSecretKey.Unlock(made.Primary, []);
        PgpCertificate more = PgpKeyEditor.AddSubkey(made, pq, PgpSubkeyKind.PostQuantumEncryption, Signed, null, policy: CryptoPolicy.Cnsa2);
        Assert.Equal(PublicKeyAlgorithm.MlKem1024X448, more.Keys[^1].Algorithm);
    }
}

/// <summary>A detached signature file holds signatures (RFC 9580 §10.4).</summary>
public class DetachedSignatureFileTests
{
    private static PgpReadResult Verify(PgpCertificate signer, string signatureFile) => PgpMessageReader.VerifyDetached(
        new MemoryStream(Crafted.Data), new MemoryStream(System.Text.Encoding.UTF8.GetBytes(signatureFile)), new PgpReadOptions { Now = Crafted.Now, Certificates = [signer] });

    [Fact]
    public void OnlySignatureBlocksMayFollowTheSignature()
    {
        PgpCertificate signer = Crafted.Generate("detached", PgpKeyProfile.Rfc4880Curve25519);
        using var binary = new MemoryStream();
        PacketParser.Write([Crafted.Sign(signer, SignatureType.Binary, Crafted.Signed, null, [], [], Crafted.Data)], binary, false);
        string block = Armor.Encode(ArmorKind.Signature, binary.ToArray());

        foreach (string honest in new[]
        {
            block,
            "Dear all,\n\n" + block + "\nbye, café\n\n",
            block + block,
            block + "  -----BEGIN PGP MESSAGE----- is how one starts\nsee -----BEGIN PGP MESSAGE-----\n",
        })
        {
            Assert.All(Verify(signer, honest).Signatures, r => Assert.Equal(PgpSignatureStatus.Valid, r.Status));
            Assert.NotEmpty(Verify(signer, honest).Signatures);
        }

        foreach (string other in new[] { "PGP SIGNED MESSAGE", "PGP MESSAGE", "PGP PRIVATE KEY BLOCK", "PGP SOMETHING" })
        {
            foreach (string file in new[]
            {
                block + $"-----BEGIN {other}-----\n\npay 100\n",
                block + block + $"text\r\n-----BEGIN {other}-----  \r\n",
                block.Replace("\n", "\r", StringComparison.Ordinal).Replace("\r", "\r\n", StringComparison.Ordinal) + $"x\r-----BEGIN {other}-----",
            })
            {
                Assert.Equal(PgpFailure.MalformedMessage, Assert.Throws<PgpException>(() => Verify(signer, file)).Failure);
            }
        }
    }

    [Fact]
    public void EverySignatureBlockIsReadAndOtherBlocksAreFoundHoweverTheirHeaderIsPadded()
    {
        PgpCertificate signer = Crafted.Generate("detached", PgpKeyProfile.Rfc4880Curve25519);
        PgpCertificate other = Crafted.Generate("other", PgpKeyProfile.Rfc4880Curve25519);
        string Block(PgpCertificate by, byte[] data)
        {
            using var binary = new MemoryStream();
            PacketParser.Write([Crafted.Sign(by, SignatureType.Binary, Crafted.Signed, null, [], [], data)], binary, false);
            return Armor.Encode(ArmorKind.Signature, binary.ToArray());
        }

        string good = Block(signer, Crafted.Data), unknown = Block(other, Crafted.Data), bad = Block(signer, "other data"u8.ToArray());
        PgpSignatureStatus[] Of(string file) => [.. Verify(signer, file).Signatures.Select(s => s.Status)];

        Assert.Equal([PgpSignatureStatus.UnknownKey, PgpSignatureStatus.Valid], Of(unknown + good));
        Assert.Equal([PgpSignatureStatus.Valid, PgpSignatureStatus.Invalid], Of(good + bad));
        foreach (string between in new[] { "\n", "Comment: café\n\n", new string('a', 100_000) + "\n", "a\0b\r\n" })
        {
            Assert.Equal([PgpSignatureStatus.Valid, PgpSignatureStatus.Valid], Of("café\n" + good + between + good + "bye\n"));
        }

        Assert.Equal([PgpSignatureStatus.Valid], Of(good.Insert(good.IndexOf('\n'), new string(' ', 30_000))));

        string header = "-----BEGIN PGP MESSAGE-----";
        foreach (string padding in new[] { new string(' ', 100_000), new string('\t', 5_000) + "\r ", "\0junk", "  \0junk" })
        {
            foreach (string file in new[] { good + header + padding + "\n\nx\n", header + padding + "\n\nx\n" + good })
            {
                Assert.ThrowsAny<Exception>(() => Verify(signer, file));
            }
        }

        Assert.Equal(PgpFailure.LimitExceeded, Assert.Throws<PgpException>(() => Verify(signer, string.Concat(Enumerable.Repeat(good, 257)))).Failure);
        Assert.Equal(256, Verify(signer, string.Concat(Enumerable.Repeat(good, 256))).Signatures.Count);
    }

    [Fact]
    public void PublicKeyBlocksAfterTheSignatureAreIgnored()
    {
        PgpCertificate signer = Crafted.Generate("detached", PgpKeyProfile.Rfc4880Curve25519);
        PgpCertificate other = Crafted.Generate("other", PgpKeyProfile.Rfc4880Curve25519);
        static string Block(ArmorKind kind, params Packet[] packets)
        {
            using var binary = new MemoryStream();
            PacketParser.Write(packets.ToList(), binary, false);
            return Armor.Encode(kind, binary.ToArray());
        }

        string good = Block(ArmorKind.Signature, Crafted.Sign(signer, SignatureType.Binary, Crafted.Signed, null, [], [], Crafted.Data));
        string others = Block(ArmorKind.Signature, Crafted.Sign(other, SignatureType.Binary, Crafted.Signed, null, [], [], Crafted.Data));
        string own = System.Text.Encoding.ASCII.GetString(signer.ExportPublic(armor: true));
        string foreign = System.Text.Encoding.ASCII.GetString(other.ExportPublic(armor: true));

        foreach (string file in new[] { good + own, good + foreign + "bye\n", good + foreign + own, (good + foreign).Replace("\n", "\r\n", StringComparison.Ordinal) })
        {
            PgpReadResult r = Verify(signer, file);
            Assert.Equal(PgpSignatureStatus.Valid, Assert.Single(r.Signatures).Status);
            Assert.True(r.IgnoredPublicKeyBlocks > 0);
        }

        Assert.Equal(0, Verify(signer, good).IgnoredPublicKeyBlocks);

        // The key in the file is not used: a signature by it stays unknown.
        Assert.Equal(PgpSignatureStatus.UnknownKey, Assert.Single(Verify(signer, others + foreign).Signatures).Status);

        // A key block hides nothing that follows it.
        PgpReadResult both = Verify(signer, good + foreign + others);
        Assert.Equal([PgpSignatureStatus.Valid, PgpSignatureStatus.UnknownKey], both.Signatures.Select(s => s.Status));
        Assert.Equal(1, both.IgnoredPublicKeyBlocks);

        string message = Block(ArmorKind.Message, Packet.Create((byte)PacketTag.LiteralData, (byte[])[(byte)'b', 0, 0, 0, 0, 0, .. Crafted.Data]));
        foreach (string file in new[]
        {
            foreign + good,
            good + foreign + message,
            good + message.Replace("PGP MESSAGE", "PGP PUBLIC KEY BLOCK", StringComparison.Ordinal),
            good + System.Text.Encoding.ASCII.GetString(other.Export(armor: true)),
            good + foreign.Replace("PUBLIC KEY BLOCK", "PRIVATE KEY BLOCK", StringComparison.Ordinal),
            good + "x\r" + foreign,
        })
        {
            Assert.ThrowsAny<Exception>(() => Verify(signer, file));
        }
    }
}
