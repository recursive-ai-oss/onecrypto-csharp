using System.Text;
using RecursiveAI.OneCrypto.Fixing;
using RecursiveAI.OneCrypto.OpenPgp;
using RecursiveAI.OneCrypto.OpenPgp.Packets;
using RecursiveAI.OneCrypto.Scanning;

namespace RecursiveAI.OneCrypto.Fix.Tests;

public sealed class PgpFixTests
{
    private static readonly DateTimeOffset Now = Workdir.Now;

    private static PgpCertificate Key(string uid) => Pgp.GenerateKey(uid, password: null, time: new FixedTime(Now.AddDays(-10)));

    private sealed class FixedTime(DateTimeOffset t) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => t;
    }

    private static byte[] Encrypt(byte[] plaintext, PgpCertificate to, bool armor)
    {
        using var o = new MemoryStream();
        PgpMessageWriter.Write(new MemoryStream(plaintext), o, new PgpWriteOptions { Now = Now, Recipients = [to], Armor = armor });
        return o.ToArray();
    }

    private static FixRequest Request(Workdir w, string file, string key, string recipient, bool apply = true) => new()
    {
        AllowUnencryptedKey = true, Verb = FixVerb.ReEncrypt,
        Path = w.File(file),
        Now = Now,
        Apply = apply,
        DecryptionKey = w.File(key),
        Recipients = [w.File(recipient)],
    };

    private static (Workdir W, PgpCertificate A, PgpCertificate B, byte[] Plain) Setup(bool armor)
    {
        var w = new Workdir();
        PgpCertificate a = Key("Alice <alice@example.test>");
        PgpCertificate b = Key("Bob <bob@example.test>");
        byte[] plain = new byte[300_000];
        new Random(7).NextBytes(plain);
        File.WriteAllBytes(w.File("alice.key"), a.Export(armor: true));
        File.WriteAllBytes(w.File("bob.pub"), b.ExportPublic(armor: true));
        File.WriteAllBytes(w.File("msg.pgp"), Encrypt(plain, a, armor));
        return (w, a, b, plain);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AMessageIsOpenedWithTheOldKeyAndEncryptedToTheNewRecipient(bool armor)
    {
        (Workdir w, _, PgpCertificate b, byte[] plain) = Setup(armor);
        using (w)
        {
            byte[] before = File.ReadAllBytes(w.File("msg.pgp"));
            FixOutcome o = Fixing.Fix.Run(Request(w, "msg.pgp", "alice.key", "bob.pub"), new PgpFixHandler());
            Assert.True(o.Ran, o.Refusal);
            Assert.Equal(before, File.ReadAllBytes(w.File("msg.pgp")));
            using var plainOut = new MemoryStream();
            using FileStream opened1 = File.OpenRead(w.File("msg.pq.pgp"));
            PgpReadResult r = PgpMessageReader.Read(opened1, plainOut, new PgpReadOptions { Now = Now, SecretKeys = [b] });
            Assert.True(r.WasEncrypted);
            Assert.Equal(plain, plainOut.ToArray());
            Assert.False(File.Exists(w.File("msg.pq.pgp.partial")));
        }
    }

    [Theory]
    [InlineData(CompressionAlgorithm.Uncompressed)]
    [InlineData(CompressionAlgorithm.Zlib)]
    public void ASignedAndEncryptedMessageIsStillSignedInsideAfterReEncrypting(CompressionAlgorithm compression)
    {
        using var w = new Workdir();
        PgpCertificate a = Key("Alice <alice@example.test>");
        PgpCertificate b = Key("Bob <bob@example.test>");
        PgpCertificate signer = Key("Signer <signer@example.test>");
        byte[] plain = new byte[200_000];
        new Random(11).NextBytes(plain);
        using (PgpSecretKey s = PgpSecretKey.Unlock(signer.FindSigningKey(Now)!))
        using (var o = new MemoryStream())
        {
            PgpMessageWriter.Write(new MemoryStream(plain), o, new PgpWriteOptions { Now = Now, Recipients = [a], Signers = [s], Compression = compression });
            File.WriteAllBytes(w.File("msg.pgp"), o.ToArray());
        }

        File.WriteAllBytes(w.File("alice.key"), a.Export(armor: true));
        File.WriteAllBytes(w.File("bob.pub"), b.ExportPublic(armor: true));
        FixOutcome outcome = Fixing.Fix.Run(Request(w, "msg.pgp", "alice.key", "bob.pub"), new PgpFixHandler());
        Assert.True(outcome.Ran, outcome.Refusal);
        Assert.Contains(outcome.Result!.Items, i => i.Artefact == "inner-message");

        using var plainOut = new MemoryStream();
        using FileStream opened2 = File.OpenRead(w.File("msg.pq.pgp"));
        PgpReadResult r = PgpMessageReader.Read(opened2, plainOut, new PgpReadOptions { Now = Now, SecretKeys = [b], Certificates = [signer.ToPublicCertificate()] });
        Assert.True(r.WasEncrypted);
        Assert.Equal(plain, plainOut.ToArray());
        PgpSignatureResult sig = Assert.Single(r.Signatures);
        Assert.True(sig.IsValid, string.Join("; ", sig.Reasons));

        // The old recipient can no longer open it.
        using FileStream opened3 = File.OpenRead(w.File("msg.pq.pgp"));
        Assert.Throws<PgpException>(() => PgpMessageReader.Read(opened3, Stream.Null, new PgpReadOptions { Now = Now, SecretKeys = [a] }));
    }

    [Fact]
    public void ADamagedMessageLeavesNoOutputAndAWrongKeyIsATypedRefusal()
    {
        (Workdir w, _, _, _) = Setup(armor: false);
        using (w)
        {
            byte[] msg = File.ReadAllBytes(w.File("msg.pgp"));
            msg[^20] ^= 0x01;
            File.WriteAllBytes(w.File("damaged.pgp"), msg);
            FixOutcome bad = Fixing.Fix.Run(Request(w, "damaged.pgp", "alice.key", "bob.pub"), new PgpFixHandler());
            Assert.False(bad.Ran);
            Assert.Equal(FixFailure.IntegrityFailure, bad.Failure);
            Assert.False(File.Exists(w.File("damaged.pq.pgp")));
            Assert.False(File.Exists(w.File("damaged.pq.pgp.partial")));

            File.WriteAllBytes(w.File("carol.key"), Key("Carol <carol@example.test>").Export(armor: true));
            FixOutcome wrong = Fixing.Fix.Run(Request(w, "msg.pgp", "carol.key", "bob.pub"), new PgpFixHandler());
            Assert.False(wrong.Ran);
            Assert.Equal(FixFailure.WrongKey, wrong.Failure);
            Assert.False(File.Exists(w.File("msg.pq.pgp")));
        }
    }

    [Fact]
    public void ADetachedSignatureGainsASecondSignatureAndBothVerify()
    {
        using var w = new Workdir();
        PgpCertificate a = Key("Alice <alice@example.test>");
        PgpCertificate b = Key("Bob <bob@example.test>");
        byte[] content = Encoding.UTF8.GetBytes("release 1.0");
        using (PgpSecretKey s = PgpSecretKey.Unlock(a.FindSigningKey(Now)!))
        using (var sig = new MemoryStream())
        {
            PgpMessageWriter.SignDetached(new MemoryStream(content), sig, new PgpWriteOptions { Now = Now, Signers = [s], Armor = true });
            File.WriteAllBytes(w.File("rel.asc"), sig.ToArray());
        }

        File.WriteAllBytes(w.File("rel.txt"), content);
        File.WriteAllBytes(w.File("alice.pub"), a.ExportPublic(armor: true));
        File.WriteAllBytes(w.File("bob.key"), b.Export(armor: true));
        var request = new FixRequest { AllowUnencryptedKey = true, Verb = FixVerb.ReSign, Path = w.File("rel.asc"), Now = Now, Apply = true, DetachedContent = w.File("rel.txt"), SignerKey = w.File("bob.key"), VerifyCertificates = [w.File("alice.pub")] };
        FixOutcome o = Fixing.Fix.Run(request, new PgpFixHandler());
        Assert.True(o.Ran, o.Refusal);
        using FileStream opened4 = File.OpenRead(w.File("rel.pq.asc"));
        PgpReadResult r = PgpMessageReader.VerifyDetached(new MemoryStream(content), opened4, new PgpReadOptions { Now = Now, Certificates = [a.ToPublicCertificate(), b.ToPublicCertificate()] });
        Assert.Equal(2, r.Signatures.Count(static s => s.IsValid));

        // A changed content makes the original invalid: refused. Windows can't delete a file that is still open.
        opened4.Dispose();
        File.WriteAllText(w.File("rel.txt"), "release 1.1");
        File.Delete(w.File("rel.pq.asc"));
        FixOutcome refused = Fixing.Fix.Run(request, new PgpFixHandler());
        Assert.False(refused.Ran);
        Assert.Equal(FixFailure.InvalidOriginal, refused.Failure);
    }

    [Fact]
    public void ASubkeyIsAddedToAnExistingKeyAndMessagesCanThenBeSentToIt()
    {
        (Workdir w, _, _, byte[] plain) = Setup(armor: true);
        using (w)
        {
            byte[] before = File.ReadAllBytes(w.File("bob.pub"));
            File.WriteAllBytes(w.File("bob.key"), Key("Bob <bob@example.test>").Export(armor: true));
            FixOutcome o = Fixing.Fix.Run(new FixRequest { AllowUnencryptedKey = true, Verb = FixVerb.Rotate, Path = w.File("bob.key"), Now = Now, Apply = true, Target = FixTarget.X25519MlKem768 }, new PgpFixHandler());
            Assert.True(o.Ran, o.Refusal);
            PgpCertificate updated = PgpCertificate.Parse(File.ReadAllBytes(w.File("bob.pq.key")));
            Assert.Contains(updated.Keys, k => k.Algorithm == RecursiveAI.OneCrypto.OpenPgp.Packets.PublicKeyAlgorithm.MlKem768X25519);
            Assert.False(File.Exists(w.File("bob.key.partial")));
            Assert.Equal(before, File.ReadAllBytes(w.File("bob.pub")));

            // The message moves to the new public certificate and opens with the new secret key.
            FixOutcome re = Fixing.Fix.Run(Request(w, "msg.pgp", "alice.key", "bob.pq.pub.key"), new PgpFixHandler());
            Assert.True(re.Ran, re.Refusal);
            using var outp = new MemoryStream();
            using FileStream opened5 = File.OpenRead(w.File("msg.pq.pgp"));
            PgpMessageReader.Read(opened5, outp, new PgpReadOptions { Now = Now, SecretKeys = [updated] });
            Assert.Equal(plain, outp.ToArray());

            FixOutcome again = Fixing.Fix.Run(new FixRequest { AllowUnencryptedKey = true, Verb = FixVerb.Rotate, Path = w.File("bob.pq.key"), Now = Now, Apply = false, Target = FixTarget.X25519MlKem768 }, new PgpFixHandler());
            Assert.Contains(again.Result!.Items, i => i.Description.Contains("already has", StringComparison.Ordinal));
        }
    }

    [Fact]
    public void ASignatureTargetMakesANewCertifiedKeyAndAnUnappliedRevocation()
    {
        using var w = new Workdir();
        PgpCertificate old = Key("Dana <dana@example.test>");
        File.WriteAllBytes(w.File("dana.asc"), old.Export(armor: true));
        FixOutcome o = Fixing.Fix.Run(new FixRequest { AllowUnencryptedKey = true, Verb = FixVerb.Rotate, Path = w.File("dana.asc"), Now = Now, Apply = true, Target = FixTarget.MlDsa65 }, new PgpFixHandler());
        Assert.True(o.Ran, o.Refusal);
        PgpCertificate fresh = PgpCertificate.Parse(File.ReadAllBytes(w.File("dana.pq.asc")));
        Assert.Equal(RecursiveAI.OneCrypto.OpenPgp.Packets.PublicKeyAlgorithm.MlDsa65Ed25519, fresh.Primary.Algorithm);
        Assert.Contains("Dana <dana@example.test>", fresh.UserIds);
        Assert.True(File.Exists(w.File("dana.pq.revocation.asc")));
        Assert.NotEqual(old.Fingerprint, fresh.Fingerprint);
    }
}
