using System.Text;
using RecursiveAI.OneCrypto.Fixing;
using RecursiveAI.OneCrypto.OpenPgp;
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
        Verb = FixVerb.ReEncrypt,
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
            PgpReadResult r = PgpMessageReader.Read(File.OpenRead(w.File("msg.pq.pgp")), plainOut, new PgpReadOptions { Now = Now, SecretKeys = [b] });
            Assert.True(r.WasEncrypted);
            Assert.Equal(plain, plainOut.ToArray());
            Assert.False(File.Exists(w.File("msg.pq.pgp.partial")));
        }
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
        var request = new FixRequest { Verb = FixVerb.ReSign, Path = w.File("rel.asc"), Now = Now, Apply = true, DetachedContent = w.File("rel.txt"), SignerKey = w.File("bob.key"), VerifyCertificates = [w.File("alice.pub")] };
        FixOutcome o = Fixing.Fix.Run(request, new PgpFixHandler());
        Assert.True(o.Ran, o.Refusal);
        PgpReadResult r = PgpMessageReader.VerifyDetached(new MemoryStream(content), File.OpenRead(w.File("rel.pq.asc")), new PgpReadOptions { Now = Now, Certificates = [a.ToPublicCertificate(), b.ToPublicCertificate()] });
        Assert.Equal(2, r.Signatures.Count(static s => s.IsValid));

        // A changed content makes the original invalid: refused.
        File.WriteAllText(w.File("rel.txt"), "release 1.1");
        File.Delete(w.File("rel.pq.asc"));
        FixOutcome refused = Fixing.Fix.Run(request, new PgpFixHandler());
        Assert.False(refused.Ran);
        Assert.Equal(FixFailure.InvalidOriginal, refused.Failure);
    }
}
