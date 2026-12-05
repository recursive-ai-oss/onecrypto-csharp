using System.Text;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.OpenPgp;
using RecursiveAI.OneCrypto.Policy;

namespace OneCrypto.HappyPath.Tests;

public class PgpTests
{
    private static readonly byte[] Data = "Meet at noon.\n"u8.ToArray();

    [Fact]
    public void EncryptAndDecryptRoundTripAndAreTheLayeredCall()
    {
        var time = new FixedTime(DateTimeOffset.UtcNow);
        PgpCertificate alice = Pgp.GenerateKey("Alice <alice@example.org>", time: time);
        byte[] message = Pgp.Encrypt(Data, alice, time: time);
        PgpOpenedMessage opened = Pgp.Decrypt(message, alice, time: time);
        Assert.Equal(Data, opened.Content);
        Assert.True(opened.Result.WasEncrypted);

        // The layered reader opens what the happy path wrote.
        using var output = new MemoryStream();
        PgpMessageReader.Read(new MemoryStream(message), output, new PgpReadOptions { Now = time.GetUtcNow(), SecretKeys = [alice] });
        Assert.Equal(Data, output.ToArray());

        // And the layered writer's message opens through the happy path.
        using var written = new MemoryStream();
        PgpMessageWriter.Write(new MemoryStream(Data), written, new PgpWriteOptions { Now = time.GetUtcNow(), Recipients = [alice] });
        Assert.Equal(Data, Pgp.Decrypt(written.ToArray(), alice, time: time).Content);
    }

    [Fact]
    public void ArmorIsTextAndAChangedMessageIsRefused()
    {
        var time = new FixedTime(DateTimeOffset.UtcNow);
        PgpCertificate alice = Pgp.GenerateKey("Alice <alice@example.org>", time: time);
        byte[] armored = Pgp.Encrypt(Data, alice, armor: true, time: time);
        Assert.StartsWith("-----BEGIN PGP MESSAGE-----", Encoding.ASCII.GetString(armored));
        Assert.Equal(Data, Pgp.Decrypt(armored, alice, time: time).Content);

        byte[] binary = Pgp.Encrypt(Data, alice, time: time);
        binary[^5] ^= 0x01;
        Assert.ThrowsAny<Exception>(() => Pgp.Decrypt(binary, alice, time: time));
    }

    [Fact]
    public void StrictPolicyStillWritesAndReadsAuthenticatedMessages()
    {
        // Regression: the unauthenticated-content check used to be asked of SEIPD v2 / OCB containers too, so Strict refused every modern message.
        var time = new FixedTime(DateTimeOffset.UtcNow);
        PgpCertificate alice = Pgp.GenerateKey("Alice <alice@example.org>", time: time);
        byte[] message = Pgp.Encrypt(Data, alice, policy: CryptoPolicy.Strict, time: time);
        Assert.Equal(Data, Pgp.Decrypt(message, alice, policy: CryptoPolicy.Strict, time: time).Content);
        byte[] byPassword = Pgp.EncryptWithPassword(Data, "correct horse", policy: CryptoPolicy.Strict, time: time);
        Assert.Equal(Data, Pgp.DecryptWithPassword(byPassword, "correct horse", policy: CryptoPolicy.Strict, time: time).Content);
    }

    [Fact]
    public void PasswordEncryptionRoundTrips()
    {
        var time = new FixedTime(DateTimeOffset.UtcNow);
        byte[] message = Pgp.EncryptWithPassword(Data, "correct horse", time: time);
        Assert.Equal(Data, Pgp.DecryptWithPassword(message, "correct horse", time: time).Content);
        Assert.ThrowsAny<Exception>(() => Pgp.DecryptWithPassword(message, "wrong", time: time));
    }

    [Fact]
    public void SignAndEncryptReportsTheSignature()
    {
        var time = new FixedTime(DateTimeOffset.UtcNow);
        PgpCertificate alice = Pgp.GenerateKey("Alice <alice@example.org>", "pw", time);
        PgpCertificate bob = Pgp.GenerateKey("Bob <bob@example.org>", time: time);
        byte[] message = Pgp.Encrypt(Data, [bob.ToPublicCertificate()], alice, "pw", time: time);
        PgpOpenedMessage opened = Pgp.Decrypt(message, bob, signers: [alice.ToPublicCertificate()], time: time);
        Assert.Equal(Data, opened.Content);
        Assert.True(opened.HasValidSignature);
        Assert.False(Pgp.Decrypt(message, bob, time: time).HasValidSignature);
    }

    [Fact]
    public void DetachedAndInlineSignaturesVerifyAndAChangeIsCaught()
    {
        var time = new FixedTime(DateTimeOffset.UtcNow);
        PgpCertificate me = Pgp.GenerateKey("Me <me@example.org>", time: time);
        byte[] signature = Pgp.SignDetached(Data, me, armor: true, time: time);
        Assert.True(Pgp.VerifyDetached(Data, signature, [me.ToPublicCertificate()], time: time).HasValidSignature);
        Assert.False(Pgp.VerifyDetached([.. Data, (byte)'x'], signature, [me.ToPublicCertificate()], time: time).HasValidSignature);

        // The layered verifier agrees.
        PgpReadResult layered = PgpMessageReader.VerifyDetached(new MemoryStream(Data), new MemoryStream(signature), new PgpReadOptions { Now = time.GetUtcNow(), Certificates = [me.ToPublicCertificate()] });
        Assert.True(layered.HasValidSignature);

        byte[] inline = Pgp.Sign(Data, me, time: time);
        PgpOpenedMessage verified = Pgp.Verify(inline, [me.ToPublicCertificate()], time: time);
        Assert.Equal(Data, verified.Content);
        Assert.True(verified.HasValidSignature);
        Assert.False(Pgp.Verify(inline, [], time: time).HasValidSignature);
    }

    [Fact]
    public void Cnsa2GeneratesThePostQuantumHighProfileAndItWorksEndToEnd()
    {
        var time = new FixedTime(DateTimeOffset.UtcNow);
        PgpCertificate key = Pgp.GenerateKey("Pq <pq@example.org>", CryptoPolicy.Cnsa2, time: time);
        Assert.Contains(key.Keys, k => k.Algorithm.ToString().Contains("MlKem", StringComparison.OrdinalIgnoreCase) || k.Algorithm.ToString().Contains("ML", StringComparison.OrdinalIgnoreCase));
        byte[] message = Pgp.Encrypt(Data, key, policy: CryptoPolicy.Cnsa2, time: time);
        Assert.Equal(Data, Pgp.Decrypt(message, key, policy: CryptoPolicy.Cnsa2, time: time).Content);
        byte[] signature = Pgp.SignDetached(Data, key, policy: CryptoPolicy.Cnsa2, time: time);
        Assert.True(Pgp.VerifyDetached(Data, signature, [key.ToPublicCertificate()], CryptoPolicy.Cnsa2, time).HasValidSignature);
    }

    [Fact]
    public void StreamsRoundTrip()
    {
        var time = new FixedTime(DateTimeOffset.UtcNow);
        PgpCertificate alice = Pgp.GenerateKey("Alice <alice@example.org>", time: time);
        byte[] big = new byte[500_000];
        new Random(9).NextBytes(big);
        using var encrypted = new MemoryStream();
        Pgp.Encrypt(new MemoryStream(big), encrypted, [alice], time: time);
        using var plain = new MemoryStream();
        Pgp.Decrypt(new MemoryStream(encrypted.ToArray()), plain, alice, time: time);
        Assert.Equal(big, plain.ToArray());
    }
}
