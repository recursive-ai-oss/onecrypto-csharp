using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto.Cli.Fixes;
using RecursiveAI.OneCrypto.Fixing;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.OpenPgp;
using RecursiveAI.OneCrypto.Pdf;
using RecursiveAI.OneCrypto.Scanning;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Fix.Tests;

/// <summary>Content the caller gives a re-sign is what gets signed, or nothing is.</summary>
public sealed class ReSignContentTests
{
    private static readonly DateTimeOffset Now = Workdir.Now;

    private sealed class FixedTime(DateTimeOffset t) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => t;
    }

    private static (ECDsa Key, Certificate Certificate) SelfSigned()
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Certificate cert = CertificateBuilder.CreateSelfSigned(new CertificateOptions
        {
            Subject = DistinguishedName.Parse("CN=Me"),
            NotBefore = Now.AddDays(-5),
            NotAfter = Now.AddDays(300),
        }, X509Signer.FromECDsa(key));
        return (key, cert);
    }

    private static byte[] Signed(ECDsa key, Certificate cert, string content, bool detached = false) => SignedData.Create(
        Encoding.UTF8.GetBytes(content),
        [new CmsSignerSpec { Certificate = cert, Key = PrivateKey.FromECDsa(key), SigningTime = Now.AddDays(-1) }],
        new SignedDataOptions { Detached = detached }).Encoded.ToArray();

    private static (int Code, string Out) Tool(params string[] args)
    {
        var o = new StringWriter();
        int code = FixCommand.Run([.. args, "--at", Now.ToString("O"), "--unencrypted-key"], o, new StringWriter());
        return (code, o.ToString());
    }

    [Theory]
    [InlineData("OTHER CONTENT")]
    [InlineData("")]
    public void TheLibraryRefusesAMessageThatCarriesOtherContent(string carried)
    {
        (ECDsa key, Certificate cert) = SelfSigned();
        using (key)
        {
            var options = new ReSignOptions { Now = Now, DetachedContent = "MY FILE"u8.ToArray(), Force = true, ForceReason = "testing" };
            FixException e = Assert.Throws<FixException>(() => CmsFix.ReSign(Signed(key, cert, carried), cert, PrivateKey.FromECDsa(key), options));
            Assert.Equal(FixFailure.InvalidOriginal, e.Failure);
            Assert.Contains("content", e.Message, StringComparison.Ordinal);

            // An empty content that is given is content too.
            if (carried.Length > 0)
            {
                Assert.Throws<FixException>(() => CmsFix.ReSign(Signed(key, cert, carried), cert, PrivateKey.FromECDsa(key), new ReSignOptions { Now = Now, DetachedContent = Array.Empty<byte>() }));
            }
        }
    }

    [Fact]
    public void TheLibrarySignsTheSameContentOrWhatTheMessageCarriesWhenNoneIsGiven()
    {
        (ECDsa key, Certificate cert) = SelfSigned();
        using (key)
        {
            byte[] message = Signed(key, cert, "MY FILE");
            foreach (ReSignOptions options in new[] { new ReSignOptions { Now = Now }, new ReSignOptions { Now = Now, DetachedContent = "MY FILE"u8.ToArray() } })
            {
                FixResult r = CmsFix.ReSign(message, cert, PrivateKey.FromECDsa(key), options);
                Assert.Equal("MY FILE"u8.ToArray(), SignedData.Parse(r.Files["message"]).EncapsulatedContent.ToArray());
            }
        }
    }

    [Fact]
    public void TheToolReadsTheContentItIsGivenForEveryCmsMessage()
    {
        using var w = new Workdir();
        (ECDsa key, Certificate cert) = SelfSigned();
        using (key)
        {
            File.WriteAllBytes(w.File("attached.p7m"), Signed(key, cert, "OTHER CONTENT"));
            File.WriteAllBytes(w.File("detached.p7s"), Signed(key, cert, "MY FILE", detached: true));
        }

        File.WriteAllText(w.File("me.pem"), cert.ToPem());
        File.WriteAllText(w.File("mine"), "MY FILE");
        File.WriteAllText(w.File("same"), "OTHER CONTENT");

        (int code, string text) = Tool("re-sign", w.File("attached.p7m"), "--content", w.File("mine"), "--verify-cert", w.File("me.pem"), "--apply", "--force", "testing");
        Assert.True(code == 1, text);
        Assert.Contains("--content", text, StringComparison.Ordinal);
        Assert.False(File.Exists(w.File("attached.pq.p7m")));

        (code, text) = Tool("re-sign", w.File("attached.p7m"), "--content", w.File("same"), "--verify-cert", w.File("me.pem"), "--apply");
        Assert.True(code == 0, text);
        (code, text) = Tool("re-sign", w.File("detached.p7s"), "--content", w.File("mine"), "--verify-cert", w.File("me.pem"), "--apply");
        Assert.True(code == 0, text);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AnOpenPgpMessageThatCarriesContentIsRefusedWhenContentIsGiven(bool cleartext)
    {
        using var w = new Workdir();
        PgpCertificate me = Pgp.GenerateKey("Me <me@example.test>", password: null, time: new FixedTime(Now.AddDays(-10)));
        Assert.True(PgpSecretKey.TryUnlock(me.FindSigningKey(Now)!, [], out PgpSecretKey? signer));
        using (signer)
        {
            var options = new PgpWriteOptions { Now = Now.AddDays(-1), Signers = [signer!], Armor = true };
            using var output = new MemoryStream();
            var input = new MemoryStream("MY FILE"u8.ToArray());
            if (cleartext)
            {
                PgpMessageWriter.SignCleartext(input, output, options);
            }
            else
            {
                PgpMessageWriter.Write(input, output, options);
            }

            File.WriteAllBytes(w.File("m.asc"), output.ToArray());
        }

        File.WriteAllBytes(w.File("me.key"), me.Export(armor: true));
        File.WriteAllText(w.File("mine"), "MY FILE");

        (int code, string text) = Tool("re-sign", w.File("m.asc"), "--content", w.File("mine"), "--signer-key", w.File("me.key"), "--apply", "--force", "testing");
        Assert.True(code == 1, text);
        Assert.Contains("--content", text, StringComparison.Ordinal);
        Assert.False(File.Exists(w.File("m.pq.asc")));

        FixOutcome o = Fixing.Fix.Run(
            new FixRequest { AllowUnencryptedKey = true, Verb = FixVerb.ReSign, Path = w.File("m.asc"), Now = Now, Apply = true, SignerKey = w.File("me.key"), DetachedContent = w.File("mine") },
            new PgpFixHandler());
        Assert.Equal(FixFailure.InvalidOriginal, o.Failure);

        (code, text) = Tool("re-sign", w.File("m.asc"), "--signer-key", w.File("me.key"), "--apply");
        Assert.True(code == 0, text);
    }

    [Fact]
    public void APdfIsRefusedWhenContentIsGiven()
    {
        using var w = new Workdir();
        File.WriteAllText(w.File("a.pdf"), "%PDF-1.7\n%%EOF\n");
        File.WriteAllText(w.File("mine"), "MY FILE");
        FixOutcome o = Fixing.Fix.Run(
            new FixRequest { AllowUnencryptedKey = true, Verb = FixVerb.ReSign, Path = w.File("a.pdf"), Now = Now, DetachedContent = w.File("mine") },
            new PdfFixHandler());
        Assert.Equal(FixFailure.InvalidOriginal, o.Failure);
        Assert.Contains("--content", o.Refusal!, StringComparison.Ordinal);
    }
}
