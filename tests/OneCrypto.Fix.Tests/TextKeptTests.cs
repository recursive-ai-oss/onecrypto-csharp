using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Fixing;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.OpenPgp;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Scanning;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Fix.Tests;

/// <summary>A file written again differs only in the block that was replaced; a re-sign stands only behind signatures the caller vouches for.</summary>
public sealed class TextKeptTests
{
    private static readonly DateTimeOffset Now = Workdir.Now;
    private const string Tail = "\nKeep this line.\r\nAnd this one, without an end.";

    private sealed class FixedTime(DateTimeOffset t) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => t;
    }

    private static PgpCertificate Key(string uid) => Pgp.GenerateKey(uid, password: null, time: new FixedTime(Now.AddDays(-10)));

    private static PgpSecretKey Unlock(PgpCertificate key)
    {
        Assert.True(PgpSecretKey.TryUnlock(key.FindSigningKey(Now)!, [], out PgpSecretKey? unlocked));
        return unlocked!;
    }

    private static void WriteKeys(Workdir w)
    {
        File.WriteAllBytes(w.File("old.key"), Key("Old <old@example.test>").Export(armor: true));
        File.WriteAllBytes(w.File("new.key"), Key("New <new@example.test>").Export(armor: true));
    }

    private static byte[] Sign(Workdir w, string form, string text)
    {
        using PgpSecretKey signer = Unlock(PgpCertificate.ParseAll(File.ReadAllBytes(w.File("old.key")))[0]);
        var options = new PgpWriteOptions { Now = Now.AddDays(-1), Signers = [signer], Armor = true, FileName = "note.txt"u8.ToArray() };
        using var input = new MemoryStream(Encoding.UTF8.GetBytes(text));
        using var output = new MemoryStream();
        switch (form)
        {
            case "detached":
                PgpMessageWriter.SignDetached(input, output, options);
                break;
            case "cleartext":
                PgpMessageWriter.SignCleartext(input, output, options);
                break;
            default:
                PgpMessageWriter.Write(input, output, options);
                break;
        }

        return output.ToArray();
    }

    private static FixOutcome ReSign(Workdir w, string file, bool replace = false) => Fixing.Fix.Run(
        new FixRequest
        {
            AllowUnencryptedKey = true, Verb = FixVerb.ReSign, Path = w.File(file), Now = Now, Apply = true, SignerKey = w.File("new.key"), Replace = replace,
            VerifyCertificates = [w.File("old.key")], DetachedContent = File.Exists(w.File("content")) ? w.File("content") : null,
        },
        new PgpFixHandler());

    private static int Count(string text, string what) => text.Split(what).Length - 1;

    [Theory]
    [InlineData("detached", false)]
    [InlineData("detached", true)]
    [InlineData("cleartext", false)]
    [InlineData("inline", false)]
    public void WhatFollowsTheArmoredBlockStays(string form, bool replace)
    {
        using var w = new Workdir();
        WriteKeys(w);
        if (form == "detached")
        {
            File.WriteAllText(w.File("content"), "hello\n");
        }

        byte[] signed = Sign(w, form, "hello\n");
        File.WriteAllBytes(w.File("m.asc"), [.. signed, .. Encoding.ASCII.GetBytes(Tail)]);

        FixOutcome o = ReSign(w, "m.asc", replace);
        Assert.True(o.Ran, o.Refusal);
        string result = File.ReadAllText(o.WrittenPaths[0]);
        Assert.EndsWith("-----\n" + Tail, result, StringComparison.Ordinal);
        Assert.Equal(1, Count(result, "Keep this line."));
    }

    [Theory]
    [InlineData("detached")]
    [InlineData("cleartext")]
    [InlineData("inline")]
    public void ASecondBlockBesideTheOneToReplaceRefuses(string form)
    {
        using var w = new Workdir();
        WriteKeys(w);
        if (form == "detached")
        {
            File.WriteAllText(w.File("content"), "hello\n");
        }

        byte[] signed = Sign(w, form, "hello\n");
        byte[] file = [.. signed, .. PgpCertificate.ParseAll(File.ReadAllBytes(w.File("old.key")))[0].ExportPublic(armor: true)];
        File.WriteAllBytes(w.File("m.asc"), file);

        FixOutcome o = ReSign(w, "m.asc");
        Assert.False(o.Ran);
        Assert.Equal(FixFailure.UnsupportedInput, o.Failure);
        Assert.Equal(file, File.ReadAllBytes(w.File("m.asc")));
        Assert.False(File.Exists(w.File("m.pq.asc")));
    }

    [Theory]
    [InlineData("a\n\n", "\n")]
    [InlineData("a\n\n\n", "\n")]
    [InlineData("a  \r\n- dash\r\n\r\n", "\r\n")]
    [InlineData("a", "\n")]
    public void ACleartextBodyIsKeptByteForByte(string text, string ending)
    {
        using var w = new Workdir();
        WriteKeys(w);
        string signed = Encoding.UTF8.GetString(Sign(w, "cleartext", text));
        if (ending == "\r\n")
        {
            signed = signed.Replace("\r\n", "\n", StringComparison.Ordinal).Replace("\n", "\r\n", StringComparison.Ordinal);
        }

        File.WriteAllText(w.File("m.asc"), signed);
        FixOutcome o = ReSign(w, "m.asc");
        Assert.True(o.Ran, o.Refusal);
        string result = File.ReadAllText(o.WrittenPaths[0]);

        static string Body(string s) => s[s.IndexOf("Hash", StringComparison.Ordinal)..s.IndexOf("-----BEGIN PGP SIGNATURE", StringComparison.Ordinal)].Split('\n', 2)[1];
        Assert.Equal(Body(signed), Body(result));

        static string Verified(string message, PgpCertificate by)
        {
            using var output = new MemoryStream();
            PgpReadResult r = PgpMessageReader.VerifyCleartext(new MemoryStream(Encoding.UTF8.GetBytes(message)), output, new PgpReadOptions { Now = Now, Certificates = [by] });
            Assert.True(Assert.Single(r.Signatures).IsValid);
            return Encoding.UTF8.GetString(output.ToArray());
        }

        Assert.Equal(
            Verified(signed, PgpCertificate.ParseAll(File.ReadAllBytes(w.File("old.key")))[0]),
            Verified(result, PgpCertificate.ParseAll(File.ReadAllBytes(w.File("new.key")))[0]));
    }

    [Fact]
    public void AnInlineMessageKeepsItsFileName()
    {
        using var w = new Workdir();
        WriteKeys(w);
        File.WriteAllBytes(w.File("m.asc"), Sign(w, "inline", "hello\n"));
        FixOutcome o = ReSign(w, "m.asc");
        Assert.True(o.Ran, o.Refusal);
        PgpReadResult r = PgpMessageReader.ReadSigned(new MemoryStream(File.ReadAllBytes(o.WrittenPaths[0])), null, new PgpReadOptions { Now = Now });
        Assert.Equal("note.txt"u8.ToArray(), r.LiteralFileName);
    }

    // A signature packet of a version this library does not read (RFC 9580 §5.2): tag 2, three octets, version 7.
    private static readonly byte[] Unread = [0xC2, 0x03, 0x07, 0x00, 0x00];

    [Theory]
    [InlineData("detached", false)]
    [InlineData("detached", true)]
    [InlineData("cleartext", false)]
    [InlineData("inline", false)]
    public void ASignatureThatCannotBeReadBesideAVouchedOneRefuses(string form, bool replace)
    {
        using var w = new Workdir();
        WriteKeys(w);
        if (form == "detached")
        {
            File.WriteAllText(w.File("content"), "hello\n");
        }

        string signed = Encoding.ASCII.GetString(Sign(w, form, "hello\n"));
        int at = form == "cleartext" ? signed.IndexOf("-----BEGIN PGP SIGNATURE", StringComparison.Ordinal) : 0;
        OpenPgp.Packets.ArmorBlock block = OpenPgp.Packets.Armor.Decode(Encoding.ASCII.GetBytes(signed[at..]));
        string both = signed[..at] + OpenPgp.Packets.Armor.Encode(block.Kind, [.. block.Data, .. Unread]);
        File.WriteAllText(w.File("m.asc"), both);

        FixOutcome o = ReSign(w, "m.asc", replace);
        Assert.False(o.Ran);
        Assert.Equal(FixFailure.InvalidOriginal, o.Failure);
        Assert.Contains("does not read", o.Refusal!, StringComparison.Ordinal);
    }

    [Fact]
    public void RotatingAKeyFileKeepsWhatFollowsItAndRefusesASecondKey()
    {
        using var w = new Workdir();
        PgpCertificate key = Key("Me <me@example.test>");
        File.WriteAllBytes(w.File("me.key"), [.. key.Export(armor: true), .. Encoding.ASCII.GetBytes(Tail)]);
        FixOutcome o = Fixing.Fix.Run(new FixRequest { AllowUnencryptedKey = true, Verb = FixVerb.Rotate, Path = w.File("me.key"), Now = Now, Apply = true }, new PgpFixHandler());
        Assert.True(o.Ran, o.Refusal);
        Assert.EndsWith("-----\n" + Tail, File.ReadAllText(w.File("me.pq.key")), StringComparison.Ordinal);

        File.WriteAllBytes(w.File("two.key"), [.. key.Export(), .. Key("Other <other@example.test>").Export()]);
        o = Fixing.Fix.Run(new FixRequest { AllowUnencryptedKey = true, Verb = FixVerb.Rotate, Path = w.File("two.key"), Now = Now, Apply = true }, new PgpFixHandler());
        Assert.False(o.Ran);
        Assert.False(File.Exists(w.File("two.pq.key")));
    }

    [Fact]
    public void ReEncryptingAnArmoredMessageKeepsWhatFollowsIt()
    {
        using var w = new Workdir();
        PgpCertificate alice = Key("Alice <alice@example.test>");
        using var message = new MemoryStream();
        PgpMessageWriter.Write(new MemoryStream("secret"u8.ToArray()), message, new PgpWriteOptions { Now = Now, Recipients = [alice], Armor = true });
        File.WriteAllBytes(w.File("alice.key"), alice.Export(armor: true));
        File.WriteAllBytes(w.File("msg.asc"), [.. message.ToArray(), .. Encoding.ASCII.GetBytes(Tail)]);

        FixOutcome o = Fixing.Fix.Run(
            new FixRequest { AllowUnencryptedKey = true, Verb = FixVerb.ReEncrypt, Path = w.File("msg.asc"), Now = Now, Apply = true, DecryptionKey = w.File("alice.key"), Recipients = [w.File("alice.key")] },
            new PgpFixHandler());
        Assert.True(o.Ran, o.Refusal);
        string result = File.ReadAllText(o.WrittenPaths[0]);
        Assert.StartsWith("-----BEGIN PGP MESSAGE-----", result, StringComparison.Ordinal);
        Assert.EndsWith("-----END PGP MESSAGE-----\n" + Tail, result, StringComparison.Ordinal);
    }

    [Fact]
    public void RotatingASshKeyFileReplacesOnlyTheKey()
    {
        using var w = new Workdir();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using PrivateKeyInfo info = PrivateKeyInfo.FromAsymmetricAlgorithm(key);
        SshPrivateKey old = SshPrivateKey.Create(info, "me@host", default);

        string oldLine = old.PublicKey.ToAuthorizedKey("me@host");
        string[] tokens = oldLine.Split(' ');
        string file = "from=\"10.0.0.0/8\",no-pty " + oldLine + "\r\n# the backup key follows\n" + oldLine + "\n";
        File.WriteAllText(w.File("k.pub"), file);
        FixOutcome o = Fixing.Fix.Run(new FixRequest { AllowUnencryptedKey = true, Verb = FixVerb.Rotate, Path = w.File("k.pub"), Now = Now, Apply = true });
        Assert.True(o.Ran, o.Refusal);
        string result = File.ReadAllText(w.File("k.pub.pq.pub"));
        Assert.StartsWith("from=\"10.0.0.0/8\",no-pty ssh-ed25519 ", result, StringComparison.Ordinal);
        Assert.EndsWith(" me@host\r\n# the backup key follows\n" + oldLine + "\n", result, StringComparison.Ordinal);
        Assert.Equal(1, Count(result, tokens[1]));

        File.WriteAllText(w.File("spaced"), "\n\n" + old.ToPem() + "\n \n");
        o = Fixing.Fix.Run(new FixRequest { AllowUnencryptedKey = true, Verb = FixVerb.Rotate, Path = w.File("spaced"), Now = Now, Apply = true });
        Assert.True(o.Ran, o.Refusal);
        Assert.StartsWith("-----BEGIN OPENSSH PRIVATE KEY-----", File.ReadAllText(w.File("spaced.pq")), StringComparison.Ordinal);

        File.WriteAllText(w.File("id"), "# deploy key\n" + old.ToPem() + Tail);
        o = Fixing.Fix.Run(new FixRequest { AllowUnencryptedKey = true, Verb = FixVerb.Rotate, Path = w.File("id"), Now = Now, Apply = true });
        Assert.True(o.Ran, o.Refusal);
        result = File.ReadAllText(w.File("id.pq"));
        Assert.StartsWith("# deploy key\n-----BEGIN OPENSSH PRIVATE KEY-----\n", result, StringComparison.Ordinal);
        Assert.EndsWith("-----END OPENSSH PRIVATE KEY-----\n" + Tail, result, StringComparison.Ordinal);
        Assert.Equal(SshKeyType.Ed25519, SshPrivateKey.FromPem(result).PublicKey.Type);
    }

    [Fact]
    public void RotatingAPublicKeyLineKeepsOptionBytesThatAreNotUtf8()
    {
        using var w = new Workdir();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using PrivateKeyInfo info = PrivateKeyInfo.FromAsymmetricAlgorithm(key);
        string line = SshPrivateKey.Create(info, "me@host", default).PublicKey.ToAuthorizedKey("me@host");

        // The options hold a copy of the key too; only the key itself is replaced.
        byte[] options = Encoding.Latin1.GetBytes("command=\"echo \\\"caf\u00E9\\\" " + line + "\" ");
        File.WriteAllBytes(w.File("k.pub"), [.. options, .. Encoding.ASCII.GetBytes(line + "\n")]);
        FixOutcome o = Fixing.Fix.Run(new FixRequest { AllowUnencryptedKey = true, Verb = FixVerb.Rotate, Path = w.File("k.pub"), Now = Now, Apply = true });
        Assert.True(o.Ran, o.Refusal);
        byte[] result = File.ReadAllBytes(w.File("k.pub.pq.pub"));
        Assert.Equal(options, result[..options.Length]);
        Assert.StartsWith("ssh-ed25519 ", Encoding.ASCII.GetString(result[options.Length..]), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("ml-dsa-65", false)]
    [InlineData("x25519-ml-kem-768", false)]
    [InlineData(null, false)]
    [InlineData("ml-dsa-87", true)]
    public void RotatingUnderCnsa2RefusesWhatThePolicyDoesNotTake(string? target, bool made)
    {
        using var w = new Workdir();
        File.WriteAllBytes(w.File("k.asc"), Key("K <k@example.test>").Export(armor: true));
        FixOutcome o = Fixing.Fix.Run(
            new FixRequest
            {
                AllowUnencryptedKey = true, Verb = FixVerb.Rotate, Path = w.File("k.asc"), Now = Now, Apply = true, Policy = CryptoPolicy.Cnsa2,
                Target = target is null ? null : FixTarget.TryParse(target, out FixTarget? t) ? t : throw new ArgumentException(target),
            },
            new PgpFixHandler());
        Assert.Equal(made, o.Ran);
        if (!made)
        {
            Assert.Contains("--to ml-dsa-87", o.Refusal, StringComparison.Ordinal);
            Assert.Equal(FixFailure.UnsupportedTarget, o.Failure);
        }
    }

    private static (CertificateAuthority Ca, ECDsa CaKey) Ca(string name)
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return (CertificateAuthority.CreateRoot(DistinguishedName.Parse("CN=" + name), X509Signer.FromECDsa(key), Now.AddDays(-30), TimeSpan.FromDays(3650)), key);
    }

    private static byte[] Signed(Certificate certificate, ECDsa key) =>
        SignedData.Create("pay the invoice"u8, [new CmsSignerSpec { Certificate = certificate, Key = PrivateKey.FromECDsa(key), SigningTime = Now.AddDays(-1) }]).Encoded.ToArray();

    private static Certificate Issue(CertificateAuthority ca, ECDsa key, CertificateProfile profile) => ca.Issue(
        X509Signer.FromECDsa(key).PublicKey, DistinguishedName.Parse("CN=Leaf"), new CertificateIssueOptions
        {
            Profile = profile,
            NotBefore = Now.AddDays(-2),
            Validity = TimeSpan.FromDays(100),
            SubjectAlternativeNames = profile == CertificateProfile.TlsServer ? [GeneralName.Dns("leaf.example.test")] : [GeneralName.Email("leaf@example.test")],
        });

    private static FixOutcome CmsReSign(Workdir w, string file, string voucher, bool replace = false) => Fixing.Fix.Run(new FixRequest
    {
        AllowUnencryptedKey = true, Verb = FixVerb.ReSign, Path = w.File(file), Target = FixTarget.Ed25519, Now = Now, Apply = true, VerifyCertificates = [w.File(voucher)], Replace = replace,
    });

    [Fact]
    public void AServerCertificateUnderAVouchedCaIsNotAVouchedSignerUnlessItIsNamedItself()
    {
        using var w = new Workdir();
        (CertificateAuthority ca, ECDsa caKey) = Ca("Vouched CA");
        using ECDsa k = caKey;
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Certificate server = Issue(ca, key, CertificateProfile.TlsServer);
        File.WriteAllText(w.File("ca.pem"), ca.Certificate.ToPem());
        File.WriteAllText(w.File("server.pem"), server.ToPem());
        File.WriteAllBytes(w.File("s.p7m"), Signed(server, key));

        FixOutcome o = CmsReSign(w, "s.p7m", "ca.pem");
        Assert.False(o.Ran);
        Assert.Equal(FixFailure.InvalidOriginal, o.Failure);
        o = CmsReSign(w, "s.p7m", "server.pem");
        Assert.True(o.Ran, o.Refusal);
    }

    [Fact]
    public void APemMessageKeepsWhatFollowsItAndRefusesASecondMessage()
    {
        using var w = new Workdir();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        (CertificateAuthority ca, ECDsa caKey) = Ca("Vouched CA");
        using ECDsa k = caKey;
        Certificate cert = Issue(ca, key, CertificateProfile.SMime);
        File.WriteAllText(w.File("ca.pem"), ca.Certificate.ToPem());
        string pem = Pem.PemCodec.Write("CMS", Signed(cert, key));
        File.WriteAllText(w.File("s.pem"), pem + Tail);
        FixOutcome o = CmsReSign(w, "s.pem", "ca.pem");
        Assert.True(o.Ran, o.Refusal);
        string result = File.ReadAllText(o.WrittenPaths[0]);
        Assert.EndsWith("-----END CMS-----\n" + Tail, result, StringComparison.Ordinal);

        File.WriteAllText(w.File("two.pem"), pem + pem);
        o = CmsReSign(w, "two.pem", "ca.pem");
        Assert.False(o.Ran);
        Assert.Equal(FixFailure.UnsupportedInput, o.Failure);
    }

    [Fact]
    public void ADerVoucherWithPemTextInsideVouchesForItselfOnly()
    {
        using var w = new Workdir();
        (CertificateAuthority rogue, ECDsa rogueKey) = Ca("Rogue CA");
        using ECDsa k = rogueKey;
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Certificate leaf = Issue(rogue, key, CertificateProfile.SMime);
        var value = new Asn1Writer();
        value.WriteOctetString(Encoding.ASCII.GetBytes("\n" + rogue.Certificate.ToPem()));
        using var partnerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Certificate partner = CertificateBuilder.CreateSelfSigned(new CertificateOptions
        {
            Subject = DistinguishedName.Parse("CN=Partner"), NotBefore = Now.AddDays(-5), NotAfter = Now.AddDays(300),
            Extensions = [Extension.Create("1.3.6.1.4.1.99999.1", false, value.Encode())],
        }, X509Signer.FromECDsa(partnerKey));
        File.WriteAllBytes(w.File("partner.cer"), partner.Encoded.ToArray());
        File.WriteAllBytes(w.File("s.p7m"), Signed(leaf, key));

        FixOutcome o = CmsReSign(w, "s.p7m", "partner.cer");
        Assert.False(o.Ran);
        Assert.Equal(FixFailure.InvalidOriginal, o.Failure);
    }

    [Fact]
    public void ReplacingASignerThatIsCountersignedRefuses()
    {
        using var w = new Workdir();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        (CertificateAuthority ca, ECDsa caKey) = Ca("Vouched CA");
        using ECDsa k = caKey;
        Certificate cert = Issue(ca, key, CertificateProfile.SMime);
        File.WriteAllText(w.File("ca.pem"), ca.Certificate.ToPem());
        SignedData signed = SignedData.Parse(Signed(cert, key));
        CmsAttributeEntry counter = SignedData.CreateCountersignature(signed.Signers[0], new CmsSignerSpec { Certificate = cert, Key = PrivateKey.FromECDsa(key), SigningTime = Now.AddDays(-1) });
        File.WriteAllBytes(w.File("s.p7m"), signed.WithUnsignedAttribute(0, counter).Encoded.ToArray());

        FixOutcome o = CmsReSign(w, "s.p7m", "ca.pem", replace: true);
        Assert.False(o.Ran);
        Assert.Contains("countersignature", o.Refusal!, StringComparison.Ordinal);

        // Kept beside the new signer, the countersignature stays.
        o = CmsReSign(w, "s.p7m", "ca.pem");
        Assert.True(o.Ran, o.Refusal);
    }
}
