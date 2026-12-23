using System.Security.Cryptography;
using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Wire.Ssh;
using static OneCrypto.Tests.Ssh.SshFixtures;

namespace OneCrypto.Tests.Ssh;

/// <summary>Cases where revocation lists, certificates and their signatures do not behave as they should.</summary>
public class SshReviewFindingTests
{
    private static byte[] Raw(params byte[][] parts) => [.. parts.SelectMany(p => p)];

    private static byte[] Section(byte type, params byte[][] contents) => Raw([type], Wire(Raw(contents)));

    private static byte[] List(params byte[][] sections) =>
        Raw("SSHKRL\n\0"u8.ToArray(), [0, 0, 0, 1], new byte[24], Wire(Array.Empty<byte>(), Array.Empty<byte>()), Raw(sections));

    private static byte[] CaSection(byte[] ca, byte type, byte[] contents) => Section(1, Wire(ca, Array.Empty<byte>()), Section(type, contents));

    // The same key blob under another type name.
    private static byte[] Renamed(SshPublicKey key, string name)
    {
        var r = new SshReader(key.Blob.Span);
        r.ReadString();
        return Raw(Wire(name), r.Remaining.ToArray());
    }

    private static SshCertificate Certificate(SshPublicKey ca, string keyId = "id one")
    {
        SshPublicKey subject = SshFixtures.Public();
        // The signature is not looked at by a revocation check.
        return SshCertificate.Parse(Wire(
            "ssh-ed25519-cert-v01@openssh.com", new byte[32], subject.Ed25519Key.ToArray(), 5UL, 1U, keyId, Array.Empty<byte>(), 0UL, ulong.MaxValue,
            Array.Empty<byte>(), Array.Empty<byte>(), Array.Empty<byte>(), ca.Blob.ToArray(), Array.Empty<byte>()));
    }

    /// <summary>OpenSSH 10.6 reads these names as the RSA and security-key types and reports the certificate as revoked.</summary>
    [Theory]
    [InlineData("rsa", "rsa-sha2-256")]
    [InlineData("rsa", "rsa-sha2-512")]
    [InlineData("sk", "webauthn-sk-ecdsa-sha2-nistp256@openssh.com")]
    public void ACaKeyUnderAnotherTypeNameIsNotSilentlyIgnored(string kind, string name)
    {
        SshPublicKey ca;
        if (kind == "rsa")
        {
            ca = SshFixtures.Public("rsa");
        }
        else
        {
            using ECDsa ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            ECParameters p = ec.ExportParameters(false);
            ca = SshPublicKey.Parse(Wire("sk-ecdsa-sha2-nistp256@openssh.com", "nistp256", new byte[] { 4 }.Concat(p.Q.X!).Concat(p.Q.Y!).ToArray(), "ssh:"));
        }

        SshCertificate certificate = Certificate(ca);
        byte[] list = List(CaSection(Renamed(ca, name), 0x20, [0, 0, 0, 0, 0, 0, 0, 5]));

        // Either the list is refused, or the serial is revoked.
        if (SshKrl.TryParse(list, out SshKrl? krl))
        {
            Assert.Equal(SshRevocation.Serial, krl!.Check(certificate));
        }
    }

    /// <summary>OpenSSH 10.6 drops one trailing NUL from a listed key id and revokes the certificate.</summary>
    [Fact]
    public void AKeyIdWithATrailingNulIsNotSilentlyIgnored()
    {
        SshPublicKey ca = SshFixtures.Public();
        byte[] list = List(CaSection(ca.Blob.ToArray(), 0x23, Wire("id one\0")));
        if (SshKrl.TryParse(list, out SshKrl? krl))
        {
            Assert.Equal(SshRevocation.KeyId, krl!.Check(Certificate(ca)));
        }
    }

    /// <summary>OpenSSH 10.6 refuses the whole of such a list, so a server using it as RevokedKeys refuses every key.</summary>
    [Theory]
    [InlineData("comment")]
    [InlineData("key id")]
    public void TheBuilderDoesNotWriteAListOpenSshCannotLoad(string where)
    {
        Assert.ThrowsAny<Exception>(() =>
        {
            var builder = new SshKrlBuilder();
            if (where == "comment")
            {
                builder.Comment = "a\0b";
            }
            else
            {
                builder.RevokeKeyId(null, "a\0b");
            }

            builder.Build();
        });
    }

    /// <summary><c>ssh-keygen -s</c> signs certificates with a security key, and <c>ssh-keygen -L</c> accepts them.</summary>
    [Fact]
    public void ACertificateSignedByASecurityKeyCaVerifies()
    {
        using Ed25519PrivateKey authenticator = Ed25519PrivateKey.FromSeed(RandomNumberGenerator.GetBytes(32));
        SshPublicKey plain = SshPublicKey.FromPublicKeyInfo(PrivateKey.FromEd25519(authenticator).PublicKey);
        SshPublicKey ca = SshPublicKey.Parse(Wire("sk-ssh-ed25519@openssh.com", plain.Ed25519Key.ToArray(), "ssh:"));
        byte[] body = Certificate(ca).SignedData.ToArray();
        byte[] signed = [.. SHA256.HashData("ssh:"u8), 1, 0, 0, 0, 1, .. SHA256.HashData(body)];
        byte[] signature = new byte[64];
        Assert.True(authenticator.TrySign(signed, signature, out _));
        byte[] blob = [.. Wire("sk-ssh-ed25519@openssh.com", signature), 1, 0, 0, 0, 1];
        Assert.Equal(SshSignatureStatus.Valid, ca.VerifySignature(body, blob, ["sk-ssh-ed25519@openssh.com"]).Status);

        SshCertificate certificate = SshCertificate.Parse([.. body, .. Wire(blob)]);
        Assert.Equal(SshSignatureStatus.Valid, certificate.VerifySignature());
    }

    /// <summary>The policy that refuses a small RSA key's signature on data does not stop the same key vouching for a certificate.</summary>
    [Fact]
    public void ACertificateFromATinyRsaCaIsNotValid()
    {
        using RSA rsa = RSA.Create();
        rsa.ImportPkcs8PrivateKey(TinyRsaPkcs8, out _);
        RSAParameters p = rsa.ExportParameters(false);
        using var w = new SshWriter();
        w.WriteString("ssh-rsa");
        w.WriteMpint(p.Exponent);
        w.WriteMpint(p.Modulus);
        SshPublicKey ca = SshPublicKey.Parse(w.Written);
        byte[] body = Certificate(ca).SignedData.ToArray();
        byte[] blob = Wire("rsa-sha2-256", rsa.SignData(body, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        Assert.NotEqual(SshSignatureStatus.Valid, ca.VerifySignature(body, blob, ["rsa-sha2-256"]).Status);

        Assert.NotEqual(SshSignatureStatus.Valid, SshCertificate.Parse([.. body, .. Wire(blob)]).VerifySignature());
    }

    [Fact]
    public void AForceCommandTheReaderWouldRefuseIsNotBuilt()
    {
        Assert.ThrowsAny<ArgumentException>(() => SshCertificateOption.ForceCommand("ls\0; rm"));
    }

    /// <summary>Entries that could be kept but never match anything.</summary>
    [Theory]
    [InlineData("explicit key under another name")]
    [InlineData("explicit key that is no key")]
    [InlineData("key id that is not UTF-8")]
    [InlineData("key id with a NUL inside")]
    [InlineData("comment with a NUL inside")]
    [InlineData("extension name with a NUL")]
    public void AListThatCannotBeReadInFullIsRefused(string what)
    {
        SshPublicKey ca = SshFixtures.Public();
        byte[] blob = ca.Blob.ToArray();
        byte[] list = what switch
        {
            "explicit key under another name" => List(Section(2, Wire(Renamed(SshFixtures.Public("rsa"), "rsa-sha2-256")))),
            "explicit key that is no key" => List(Section(2, Wire("garbage"u8.ToArray()))),
            "key id that is not UTF-8" => List(CaSection(blob, 0x23, Wire(new byte[] { 0xe9 }))),
            "key id with a NUL inside" => List(CaSection(blob, 0x23, Wire("a\0b"))),
            "comment with a NUL inside" =>
                Raw("SSHKRL\n\0"u8.ToArray(), [0, 0, 0, 1], new byte[24], Wire(Array.Empty<byte>(), "a\0b"u8.ToArray())),
            _ => List(Section(255, Wire("a\0b"), [0], Wire(Array.Empty<byte>()))),
        };

        Assert.False(SshKrl.TryParse(list, out _));
    }

    [Fact]
    public void ACommentWithATrailingNulIsReadAndCanBeRebuilt()
    {
        byte[] list = Raw("SSHKRL\n\0"u8.ToArray(), [0, 0, 0, 1], new byte[24], Wire(Array.Empty<byte>(), "ab\0"u8.ToArray()));

        SshKrl krl = SshKrl.Parse(list);

        Assert.Equal("ab", krl.Comment);
        Assert.Equal("ab", SshKrlBuilder.From(krl).Build().Comment);
    }

    [Fact]
    public void TheBuilderRefusesTextItCannotWrite()
    {
        var builder = new SshKrlBuilder();
        Assert.Throws<ArgumentException>(() => builder.Comment = "a\0b");
        Assert.ThrowsAny<ArgumentException>(() => builder.RevokeKeyId(null, "a\ud800"));
        Assert.Throws<ArgumentException>(() => builder.AddExtension("a\0b", default));
        Assert.Throws<ArgumentException>(() => builder.AddCertificateExtension(null, "a\0b", default));
        Assert.ThrowsAny<ArgumentException>(() => SshCertificateOption.ForceCommand("a\ud800"));
    }

    /// <summary>An option made by hand reaches the builder without passing <see cref="SshCertificateOption.ForceCommand"/>.</summary>
    [Fact]
    public void AForceCommandMadeByHandIsNotSignedEither()
    {
        (ISigningKey key, _) = SshFixtures.Signer("ed25519");
        using ISigningKey owned = key;
        var builder = new SshCertificateBuilder(SshFixtures.Public(), SshCertificateType.User) { ValidForAnyPrincipal = true, NeverExpires = true };
        builder.CriticalOptions.Add(SshCertificateOption.WithText("force-command", "ls\0; rm"));

        Assert.Throws<InvalidOperationException>(() => builder.Sign(owned));
    }

    [Theory]
    [InlineData("rsa-sha2-256")]
    [InlineData("rsa-sha2-512")]
    [InlineData("ssh-rsa-cert-v01@openssh.com")]
    [InlineData("rsa-sha2-512-cert-v01@openssh.com")]
    [InlineData("ssh-ed25519-cert-v01@openssh.com")]
    [InlineData("sk-ssh-ed25519-cert-v01@openssh.com")]
    [InlineData("webauthn-sk-ecdsa-sha2-nistp256@openssh.com")]
    [InlineData("ssh-rsa\0")]
    public void AnotherNameForAReadTypeRefusesTheList(string name)
    {
        byte[] key = Renamed(SshFixtures.Public("rsa"), name);

        Assert.False(SshKrl.TryParse(List(Section(2, Wire(key))), out _));
        Assert.False(SshKrl.TryParse(List(CaSection(key, 0x20, [0, 0, 0, 0, 0, 0, 0, 5])), out _));
    }

    [Theory]
    [InlineData("ssh-mldsa44-ed25519@openssh.com")]
    [InlineData("ssh-mldsa44-ed25519-cert-v01@openssh.com")]
    public void AKeyOfAnUnknownTypeStaysAndTheRestStillRevokes(string name)
    {
        SshPublicKey revoked = SshFixtures.Public();
        SshPublicKey ca = SshFixtures.Public();
        byte[] unknown = Wire(name, new byte[40]);
        byte[] list = List(
            Section(2, Wire(unknown, revoked.Blob.ToArray())),
            CaSection(unknown, 0x20, [0, 0, 0, 0, 0, 0, 0, 5]),
            CaSection(ca.Blob.ToArray(), 0x20, [0, 0, 0, 0, 0, 0, 0, 5]));

        SshKrl krl = SshKrl.Parse(list);
        SshKrl rebuilt = SshKrlBuilder.From(krl).Build();

        foreach (SshKrl each in new[] { krl, rebuilt })
        {
            Assert.Equal(SshRevocation.Key, each.Check(revoked));
            Assert.Equal(SshRevocation.Serial, each.Check(Certificate(ca)));
            Assert.Contains(each.ExplicitKeys, k => k.Span.SequenceEqual(unknown));
            Assert.Contains(each.CertificateSections, c => c.CaKey.Span.SequenceEqual(unknown) && c.Serials.Count == 1);
        }
    }
}
