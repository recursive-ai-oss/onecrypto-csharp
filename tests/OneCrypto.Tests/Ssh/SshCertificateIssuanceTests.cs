using System.Security.Cryptography;
using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Wire.Ssh;
using static OneCrypto.Tests.Ssh.SshFixtures;

namespace OneCrypto.Tests.Ssh;

public class SshCertificateIssuanceTests
{
    private static readonly DateTimeOffset s_from = new(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);

    private static SshPublicKey SkKey() => SshPublicKey.Parse(Wire("sk-ssh-ed25519@openssh.com", RandomNumberGenerator.GetBytes(32), "ssh:"));

    private static SshCertificateBuilder Full(SshPublicKey subject)
    {
        var b = new SshCertificateBuilder(subject, SshCertificateType.User)
        {
            Serial = 42,
            KeyId = "alice@example.com",
            ValidAfter = s_from,
            ValidBefore = s_from.AddDays(30),
        };
        b.Principals.Add("alice");
        b.Principals.Add("root");

        // Added out of order: the certificate must hold them in lexical order.
        b.CriticalOptions.Add(SshCertificateOption.VerifyRequired);
        b.CriticalOptions.Add(SshCertificateOption.SourceAddress("10.0.0.0/8", "::1/128"));
        b.CriticalOptions.Add(SshCertificateOption.ForceCommand("/bin/true"));
        foreach (SshCertificateOption o in SshCertificateOption.StandardUserExtensions.Reverse())
        {
            b.Extensions.Add(o);
        }

        return b;
    }

    [Theory]
    [InlineData("ed25519", "ed25519", "ssh-ed25519")]
    [InlineData("p256", "p384", "ecdsa-sha2-nistp256")]
    [InlineData("p384", "p521", "ecdsa-sha2-nistp384")]
    [InlineData("p521", "p256", "ecdsa-sha2-nistp521")]
    [InlineData("rsa", "rsa", "rsa-sha2-512")]
    [InlineData("ed25519", "sk", "ssh-ed25519")]
    public async Task IssuedCertificatesVerifyAndSshKeygenReadsTheSameFields(string caKind, string subjectKind, string algorithm)
    {
        (ISigningKey ca, SshPublicKey caPublic) = Signer(caKind);
        using ISigningKey owned = ca;
        SshPublicKey subject = subjectKind == "sk" ? SkKey() : Public(subjectKind);
        SshCertificate cert = await Full(subject).SignAsync(ca);

        Assert.Equal(SshSignatureStatus.Valid, cert.VerifySignature());
        Assert.Equal(subject, cert.PublicKey);
        Assert.Equal(caPublic, cert.SignatureKey);
        Assert.Equal(["alice", "root"], cert.Principals);
        Assert.Equal(["force-command", "source-address", "verify-required"], cert.CriticalOptions.Select(o => o.Name));
        Assert.True(cert.CriticalOptions[0].TryReadText(out string? command));
        Assert.Equal("/bin/true", command);
        Assert.True(cert.IsValidAt(s_from));
        Assert.False(cert.IsValidAt(s_from.AddDays(30)));

        if (Keygen is null)
        {
            return;
        }

        string dir = ToolRunner.TempDir("ssh-cert");
        Write(dir, "k-cert.pub", cert.ToLine("c") + "\n");
        (int code, string output) = ToolRunner.Run("/usr/bin/env", dir, "TZ=UTC", Keygen, "-L", "-f", "k-cert.pub");
        Assert.True(code == 0, output);
        foreach (string expected in new[]
        {
            cert.TypeName + " user certificate", subject.Fingerprint, caPublic.Fingerprint, "(using " + algorithm + ")", "Key ID: \"alice@example.com\"",
            "Serial: 42", "Valid: from 2026-01-02T03:04:05 to 2026-02-01T03:04:05", "alice", "root", "force-command /bin/true",
            "source-address 10.0.0.0/8,::1/128", "verify-required", "permit-X11-forwarding", "permit-agent-forwarding", "permit-port-forwarding",
            "permit-pty", "permit-user-rc",
        })
        {
            Assert.Contains(expected, output);
        }

        Assert.DoesNotContain("UNKNOWN", output);
    }

    [Theory]
    [InlineData("ed25519")]
    [InlineData("ecdsa")]
    [InlineData("rsa")]
    [InlineData("sk")]
    public void CertificatesSshKeygenIssuesParse(string subjectKind)
    {
        Assert.SkipWhen(Keygen is null, "ssh-keygen is not installed");
        string dir = ToolRunner.TempDir("ssh-cert-s");
        Run(dir, "-q", "-t", "ed25519", "-N", "", "-f", "ca");
        if (subjectKind == "sk")
        {
            Write(dir, "k.pub", SkKey().ToAuthorizedKey() + "\n");
        }
        else
        {
            Run(dir, "-q", "-t", subjectKind, "-N", "", "-f", "k");
        }

        Run(dir, "-q", "-s", "ca", "-I", "id", "-n", "a,b", "-z", "7", "-V", "+1d", "-O", "force-command=ls -l", "-O", "critical:x@example.com", "-O", "extension:y@example.com=1", "k.pub");
        SshCertificate cert = SshCertificate.ParseLine(File.ReadAllText(Path.Combine(dir, "k-cert.pub")));
        Assert.Equal(SshSignatureStatus.Valid, cert.VerifySignature());
        Assert.Equal((7UL, "id", SshCertificateType.User), (cert.Serial, cert.KeyId, cert.CertificateType));
        Assert.Equal(["a", "b"], cert.Principals);
        Assert.Equal(SshPublicKey.ParseAuthorizedKey(File.ReadAllText(Path.Combine(dir, "k.pub"))), cert.PublicKey);
    }

    [Fact]
    public void UnlimitedCertificatesAreAskedForByName()
    {
        (ISigningKey ca, _) = Signer("ed25519");
        using ISigningKey owned = ca;
        SshPublicKey subject = Public();
        var b = new SshCertificateBuilder(subject, SshCertificateType.Host) { NeverExpires = true };
        Assert.Throws<InvalidOperationException>(() => b.Sign(ca));
        b.Principals.Add("host.example");
        b.NeverExpires = false;
        Assert.Throws<InvalidOperationException>(() => b.Sign(ca));
        b.ValidBefore = s_from;
        b.ValidAfter = s_from;
        Assert.Throws<InvalidOperationException>(() => b.Sign(ca));

        var any = new SshCertificateBuilder(subject, SshCertificateType.Host) { ValidForAnyPrincipal = true, NeverExpires = true };
        SshCertificate cert = any.Sign(ca);
        Assert.Empty(cert.Principals);
        Assert.Empty(cert.Extensions);
        Assert.Equal(ulong.MaxValue, cert.ValidBeforeSeconds);
        any.Principals.Add("x");
        Assert.Throws<InvalidOperationException>(() => any.Sign(ca));
    }

    [Fact]
    public void ContradictoryAndRefusedRequestsFail()
    {
        (ISigningKey ca, _) = Signer("ed25519");
        using ISigningKey owned = ca;
        SshCertificateBuilder Host() => new(Public(), SshCertificateType.Host) { ValidForAnyPrincipal = true, NeverExpires = true };

        SshCertificateBuilder b = Host();
        b.Extensions.Add(SshCertificateOption.Flag("a@b"));
        b.Extensions.Add(SshCertificateOption.Flag("a@b"));
        Assert.Throws<InvalidOperationException>(() => b.Sign(ca));

        b = Host();
        b.CriticalOptions.Add(SshCertificateOption.ForceCommand("x"));
        Assert.Throws<InvalidOperationException>(() => b.Sign(ca));

        var many = new SshCertificateBuilder(Public(), SshCertificateType.User) { NeverExpires = true };
        for (int i = 0; i < 257; i++)
        {
            many.Principals.Add("p" + i);
        }

        Assert.Throws<InvalidOperationException>(() => many.Sign(ca));

        using var weak = PrivateKey.FromRsa(RSA.Create(1024), ownsKey: true);
        Assert.Throws<PolicyViolationException>(() => Host().Sign(weak));
    }

    [Fact]
    public void ASignerThatSignsSomethingElseIsCaught()
    {
        (ISigningKey ca, _) = Signer("ed25519");
        using var lying = new LyingSigner(ca);
        var b = new SshCertificateBuilder(Public(), SshCertificateType.Host) { ValidForAnyPrincipal = true, NeverExpires = true };
        Assert.Throws<CryptographicException>(() => b.Sign(lying));
    }

    private sealed class LyingSigner(ISigningKey inner) : ISigningKey
    {
        public RecursiveAI.OneCrypto.PublicKeyInfo PublicKey => inner.PublicKey;

        public KeyCapabilities Capabilities => inner.Capabilities;

        public SignatureSpec DefaultSpec => inner.DefaultSpec;

        public bool Supports(SignatureSpec spec) => inner.Supports(spec);

        public byte[] Sign(ReadOnlySpan<byte> data, SignatureSpec spec) => inner.Sign("other"u8, spec);

        public byte[] SignDigest(ReadOnlySpan<byte> digest, SignatureSpec spec) => inner.SignDigest(digest, spec);

        public void Dispose() => inner.Dispose();
    }

    [Fact]
    public void HostileCertificatesAreRefusedWithTypedErrors()
    {
        (ISigningKey ca, SshPublicKey caPublic) = Signer("ed25519");
        using ISigningKey owned = ca;
        SshPublicKey subject = Public();

        byte[] Craft(byte[] keyId, byte[] principals, byte[] critical) => Wire(
            "ssh-ed25519-cert-v01@openssh.com", new byte[32], subject.Ed25519Key.ToArray(), 0UL, 1U, keyId, principals, 0UL, ulong.MaxValue,
            critical, Array.Empty<byte>(), Array.Empty<byte>(), caPublic.Blob.ToArray(), new byte[4]);

        SshCertificate.Parse(Craft([], Wire("a"), Wire("a@b", "", "c@d", "")));
        foreach (byte[] bad in new[]
        {
            Craft([], [], Wire("c@d", "", "a@b", "")),
            Craft([], [], Wire("a@b", "", "a@b", "")),
            Craft([0], [], []),
            Craft([], Wire(new byte[] { 0xFF }), []),
            Craft([], Wire("a\0b"), []),
            Craft([], Wire([.. Enumerable.Repeat<object>("p", 257)]), []),
            new byte[300 * 1024],
        })
        {
            Assert.Throws<SshParseException>(() => SshCertificate.Parse(bad));
        }

        byte[] good = new SshCertificateBuilder(subject, SshCertificateType.Host) { ValidForAnyPrincipal = true, NeverExpires = true }.Sign(ca).Blob.ToArray();
        for (int i = 0; i < good.Length; i++)
        {
            Assert.False(SshCertificate.TryParse(good.AsSpan(0, i), out _));
            byte[] flipped = [.. good];
            flipped[i] ^= 0x41;
            if (SshCertificate.TryParse(flipped, out SshCertificate? c))
            {
                Assert.NotEqual(SshSignatureStatus.Valid, c!.VerifySignature());
            }
        }
    }
}
