using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Keys.Agents;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.Keys.Tests;

/// <summary>CMS signing with keys held by OpenSSH's ssh-agent, which signs data and never a digest: checked here and by <c>openssl cms -verify</c>.</summary>
public class SshAgentCmsTests : IClassFixture<SshAgentFixture>
{
    private static readonly byte[] Content = Encoding.UTF8.GetBytes("Content-Type: text/plain\r\n\r\nCMS content signed through ssh-agent\r\n");

    private readonly SshAgentFixture _f;

    public SshAgentCmsTests(SshAgentFixture fixture)
    {
        _f = fixture;
        fixture.RequireSsh();
    }

    public static TheoryData<string> Names => ["rsa", "p256", "p384", "p521", "ed25519"];

    private SshAgentKey Key(string name) => new SshAgentClient(new SshAgentOptions { SocketPath = _f.Socket }).GetKey(_f.PublicKey(name));

    private static Certificate SelfSigned(string cn, ISigningKey key) => CertificateBuilder.CreateSelfSigned(
        new CertificateOptions
        {
            Subject = DistinguishedName.Create((KnownOids.CommonName, cn)),
            NotBefore = DateTimeOffset.UtcNow.AddDays(-1),
            NotAfter = DateTimeOffset.UtcNow.AddYears(1),
            Extensions = [Extension.Create(new BasicConstraints(true, null), critical: true), Extension.Create(new KeyUsageExtension(KeyUsages.DigitalSignature | KeyUsages.KeyCertSign), critical: true)],
        },
        X509Signer.FromKey(key));

    [Theory]
    [MemberData(nameof(Names))]
    public async Task EveryWayOfSigningWorks(string name)
    {
        using SshAgentKey key = Key(name);
        Assert.False(((ISigningKey)key).CanSignDigest);
        Certificate cert = SelfSigned("agent " + name, key);
        CmsSignerSpec spec = new() { Certificate = cert, Key = key };
        CmsSignerSpec bare = new() { Certificate = cert, Key = key, SignedAttributes = false };

        foreach (bool detached in new[] { false, true })
        {
            var options = new SignedDataOptions { Detached = detached };
            Check(SignedData.Create(Content, [spec], options).Encoded.ToArray(), cert, detached);
            Check(SignedData.Create(Content, [bare], options).Encoded.ToArray(), cert, detached);

            using var output = new MemoryStream();
            SignedData.SignStream(new MemoryStream(Content), output, [spec], options);
            Check(output.ToArray(), cert, detached);

            using var asyncOutput = new MemoryStream();
            await SignedData.SignStreamAsync(new MemoryStream(Content), asyncOutput, [spec], options);
            Check(asyncOutput.ToArray(), cert, detached);
        }

        HashAlgorithmName hash = SignedData.HashAlgorithmFor(spec);
        Check(SignedData.CreateDetachedFromDigest(CryptographicOperations.HashData(hash, Content), hash, [spec]).Encoded.ToArray(), cert, detached: true);

        foreach (CmsSignerSpec counter in new[] { spec, bare })
        {
            SignedData made = SignedData.Create(Content, [spec]);
            SignedData both = made.WithUnsignedAttribute(0, SignedData.CreateCountersignature(made.Signers[0], counter));
            SignedDataReport report = SignedData.Parse(both.Encoded).Verify();
            Assert.True(report.IsValid);
            Assert.True(Assert.Single(report.Signers[0].Countersignatures).IsValid);
        }
    }

    private static void Check(byte[] message, Certificate cert, bool detached)
    {
        SignedData parsed = SignedData.Parse(message);
        Assert.True((detached ? parsed.Verify(Content) : parsed.Verify()).IsValid);

        TokenTools.RequireOpenSsl();
        string dir = Tools.ShortTemp("sc");
        try
        {
            string File_(string n) => Path.Combine(dir, n);
            File.WriteAllBytes(File_("m.der"), message);
            File.WriteAllText(File_("cert.pem"), cert.ToPem());
            File.WriteAllBytes(File_("content"), Content);
            List<string> args = ["cms", "-verify", "-binary", "-inform", "DER", "-in", File_("m.der"), "-CAfile", File_("cert.pem"), "-purpose", "any", "-out", File_("out")];
            if (detached)
            {
                args.AddRange(["-content", File_("content")]);
            }

            // OpenSSL does not verify an EdDSA signature that has no signed attributes, and before 3.5 none that has them; those cases are
            // checked by this library alone.
            if (cert.PublicKey.KeyAlgorithm == KeyAlgorithm.Ed25519 && (parsed.Signers[0].SignedAttributesEncoded.IsEmpty || !TokenTools.OpenSslAtLeast(3, 5)))
            {
                return;
            }

            var run = TokenTools.Run(TokenTools.OpenSsl!, null, [.. args]);
            Assert.True(run.Code == 0, "openssl cms -verify: " + run.Error);
            Assert.Equal(Content, File.ReadAllBytes(File_("out")));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void ASchemeTheAgentCannotDoIsRefusedByName()
    {
        foreach ((string name, SignatureSpec scheme) in new[]
        {
            ("rsa", SignatureSpec.RsaPss(HashAlgorithmName.SHA256)),
            ("rsa", SignatureSpec.RsaPkcs1(HashAlgorithmName.SHA384)),
            ("p256", SignatureSpec.Ecdsa(HashAlgorithmName.SHA512)),
        })
        {
            using SshAgentKey key = Key(name);
            Certificate cert = SelfSigned("refused " + name, key);
            var e = Assert.Throws<NotSupportedException>(() => SignedData.Create(Content, [new CmsSignerSpec { Certificate = cert, Key = key, SignatureSpec = scheme }]));
            Assert.Contains(scheme.ToString(), e.Message, StringComparison.Ordinal);
        }
    }
}
