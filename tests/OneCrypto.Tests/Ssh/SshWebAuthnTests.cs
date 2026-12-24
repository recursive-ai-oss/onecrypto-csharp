using System.Buffers.Binary;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Wire.Ssh;
using static OneCrypto.Tests.Ssh.SshFixtures;

namespace OneCrypto.Tests.Ssh;

/// <summary>FIDO and WebAuthn signatures, made by a software stand-in for the authenticator (PROTOCOL.u2f).</summary>
public class SshWebAuthnTests
{
    private const string Origin = "https://example.test";
    private const string WebAuthn = "webauthn-sk-ecdsa-sha2-nistp256@openssh.com";
    private static readonly string[] s_allowed = [WebAuthn, "sk-ecdsa-sha2-nistp256@openssh.com", "sk-ssh-ed25519@openssh.com"];
    private static readonly byte[] s_message = "a message to sign"u8.ToArray();

    private sealed class Authenticator : IDisposable
    {
        private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        public Authenticator()
        {
            ECParameters p = _key.ExportParameters(false);
            Public = SshPublicKey.Parse(Wire("sk-ecdsa-sha2-nistp256@openssh.com", "nistp256", new byte[] { 4 }.Concat(p.Q.X!).Concat(p.Q.Y!).ToArray(), "ssh:"));
        }

        public SshPublicKey Public { get; }

        public byte[] Sign(string algorithm, byte[] data, byte flags = 1, string? clientData = null, string origin = Origin, byte[]? extensions = null)
        {
            bool web = algorithm == WebAuthn;
            extensions ??= [];
            clientData ??= ClientData(data);
            byte[] counter = new byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(counter, 9);
            byte[] signed = [.. SHA256.HashData("ssh:"u8), flags, .. counter, .. extensions, .. SHA256.HashData(web ? Encoding.UTF8.GetBytes(clientData) : data)];
            byte[] rs = _key.SignData(signed, HashAlgorithmName.SHA256);
            using var inner = new SshWriter();
            inner.WriteMpint(rs.AsSpan(0, 32));
            inner.WriteMpint(rs.AsSpan(32));
            byte[] blob = [.. Wire(algorithm, inner.Written.ToArray()), flags, .. counter];
            return web ? [.. blob, .. Wire(origin, clientData, extensions)] : blob;
        }

        public void Dispose() => _key.Dispose();
    }

    private static string ClientData(byte[] data, string origin = Origin, string tail = "") =>
        $"{{\"type\":\"webauthn.get\",\"challenge\":\"{Base64Url.EncodeToString(data)}\",\"origin\":\"{origin}\"{tail}}}";

    [Fact]
    public void WebAuthnSignaturesVerifyAndReportOriginAndFlags()
    {
        using var a = new Authenticator();
        byte[] sig = a.Sign(WebAuthn, s_message, flags: 5, clientData: ClientData(s_message, tail: ",\"crossOrigin\":false"));
        SshSignatureCheck check = a.Public.VerifySignature(s_message, sig, s_allowed);
        Assert.Equal(SshSignatureStatus.Valid, check.Status);
        Assert.Equal((Origin, (byte)5, 9U, true, true), (check.Origin, check.Flags!.Value, check.Counter!.Value, check.UserPresent, check.UserVerified));
        Assert.StartsWith("{\"type\"", Encoding.UTF8.GetString(check.ClientData.Span));

        // Absent user presence is reported, not refused: that is the server's rule to apply.
        Assert.False(a.Public.VerifySignature(s_message, a.Sign(WebAuthn, s_message, flags: 0), s_allowed).UserPresent);
        Assert.Equal(SshSignatureStatus.Valid, a.Public.VerifySignature(s_message, a.Sign(WebAuthn, s_message, flags: 0x81, extensions: [0xA0]), s_allowed).Status);
        Assert.Equal(SshSignatureStatus.Valid, a.Public.VerifySignature(s_message, a.Sign("sk-ecdsa-sha2-nistp256@openssh.com", s_message), s_allowed).Status);
        Assert.Equal(SshSignatureStatus.Invalid, a.Public.VerifySignature("other"u8, a.Sign("sk-ecdsa-sha2-nistp256@openssh.com", s_message), s_allowed).Status);
    }

    [Fact]
    public void ClientDataThatDoesNotBindTheMessageIsRefused()
    {
        using var a = new Authenticator();
        string good = ClientData(s_message);
        string challenge = Base64Url.EncodeToString(s_message);
        var bad = new List<byte[]>
        {
            a.Sign(WebAuthn, s_message, clientData: ClientData("other"u8.ToArray())),
            a.Sign(WebAuthn, s_message, clientData: good.Replace("webauthn.get", "webauthn.create")),
            a.Sign(WebAuthn, s_message, clientData: ClientData(s_message, "https://evil.test")),
            a.Sign(WebAuthn, s_message, clientData: good[..^1]),
            a.Sign(WebAuthn, s_message, clientData: ClientData(s_message, tail: ",\"challenge\":\"AAAA\"")),
            a.Sign(WebAuthn, s_message, clientData: ClientData(s_message, tail: "x")),
            a.Sign(WebAuthn, s_message, clientData: " " + good),
            a.Sign(WebAuthn, s_message, clientData: $"{{\"challenge\":\"{challenge}\",\"type\":\"webauthn.get\",\"origin\":\"{Origin}\"}}"),
            a.Sign(WebAuthn, s_message, origin: "a\"b", clientData: ClientData(s_message, "a\"b")),
            a.Sign(WebAuthn, s_message, flags: 0x81),
            a.Sign(WebAuthn, s_message, flags: 1, extensions: [0xA0]),
        };
        foreach (byte[] sig in bad)
        {
            Assert.Equal(SshSignatureStatus.Invalid, a.Public.VerifySignature(s_message, sig, s_allowed).Status);
        }

        byte[] ok = a.Sign(WebAuthn, s_message);
        for (int i = 0; i < ok.Length; i++)
        {
            Assert.NotEqual(SshSignatureStatus.Valid, a.Public.VerifySignature(s_message, ok.AsSpan(0, i), s_allowed).Status);
        }
    }

    [Fact]
    public void SkEd25519Verifies()
    {
        using Ed25519PrivateKey key = Ed25519PrivateKey.FromSeed(RandomNumberGenerator.GetBytes(32));
        byte[] pub = new byte[32];
        key.PublicKey.Export(pub);
        SshPublicKey sk = SshPublicKey.Parse(Wire("sk-ssh-ed25519@openssh.com", pub, "ssh:"));
        byte[] signed = [.. SHA256.HashData("ssh:"u8), 1, 0, 0, 0, 2, .. SHA256.HashData(s_message)];
        using var signer = RecursiveAI.OneCrypto.Keys.PrivateKey.FromEd25519(key);
        byte[] sig = signer.Sign(signed, RecursiveAI.OneCrypto.Keys.SignatureSpec.Ed25519());
        byte[] blob = [.. Wire("sk-ssh-ed25519@openssh.com", sig), 1, 0, 0, 0, 2];
        Assert.Equal(SshSignatureStatus.Valid, sk.VerifySignature(s_message, blob, s_allowed).Status);
        Assert.Equal(SshSignatureStatus.UnsupportedAlgorithm, Public().VerifySignature(s_message, blob, s_allowed).Status);
    }

    [Fact]
    public void SshKeygenAcceptsTheSameWebAuthnSignatures()
    {
        Assert.SkipWhen(Keygen is null, "ssh-keygen is not installed");
        using var a = new Authenticator();
        string dir = ToolRunner.TempDir("webauthn");
        byte[] signed = [.. "SSHSIG"u8, .. Wire("file", "", "sha512", SHA512.HashData(s_message))];
        byte[] sig = a.Sign(WebAuthn, signed);
        Assert.Equal(SshSignatureStatus.Valid, a.Public.VerifySignature(signed, sig, s_allowed).Status);
        byte[] blob = [.. "SSHSIG"u8, .. Wire(1U, a.Public.Blob.ToArray(), "file", "", "sha512", sig)];
        Write(dir, "sig", "-----BEGIN SSH SIGNATURE-----\n" + Convert.ToBase64String(blob, Base64FormattingOptions.InsertLineBreaks).Replace("\r", "") + "\n-----END SSH SIGNATURE-----\n");
        File.WriteAllBytes(Path.Combine(dir, "msg"), s_message);
        (int code, string output) = ToolRunner.Run("/bin/sh", dir, "-c", $"'{Keygen}' -Y check-novalidate -n file -s sig < msg");
        Assert.True(code == 0, output);
    }

    // An assertion carries no attested credential data (WebAuthn §6.1), and ssh-keygen refuses a WebAuthn signature that claims to.
    // A plain security-key signature with that bit is accepted by both.
    [Theory]
    [InlineData(true, 0x01, true)]
    [InlineData(true, 0x1D, true)]
    [InlineData(true, 0x22, true)]
    [InlineData(true, 0x81, true)]
    [InlineData(true, 0x40, false)]
    [InlineData(true, 0x41, false)]
    [InlineData(true, 0xC1, false)]
    [InlineData(false, 0x41, true)]
    public void AttestedCredentialDataFlagAsSshKeygenTakesIt(bool web, int flags, bool accepted)
    {
        using var a = new Authenticator();
        string dir = ToolRunner.TempDir("webauthn-flags");
        byte[] signed = [.. "SSHSIG"u8, .. Wire("file", "", "sha512", SHA512.HashData(s_message))];
        byte[] extensions = (flags & 0x80) != 0 ? [0xA0] : [];
        byte[] sig = a.Sign(web ? WebAuthn : "sk-ecdsa-sha2-nistp256@openssh.com", signed, (byte)flags, extensions: extensions);
        Assert.Equal(accepted ? SshSignatureStatus.Valid : SshSignatureStatus.Invalid, a.Public.VerifySignature(signed, sig, s_allowed).Status);
        if (Keygen is null)
        {
            return;
        }

        byte[] blob = [.. "SSHSIG"u8, .. Wire(1U, a.Public.Blob.ToArray(), "file", "", "sha512", sig)];
        Write(dir, "sig", "-----BEGIN SSH SIGNATURE-----\n" + Convert.ToBase64String(blob) + "\n-----END SSH SIGNATURE-----\n");
        File.WriteAllBytes(Path.Combine(dir, "msg"), s_message);
        (int code, string output) = ToolRunner.Run("/bin/sh", dir, "-c", $"'{Keygen}' -Y check-novalidate -n file -s sig < msg");
        Assert.True(accepted == (code == 0), output);
    }
}
