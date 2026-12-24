using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Wire.Ssh;
using Xunit;

namespace RecursiveAI.OneCrypto.Files.Tests;

public class FilesBehaviorTests
{
    // PROTOCOL.sshsig §2: the namespace must not be the empty string.
    [Fact]
    public void AnSshSignatureWithAnEmptyNamespaceIsRefused()
    {
        using var key = new SshWriter();
        key.WriteString("ssh-ed25519");
        key.WriteString(new byte[32]);
        using var signature = new SshWriter();
        signature.WriteString("ssh-ed25519");
        signature.WriteString(new byte[64]);
        using var w = new SshWriter();
        w.WriteRaw("SSHSIG"u8);
        w.WriteUInt32(1);
        w.WriteString(key.Written);
        w.WriteString(string.Empty);
        w.WriteString(ReadOnlySpan<byte>.Empty);
        w.WriteString("sha512");
        w.WriteString(signature.Written);
        byte[] blob = w.ToArray();
        string armored = "-----BEGIN SSH SIGNATURE-----\n" + Convert.ToBase64String(blob) + "\n-----END SSH SIGNATURE-----\n";

        Assert.Throws<SshParseException>(() => SshSignature.ParseBlob(blob));
        Assert.Throws<SshParseException>(() => SshSignature.Parse(armored));
        Assert.False(SshSignature.TryParse(armored, out SshSignature? parsed));
        Assert.Null(parsed);
    }

    private static readonly byte[] Message = Encoding.UTF8.GetBytes("a message that is not very long, but not empty either");

    [Fact]
    public void AgeX25519AndHybridRoundTripBinaryAndArmor()
    {
        foreach ((string id, string rec) in new[] { Age.GenerateClassicalIdentity(), Age.GenerateIdentity() })
        {
            byte[] file = Age.Encrypt(Message, rec);
            Assert.Equal(Message, Age.Decrypt(file, id));
            byte[] armored = AgeFile.Encrypt(Message, [AgeRecipient.Parse(rec)], armor: true);
            Assert.StartsWith("-----BEGIN AGE ENCRYPTED FILE-----\n", Encoding.ASCII.GetString(armored));
            Assert.Equal(Message, Age.Decrypt(armored, id));
        }
    }

    [Fact]
    public void AgePassphraseRoundTripAndWorkFactorLimit()
    {
        byte[] file = AgeFile.Encrypt(Message, [new AgeScryptRecipient("pw", 10)]);
        Assert.Equal(Message, Age.DecryptWithPassphrase(file, "pw"));
        Assert.Throws<AgeException>(() => Age.DecryptWithPassphrase(file, "other"));
        using var strict = new AgeScryptIdentity("pw", maxWorkFactor: 9);
        AgeException e = Assert.Throws<AgeException>(() => AgeFile.Decrypt(file, [strict]));
        Assert.Equal(AgeError.LimitExceeded, e.Error);
    }

    [Fact]
    public void AgeRejectsMixedRecipientsAndTamperingFailsClosed()
    {
        (string id, string rec) = Age.GenerateClassicalIdentity();
        (_, string pq) = Age.GenerateIdentity();
        Assert.Throws<ArgumentException>(() => Age.Encrypt(Message, rec, pq));
        Assert.Throws<ArgumentException>(() => AgeFile.Encrypt(Message, [AgeRecipient.Parse(rec), new AgeScryptRecipient("pw", 10)]));

        byte[] file = Age.Encrypt(Message, rec);
        for (int i = 0; i < file.Length; i += 7)
        {
            byte[] bad = (byte[])file.Clone();
            bad[i] ^= 1;
            Assert.False(AgeFile.TryDecrypt(bad, AgeIdentity.ParseFile(id), out byte[]? plain, out _), $"flip at {i}");
            Assert.Null(plain);
        }

        Assert.False(AgeFile.TryDecrypt(file.AsSpan(0, file.Length - 1), AgeIdentity.ParseFile(id), out _, out AgeError error));
        Assert.Equal(AgeError.PayloadInvalid, error);
    }

    [Fact]
    public void AgeStreamsLargerThanOneChunk()
    {
        byte[] big = RandomNumberGenerator.GetBytes((3 * 65536) + 123);
        (string id, string rec) = Age.GenerateIdentity();
        using var enc = new MemoryStream();
        Age.Encrypt(new MemoryStream(big), enc, rec);
        enc.Position = 0;
        using var dec = new MemoryStream();
        Age.Decrypt(enc, dec, id);
        Assert.Equal(big, dec.ToArray());
    }

    [Fact]
    public void AgeIdentityStringsRoundTrip()
    {
        (string id, string rec) = Age.GenerateIdentity();
        Assert.StartsWith("AGE-SECRET-KEY-PQ-1", id, StringComparison.Ordinal);
        Assert.StartsWith("age1pq1", rec, StringComparison.Ordinal);
        Assert.Equal(rec, ((AgeHybridIdentity)AgeIdentity.Parse(id)).Recipient.ToString());
        (string cid, string crec) = Age.GenerateClassicalIdentity();
        Assert.Equal(crec, ((AgeX25519Identity)AgeIdentity.Parse(cid)).Recipient.ToString());
        Assert.False(AgeRecipient.TryParse("age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq", out _));
    }

    [Fact]
    public void MinisignSignVerifyAndTamper()
    {
        using MinisignSecretKey key = MinisignSecretKey.Generate();
        string secret = key.ToFile(string.Empty);
        string pub = key.PublicKey.ToString();
        string sig = Minisign.Sign(secret, string.Empty, Message, "timestamp:1\tfile:m");
        MinisignVerification ok = Minisign.Verify(pub, sig, Message);
        Assert.True(ok.IsValid);
        Assert.Equal("timestamp:1\tfile:m", ok.TrustedComment);
        Assert.Equal(MinisignStatus.SignatureInvalid, Minisign.Verify(pub, sig, Message.AsSpan(1)).Status);
        string forged = sig.Replace("timestamp:1", "timestamp:2", StringComparison.Ordinal);
        Assert.Equal(MinisignStatus.TrustedCommentInvalid, Minisign.Verify(pub, forged, Message).Status);
        using MinisignSecretKey other = MinisignSecretKey.Generate();
        Assert.Equal(MinisignStatus.KeyIdMismatch, Minisign.Verify(other.PublicKey.ToString(), sig, Message).Status);
        Assert.False(MinisignSignature.TryParse("not a signature", out _));
    }

    [Fact]
    public void SignifyProtectedKeyAndVerify()
    {
        using SignifySecretKey key = SignifySecretKey.Generate();
        string file = key.ToFile("pw", rounds: 4);
        string sig = Minisign.SignifySign(file, "pw", Message);
        Assert.True(Minisign.SignifyVerify(key.PublicKey.ToString(), sig, Message).IsValid);
        Assert.False(Minisign.SignifyVerify(key.PublicKey.ToString(), sig, Message.AsSpan(1)).IsValid);
        MinisignFormatException e = Assert.Throws<MinisignFormatException>(() => SignifySecretKey.Parse(file, "nope"));
        Assert.Equal(SignifyFormatError.WrongPasswordOrCorrupt, e.Error);
    }

    [Fact]
    public void SshSigSignVerifyWithAllowedSigners()
    {
        using ISigningKey key = PrivateKey.FromEd25519(Ed25519PrivateKey.Generate(), ownsKey: true);
        SshPublicKey pub = SshPublicKey.FromPublicKeyInfo(key.PublicKey);
        string allowed = $"# comment\nalice@example.com,*@corp.example namespaces=\"file,git\" valid-before=\"20300101Z\" {pub.ToAuthorizedKey()}\n";
        string sig = SshSigner.Sign(key, "file", Message).ToString();
        var now = new DateTimeOffset(2026, 12, 4, 0, 0, 0, TimeSpan.Zero);
        SshAllowedSigners signers = SshAllowedSigners.Parse(allowed);
        SshSignature parsed = SshSignature.Parse(sig);
        Assert.True(signers.Verify(parsed, Message, "alice@example.com", "file", now).IsValid);
        Assert.True(signers.Verify(parsed, Message, "bob@corp.example", "file", now).IsValid);
        Assert.Equal(SshSigStatus.SignerNotAllowed, signers.Verify(parsed, Message, "bob@other.example", "file", now).Status);
        Assert.Equal(SshSigStatus.NamespaceMismatch, signers.Verify(parsed, Message, "alice@example.com", "email", now).Status);
        Assert.Equal(SshSigStatus.SignerNotAllowed, signers.Verify(parsed, Message, "alice@example.com", "file", now.AddYears(10)).Status);
        Assert.Equal(SshSigStatus.SignatureInvalid, signers.Verify(parsed, Message.AsSpan(1), "alice@example.com", "file", now).Status);
        Assert.Equal(["alice@example.com", "*@corp.example"], signers.FindPrincipals(pub, now));
        Assert.Equal(parsed.ToString(), SshSignature.Parse(parsed.ToString()).ToString());
        Assert.False(SshSignature.TryParse("-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----", out _));
    }

    [Fact]
    public void SshSigRejectsEmptyNamespaceAndUnknownHash()
    {
        using ISigningKey key = PrivateKey.FromEd25519(Ed25519PrivateKey.Generate(), ownsKey: true);
        Assert.Throws<ArgumentException>(() => SshSigner.Sign(key, string.Empty, Message));
        Assert.Throws<ArgumentException>(() => SshSigner.Sign(key, "file", Message, "md5"));
    }

    [Fact]
    public void MerkleInclusionProofVerifies()
    {
        // A tree of three leaves: the audit path of leaf 2 is just the hash of the first two leaves' parent (RFC 9162 §2.1.3).
        byte[][] leaves = [[1], [2], [3]];
        byte[] H(byte prefix, params byte[][] parts) => SHA256.HashData([prefix, .. parts.SelectMany(p => p)]);
        byte[] l0 = H(0, leaves[0]), l1 = H(0, leaves[1]), l2 = H(0, leaves[2]);
        byte[] n01 = H(1, l0, l1);
        byte[] root = H(1, n01, l2);
        Assert.True(SigstoreVerifier.MerkleRoot(l2, 2, 3, [n01], root));
        Assert.False(SigstoreVerifier.MerkleRoot(l1, 2, 3, [n01], root));
        Assert.True(SigstoreVerifier.MerkleRoot(l0, 0, 3, [l1, l2], root));
        Assert.False(SigstoreVerifier.MerkleRoot(l0, 0, 3, [l1], root));
    }

    [Fact]
    public void SigstoreRejectsMalformedInput()
    {
        Assert.False(SigstoreBundle.TryParse("{", out _));
        Assert.False(SigstoreBundle.TryParse("{\"mediaType\":\"application/json\"}", out _));
        Assert.False(SigstoreTrustedRoot.TryParse("[]", out _));
        Assert.Equal(SigstoreParseError.UnsupportedVersion, Assert.Throws<SigstoreParseException>(() => SigstoreBundle.Parse("{\"mediaType\":\"application/vnd.dev.sigstore.bundle+json;version=9.9\"}")).Error);
    }

    [Fact]
    public void DssePreAuthenticationEncoding()
    {
        Assert.Equal("DSSEv1 4 text 5 hello", Encoding.ASCII.GetString(SigstoreVerifier.Pae("text", "hello"u8)));
    }

    // Found by fuzzing: a leaf certificate with a malformed subject alternative name, and a public key on a curve the platform cannot import, made
    // verification throw instead of failing the identity and signature rules.
    [Theory]
    [InlineData("sigstore-malformed-san.json")]
    [InlineData("sigstore-unknown-curve-key.json")]
    public void AMalformedCertificateFailsVerificationWithoutThrowing(string file)
    {
        string path = System.IO.Path.GetFullPath(System.IO.Path.Combine(ThisDirectory(), "..", "..", "testdata", "fuzz", file));
        SigstoreBundle bundle = SigstoreBundle.Parse(System.IO.File.ReadAllText(path));
        SigstoreTrustedRoot root = SigstoreTrustedRoot.Parse("{\"mediaType\":\"application/vnd.dev.sigstore.trustedroot+json;version=0.1\",\"tlogs\":[],\"certificateAuthorities\":[],\"ctlogs\":[],\"timestampAuthorities\":[]}");
        SigstoreVerification r = SigstoreVerifier.Verify(bundle, SigstoreArtifact.FromBytes("x"u8), SigstorePolicy.ForIdentity("a@example.test", "https://issuer.example.test"), root);
        Assert.False(r.IsValid);
    }

    private static string ThisDirectory([System.Runtime.CompilerServices.CallerFilePath] string path = "") => System.IO.Path.GetDirectoryName(path)!;
}
