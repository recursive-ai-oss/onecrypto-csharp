using System.Text;
using System.Linq;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Files;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace OneCrypto.Fuzz;

/// <summary>
/// The file-format parsers: an age file (armored or binary, header, stanzas, MAC, payload), age recipient and identity strings, minisign and signify
/// keys and signatures, SSHSIG signatures and allowed-signers files, and Sigstore bundle and trusted-root JSON. The bytes are read as text where the
/// format is text. Nothing but each format's typed error may escape.
/// </summary>
internal static class FilesTargets
{
    private static readonly AgeIdentity[] Identities = [AgeHybridIdentity.Generate(), AgeX25519Identity.Generate()];

    public static void RunAge(ReadOnlySpan<byte> data)
    {
        try
        {
            _ = AgeFile.TryDecrypt(data, Identities, out _, out _);
        }
        catch (AgeException)
        {
        }

        string s = Encoding.Latin1.GetString(data);
        _ = AgeRecipient.TryParse(s, out _);
        try
        {
            using AgeIdentity _ = AgeIdentity.Parse(s);
        }
        catch (AgeException)
        {
        }
    }

    public static void RunMinisign(ReadOnlySpan<byte> data)
    {
        string s = Encoding.UTF8.GetString(data);
        _ = MinisignPublicKey.TryParse(s, out _);
        _ = SignifyPublicKey.TryParse(s, out _);
        if (MinisignSignature.TryParse(s, out MinisignSignature? sig) && sig is not null)
        {
            // Whatever parses must write back to something that parses to the same signature.
            if (!MinisignSignature.TryParse(sig.ToString(), out MinisignSignature? again) || again is null || again.ToString() != sig.ToString())
            {
                throw new InvalidOperationException("A minisign signature parsed but did not write back to itself.");
            }
        }

        try
        {
            _ = SignifySignature.Parse(s);
            _ = SignifySignature.ParseEmbedded(data, out _);
        }
        catch (MinisignFormatException)
        {
        }
    }

    public static void RunSsh(ReadOnlySpan<byte> data)
    {
        string s = Encoding.UTF8.GetString(data);
        // The expected namespace must not be empty (PROTOCOL.sshsig §2).
        if (SshSignature.TryParse(s, out SshSignature? sig) && sig is not null && sig.Namespace.Length > 0)
        {
            _ = SshSigVerifier.VerifyCryptography(sig, "fuzz"u8, sig.Namespace);
        }

        _ = SshAllowedSigners.TryParse(s, out _);
        try
        {
            _ = SshSignature.ParseBlob(data);
        }
        catch (SshParseException)
        {
        }
    }

    public static void RunSigstore(ReadOnlySpan<byte> data)
    {
        string s = Encoding.UTF8.GetString(data);
        if (SigstoreBundle.TryParse(s, out SigstoreBundle? bundle) && bundle is not null && SigstoreTrustedRoot.TryParse(Roots, out SigstoreTrustedRoot? root) && root is not null)
        {
            _ = SigstoreVerifier.Verify(bundle, SigstoreArtifact.FromBytes("fuzz"u8), SigstorePolicy.ForIdentity("a@example.test", "https://issuer.example.test"), root);
        }

        _ = SigstoreTrustedRoot.TryParse(s, out _);
    }

    private const string Roots = """{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1","tlogs":[],"certificateAuthorities":[],"ctlogs":[],"timestampAuthorities":[]}""";

    public static IEnumerable<byte[]> AgeSeeds()
    {
        (string id, string rcpt) = Age.GenerateIdentity();
        (string id2, string rcpt2) = Age.GenerateClassicalIdentity();
        yield return Age.Encrypt("seed"u8, rcpt);
        yield return Age.Encrypt("seed"u8, rcpt2);
        yield return AgeFile.Encrypt("seed"u8, [AgeRecipient.Parse(rcpt2)], armor: true);
        yield return Encoding.ASCII.GetBytes(rcpt);
        yield return Encoding.ASCII.GetBytes(id2);
        _ = id;
    }

    public static IEnumerable<byte[]> MinisignSeeds()
    {
        (string pub, string sec) = Minisign.GenerateKeyPair(string.Empty);
        yield return Encoding.UTF8.GetBytes(pub);
        yield return Encoding.UTF8.GetBytes(Minisign.Sign(sec, string.Empty, "seed"u8, "seed comment"));
        (string spub, string ssec) = Minisign.GenerateSignifyKeyPair(string.Empty);
        yield return Encoding.UTF8.GetBytes(spub);
        yield return Encoding.UTF8.GetBytes(Minisign.SignifySign(ssec, string.Empty, "seed"u8));
    }

    public static IEnumerable<byte[]> SshSeeds()
    {
        using Ed25519PrivateKey ed = Ed25519PrivateKey.FromSeed(new byte[32].Select((_, i) => (byte)(i + 7)).ToArray());
        using ISigningKey key = PrivateKey.FromEd25519(ed);
        string pub = SshPublicKey.FromPublicKeyInfo(key.PublicKey).ToAuthorizedKey();
        yield return Encoding.ASCII.GetBytes(SshSigner.Sign(key, "file", "seed"u8).ToString());
        yield return Encoding.ASCII.GetBytes($"# comment\nuser@example.test namespaces=\"file,git\" valid-after=\"20200101\" {pub}\n");
        // An armored signature with an empty namespace, which the parser refuses.
        yield return Convert.FromBase64String("LS0tLS1CRUdJTiBTU0ggU0lHTkFUVVJFLS0tLS0KVTFOSVUwbEhBQUFBQVFBQUFETUFBQUFMYzNOb0xXVmtNalUxTVRrQUFBQWdBTkJhTFI2aVVUbHRWWHI3MUZpTFBHMloyK3VYTCswUQpveVZpNmliYzNQb0FBQUFBQUFBQUdjMmhoTlRFeUFBQUFsc1pRQUFBQUFBRVptbHNaUUFBQUFBQUFBQUdjMmhoTlRFeUFBQUFVd0FBQUF0emMyZ3RaV1F5TlRVeE9RQUFBRUJYeUw5OXdvWlNoQit1WEwrMFEKb3lWaTZpYmMzUG9BQUFBRVppbHNaUUFBQUFBQUFBQUdjMmhoTlRFeUFBQUFsc1pRQUFBQUFBQUFBR2N5TlRVTmNBQwotLS0tLUVORCBTU0ggU0lHTkFUVVJFLS0tLS0=");
    }

    public static IEnumerable<byte[]> SigstoreSeeds()
    {
        yield return Encoding.UTF8.GetBytes(Roots);
        yield return Encoding.UTF8.GetBytes("""{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","verificationMaterial":{"publicKey":{"hint":"k"},"tlogEntries":[]},"messageSignature":{"messageDigest":{"algorithm":"SHA2_256","digest":"AAAA"},"signature":"AAAA"}}""");
        string? dir = Environment.GetEnvironmentVariable("ONECRYPTO_VECTORS");
        string? root = dir is null ? null : Path.Combine(dir, "sigstore-conformance", "assets", "bundle-verify");
        if (root is not null && Directory.Exists(root))
        {
            foreach (string d in Directory.GetDirectories(root).Take(12))
            {
                string f = Path.Combine(d, "bundle.sigstore.json");
                if (File.Exists(f) && new FileInfo(f).Length < 16384)
                {
                    yield return File.ReadAllBytes(f);
                }
            }
        }
    }
}
