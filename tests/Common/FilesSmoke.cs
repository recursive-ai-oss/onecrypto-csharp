using System.Text;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Files;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace OneCrypto.Smoke;

/// <summary>
/// The file formats in an app that has to be trimmed and AOT-compiled, or run in the browser: a minisign signature (unprotected key, so no scrypt),
/// an SSHSIG signature checked through an allowed-signers file, an age file to a post-quantum hybrid recipient, and a malformed Sigstore bundle
/// refused with its typed error. Every wrong answer must be rejected as well as every right one accepted.
/// </summary>
internal static class FilesSmoke
{
    public static bool Run()
    {
        byte[] data = Encoding.UTF8.GetBytes("files smoke");

        // minisign: sign, verify, reject a changed message.
        (string pub, string sec) = Minisign.GenerateKeyPair(string.Empty);
        string sig = Minisign.Sign(sec, string.Empty, data, "smoke");
        if (!Minisign.Verify(pub, sig, data).IsValid || Minisign.Verify(pub, sig, Encoding.UTF8.GetBytes("changed")).IsValid)
        {
            return false;
        }

        // SSHSIG with an Ed25519 key: the allowed-signers line is made from the key's own public half.
        byte[] seed = new byte[32];
        for (int i = 0; i < seed.Length; i++)
        {
            seed[i] = (byte)(i + 1);
        }

        using Ed25519PrivateKey ed = Ed25519PrivateKey.FromSeed(seed);
        using ISigningKey key = PrivateKey.FromEd25519(ed);
        SshPublicKey ssh = SshPublicKey.FromPublicKeyInfo(key.PublicKey);
        string armored = SshSigner.Sign(key, "file", data).ToString();
        string allowed = "smoke@example.test " + ssh.ToAuthorizedKey();
        if (!Ssh.Verify(armored, data, allowed, "smoke@example.test", "file").IsValid
            || Ssh.Verify(armored, data, allowed, "smoke@example.test", "git").IsValid
            || Ssh.Verify(armored, Encoding.UTF8.GetBytes("changed"), allowed, "smoke@example.test", "file").IsValid)
        {
            return false;
        }

        // age to the post-quantum hybrid recipient (X-Wing: our ML-KEM and X25519, payload under ChaCha20-Poly1305).
        (string identity, string recipient) = Age.GenerateIdentity();
        byte[] file = Age.Encrypt(data, recipient);
        if (!Age.Decrypt(file, identity).AsSpan().SequenceEqual(data))
        {
            return false;
        }

        file[^1] ^= 1;
        try
        {
            _ = Age.Decrypt(file, identity);
            return false;
        }
        catch (AgeException)
        {
        }

        try
        {
            _ = Sigstore.Verify("{}", data, "a@example.test", "https://issuer.example.test", "{}");
            return false;
        }
        catch (SigstoreParseException)
        {
        }

        return true;
    }
}
