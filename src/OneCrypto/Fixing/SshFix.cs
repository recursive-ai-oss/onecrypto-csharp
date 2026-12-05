using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneCrypto.Fixing;

/// <summary>Moves OpenSSH keys that are weak or old-fashioned to Ed25519.</summary>
public static class SshFix
{
    /// <summary>
    /// Replaces an RSA, DSA or ECDSA OpenSSH key with a new Ed25519 key (OpenSSH <c>PROTOCOL.key</c> format). OpenSSH has no post-quantum host or user key type, so this is as far as an SSH key can go;
    /// the result says so, and that the session key exchange (<c>mlkem768x25519-sha256</c>) is the part OpenSSH already protects against a recording.
    /// </summary>
    /// <remarks>Files: <c>private-key</c> (OpenSSH PEM, encrypted when a passphrase is given) and <c>public-key</c> (one <c>authorized_keys</c> line). The old key is untouched; publish the new line, then remove the old one.</remarks>
    /// <param name="old">The key being replaced; its comment is reused.</param>
    /// <param name="target">Must be <see cref="FixTarget.Ed25519"/>.</param>
    /// <param name="comment">The comment for the new key; null reuses the old key's public comment.</param>
    /// <param name="passphrase">The passphrase for the new private key file; empty writes it unencrypted.</param>
    /// <exception cref="FixException"><see cref="FixFailure.UnsupportedTarget"/> for any target but Ed25519.</exception>
    public static FixResult Rotate(SshPublicKey old, FixTarget target, ReadOnlySpan<char> passphrase = default, string? comment = null)
    {
        ArgumentNullException.ThrowIfNull(old);
        ArgumentNullException.ThrowIfNull(target);
        var result = new FixResult("rotate");
        if (target.Kind != FixTargetKind.Ed25519)
        {
            throw new FixException(FixFailure.UnsupportedTarget, $"OpenSSH has no post-quantum key type to rotate to; {target.Name} cannot be an SSH key. Use ed25519.");
        }

        if (old.Type is SshKeyType.Ed25519)
        {
            result.Add(FixAction.Skipped, "private-key", "The key is already Ed25519; OpenSSH has no post-quantum key type yet, so there is nothing further to move to.");
            return result;
        }

        using FixKey key = FixKeys.Generate(target);
        comment ??= old.Comment ?? string.Empty;
        SshPrivateKey created = SshPrivateKey.Create(key.Info, comment, passphrase);
        result.AddFile("private-key", System.Text.Encoding.ASCII.GetBytes(created.ToPem()), "A new Ed25519 OpenSSH private key" + (passphrase.IsEmpty ? " (not passphrase-protected)." : " (passphrase-protected)."));
        string line = created.PublicKey.ToAuthorizedKey(comment) + "\n";
        result.AddFile("public-key", System.Text.Encoding.ASCII.GetBytes(line), "The matching public key as an authorized_keys line: add it where the old one is accepted, then remove the old one.");
        result.Add(FixAction.Kept, "old-key", $"The old {old.TypeName} key {old.Fingerprint} is unchanged.");
        result.Add(FixAction.Skipped, "post-quantum", "OpenSSH has no post-quantum host or user key type, so the key moves to Ed25519 only. Sessions are protected against recording by the mlkem768x25519-sha256 key exchange, which is on by default in current OpenSSH.");
        return result;
    }
}
