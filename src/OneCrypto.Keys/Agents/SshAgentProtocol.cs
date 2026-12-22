using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Wire.Ssh;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Keys.Agents;

/// <summary>The ssh-agent message numbers and signature encodings (RFC 9987; OpenSSH PROTOCOL.agent) shared by the client and the responder.</summary>
internal static class SshAgentProtocol
{
    // RFC 9987 §8.1.
    public const byte Failure = 5, Success = 6, RequestIdentities = 11, IdentitiesAnswer = 12, SignRequest = 13, SignResponse = 14;
    public const byte RemoveIdentity = 18, RemoveAllIdentities = 19, Lock = 22, Unlock = 23, Extension = 27, ExtensionFailure = 28, ExtensionResponse = 29;

    // RFC 9987 §8.3.
    public const uint RsaSha256 = 2, RsaSha512 = 4;

    public const string SessionBind = "session-bind@openssh.com";
    public const string RestrictDestination = "restrict-destination-v00@openssh.com";

    public static uint FlagsFor(SignatureSpec spec) =>
        spec.Kind != SignatureKind.RsaPkcs1 ? 0u : spec.Hash == HashAlgorithmName.SHA256 ? RsaSha256 : spec.Hash == HashAlgorithmName.SHA512 ? RsaSha512 : 0u;

    /// <summary>RFC 5656 §3.1.2: an ECDSA signature blob holds two mpints, r and s. Returns them as fixed-width r || s.</summary>
    /// <exception cref="SshParseException">The blob is malformed or a number is longer than the curve allows.</exception>
    public static byte[] ReadEcdsaSignature(ReadOnlySpan<byte> blob, int keySizeBits)
    {
        var r = new SshReader(blob, "SSH ECDSA signature");
        ReadOnlySpan<byte> rr = r.ReadMpint(), ss = r.ReadMpint();
        r.ThrowIfNotEmpty();
        int n = (keySizeBits + 7) / 8;
        if (rr.Length > n || ss.Length > n)
        {
            throw new SshParseException("SSH ECDSA signature", SshError.InvalidValue, "the ECDSA signature is longer than the curve allows");
        }

        var p1363 = new byte[2 * n];
        rr.CopyTo(p1363.AsSpan(n - rr.Length, rr.Length));
        ss.CopyTo(p1363.AsSpan((2 * n) - ss.Length, ss.Length));
        return p1363;
    }

    /// <summary>The SSH signature blob (RFC 4253 §6.6) for a signature made to a <see cref="SignatureSpec"/>.</summary>
    public static byte[] WriteSignature(string algorithm, SignatureSpec spec, ReadOnlySpan<byte> signature)
    {
        using var w = new SshWriter();
        w.WriteString(algorithm);
        if (spec.Kind != SignatureKind.Ecdsa)
        {
            w.WriteString(signature);
            return w.ToArray();
        }

        byte[] r, s;
        if (spec.Format == EcdsaSignatureFormat.Der)
        {
            var der = new Asn1.Asn1Reader(signature, Asn1.Asn1Rules.Der);
            Asn1.Asn1Reader sequence = der.ReadSequence();
            r = sequence.ReadUnsignedIntegerBytes().ToArray();
            s = sequence.ReadUnsignedIntegerBytes().ToArray();
            sequence.ThrowIfNotEmpty();
            der.ThrowIfNotEmpty();
        }
        else
        {
            r = signature[..(signature.Length / 2)].ToArray();
            s = signature[(signature.Length / 2)..].ToArray();
        }

        using var numbers = new SshWriter();
        numbers.WriteMpint(r);
        numbers.WriteMpint(s);
        w.WriteString(numbers.Written);
        return w.ToArray();
    }

    /// <summary>Whether an SSH signature blob is <paramref name="key"/>'s signature over <paramref name="data"/>. A scheme that cannot be checked here counts as not.</summary>
    public static bool Verify(SshPublicKey key, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signatureBlob, bool allowSha1)
    {
        try
        {
            var r = new SshReader(signatureBlob, "SSH signature");
            string algorithm = r.ReadAscii();
            byte[] signature = r.ReadString().ToArray();
            r.ThrowIfNotEmpty();
            SignatureSpec spec;
            switch (key.Type)
            {
                case SshKeyType.Ed25519 when algorithm == key.TypeName:
                    spec = SignatureSpec.Ed25519();
                    break;
                case SshKeyType.Rsa when algorithm == "rsa-sha2-256":
                    spec = SignatureSpec.RsaPkcs1(HashAlgorithmName.SHA256);
                    break;
                case SshKeyType.Rsa when algorithm == "rsa-sha2-512":
                    spec = SignatureSpec.RsaPkcs1(HashAlgorithmName.SHA512);
                    break;
                case SshKeyType.Rsa when algorithm == "ssh-rsa" && allowSha1:
                    spec = SignatureSpec.RsaPkcs1(HashAlgorithmName.SHA1);
                    break;
                case SshKeyType.EcdsaP256 or SshKeyType.EcdsaP384 or SshKeyType.EcdsaP521 when algorithm == key.TypeName:
                    spec = SignatureSpec.Ecdsa(CurveHash(key.Type), EcdsaSignatureFormat.Rfc4754);
                    signature = ReadEcdsaSignature(signature, key.KeySizeBits);
                    break;
                default:
                    return false;
            }

            return spec.Verify(key.ToPublicKeyInfo(), data, signature).IsValid;
        }
        catch (Exception e) when (e is SshParseException or CryptographicException or NotSupportedException or ArgumentException)
        {
            return false;
        }
    }

    /// <summary>RFC 5656 §6.2.1: the hash follows the curve.</summary>
    public static HashAlgorithmName CurveHash(SshKeyType type) =>
        type == SshKeyType.EcdsaP256 ? HashAlgorithmName.SHA256 : type == SshKeyType.EcdsaP384 ? HashAlgorithmName.SHA384 : HashAlgorithmName.SHA512;
}
