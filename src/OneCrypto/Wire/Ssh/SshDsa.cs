using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Internal;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Policy;

namespace RecursiveAI.OneCrypto.Wire.Ssh;

/// <summary>
/// <c>ssh-dss</c> signing (RFC 4253 §6.6). DSA here is a legacy algorithm for old equipment: 1024-bit p, 160-bit q and SHA-1, on the
/// platform's DSA. Keys are not generated.
/// </summary>
public static class SshDsa
{
    /// <summary>Signs <paramref name="data"/> with a DSA private key and returns the SSH signature blob (<c>ssh-dss</c>, then r and s as 40 bytes).</summary>
    /// <param name="key">A 1024/160-bit DSA key, for example <see cref="SshPrivateKeyContents.PrivateKey"/> of an <c>ssh-dss</c> file.</param>
    /// <param name="data">The bytes to sign.</param>
    /// <param name="policy">The policy; it must have <see cref="CryptoPolicy.AllowSshDss"/> set.</param>
    /// <exception cref="PolicyViolationException">The policy does not allow <c>ssh-dss</c>.</exception>
    /// <exception cref="AlgorithmNotSupportedException">The platform has no DSA, or refuses to sign with it.</exception>
    /// <exception cref="ArgumentException">The key is not a 1024/160-bit DSA key.</exception>
    public static byte[] Sign(PrivateKeyInfo key, ReadOnlySpan<byte> data, CryptoPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(policy);
        Require(policy, CryptoUse.Sign);
        if (key.Algorithm.Oid != SshPublicKey.DsaOid)
        {
            throw new ArgumentException("The key is not a DSA key.", nameof(key));
        }

        using DSA dsa = Platform.CreateDsa("ssh-dss");
        byte[] signature;
        try
        {
            dsa.ImportPkcs8PrivateKey(key.Encoded, out _);
            DSAParameters p = dsa.ExportParameters(false);
            if (p.P is not { Length: 128 } || p.Q is not { Length: 20 })
            {
                throw new ArgumentException("ssh-dss keys are 1024-bit with a 160-bit q.", nameof(key));
            }

            signature = dsa.SignData(data.ToArray(), HashAlgorithmName.SHA1, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (CryptographicException e)
        {
            throw new AlgorithmNotSupportedException("ssh-dss", Platform.Describe(), "the platform refused the DSA key or the SHA-1 signature", e);
        }

        using var w = new SshWriter();
        w.WriteString("ssh-dss");
        w.WriteString(signature);
        return w.ToArray();
    }

    internal static PolicyDecision Decide(CryptoPolicy policy, CryptoUse use) => policy.AllowSshDss
        ? PolicyDecision.Ok(use, "ssh-dss")
        : new PolicyDecision(PolicyVerdict.Rejected, use, "ssh-dss", "ssh.dss", "ssh-dss is 1024-bit DSA over SHA-1 and needs CryptoPolicy.AllowSshDss.", "RFC 4253 §6.6; NIST SP 800-131A Rev. 2 §3");

    internal static void Require(CryptoPolicy policy, CryptoUse use)
    {
        PolicyDecision d = Decide(policy, use);
        if (!d.IsAllowed)
        {
            throw new PolicyViolationException(new PolicyReport([d]));
        }
    }
}

public sealed partial class SshPublicKey
{
    internal const string DsaOid = "1.2.840.10040.4.1";

    // p (128 bytes), q (20), g (128) and y (128), each left-padded.
    private DSAParameters DsaParameters => new() { P = _a[..128], Q = _a[128..148], G = _a[148..276], Y = _a[276..404] };

    private static SshPublicKey ReadDsaFields(ref SshReader r, byte[] blobForThis)
    {
        ReadOnlySpan<byte> p = r.ReadMpint();
        ReadOnlySpan<byte> q = r.ReadMpint();
        ReadOnlySpan<byte> g = r.ReadMpint();
        ReadOnlySpan<byte> y = r.ReadMpint();
        if (p.Length != 128 || (p[0] & 0x80) == 0 || q.Length != 20 || (q[0] & 0x80) == 0)
        {
            throw new SshParseException("SSH public key", SshError.Unsupported, "ssh-dss keys are 1024-bit with a 160-bit q");
        }

        if (!InGroup(g, p) || !InGroup(y, p))
        {
            throw new SshParseException("SSH public key", SshError.InvalidValue, "a DSA value is outside the group");
        }

        byte[] all = new byte[404];
        p.CopyTo(all);
        q.CopyTo(all.AsSpan(128));
        g.CopyTo(all.AsSpan(276 - g.Length));
        y.CopyTo(all.AsSpan(404 - y.Length));
        return new SshPublicKey(blobForThis, SshKeyType.Dsa, "ssh-dss", all, [], null, null);

        // 1 < v < p. All public values.
        static bool InGroup(ReadOnlySpan<byte> v, ReadOnlySpan<byte> p) =>
            v.Length > 0 && (v.Length > 1 || v[0] > 1) && (v.Length < p.Length || (v.Length == p.Length && v.SequenceCompareTo(p) < 0));
    }

    private PublicKeyInfo DsaPublicKeyInfo()
    {
        // RFC 3279 §2.3.2: Dss-Parms in the algorithm identifier, y as an INTEGER in the BIT STRING.
        DSAParameters p = DsaParameters;
        var y = new Asn1Writer();
        y.WriteUnsignedInteger(p.Y.AsSpan().TrimStart((byte)0));
        var w = new Asn1Writer();
        w.PushSequence();
        w.PushSequence();
        w.WriteObjectIdentifier(DsaOid);
        w.PushSequence();
        w.WriteUnsignedInteger(p.P);
        w.WriteUnsignedInteger(p.Q);
        w.WriteUnsignedInteger(p.G.AsSpan().TrimStart((byte)0));
        w.Pop();
        w.Pop();
        w.WriteBitString(y.Encode());
        w.Pop();
        return PublicKeyInfo.Parse(w.Encode());
    }

    private static SshPublicKey FromDsaPublicKeyInfo(PublicKeyInfo key)
    {
        using var w = new SshWriter();
        w.WriteString("ssh-dss");
        try
        {
            var outer = new Asn1Reader(key.Algorithm.Parameters.Span, Asn1Rules.Ber);
            Asn1Reader parameters = outer.ReadSequence();
            for (int i = 0; i < 3; i++)
            {
                w.WriteMpint(parameters.ReadIntegerBytes());
            }

            var y = new Asn1Reader(key.KeyBits.Span, Asn1Rules.Ber);
            w.WriteMpint(y.ReadIntegerBytes());
            return Parse(w.Written);
        }
        catch (Exception e) when (e is Asn1ParseException or SshParseException)
        {
            throw new NotSupportedException("Only 1024-bit DSA keys with a 160-bit q have an OpenSSH key type.", e);
        }
    }

    private SshSignatureStatus VerifyDsa(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        if (signature.Length != 40)
        {
            return SshSignatureStatus.Invalid;
        }

        try
        {
            using DSA dsa = Platform.CreateDsa(DsaParameters, "ssh-dss");
            return dsa.VerifyData(data.ToArray(), signature.ToArray(), HashAlgorithmName.SHA1, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)
                ? SshSignatureStatus.Valid : SshSignatureStatus.Invalid;
        }
        catch (CryptographicException)
        {
            return SshSignatureStatus.Invalid;
        }
    }
}

public sealed partial class SshPrivateKey
{
    // PROTOCOL.key: an ssh-dss private key is p, q, g, y and x. Returns null when it does not belong to the public key.
    private static PrivateKeyInfo? ReadDsaPrivate(ref SshReader r, SshPublicKey declared)
    {
        ReadOnlySpan<byte> p = r.ReadMpint();
        ReadOnlySpan<byte> q = r.ReadMpint();
        ReadOnlySpan<byte> g = r.ReadMpint();
        ReadOnlySpan<byte> y = r.ReadMpint();
        ReadOnlySpan<byte> x = r.ReadMpint();
        using var pub = new SshWriter();
        pub.WriteString("ssh-dss");
        pub.WriteMpint(p);
        pub.WriteMpint(q);
        pub.WriteMpint(g);
        pub.WriteMpint(y);
        if (!pub.Written.SequenceEqual(declared.Blob.Span) || x.IsEmpty || x.Length > 20)
        {
            return null;
        }

        // DSAPrivateKey (the traditional OpenSSL form) built by hand, so that opening the file needs no platform DSA.
        var w = new Asn1Writer();
        w.PushSequence();
        w.WriteInteger(0);
        w.WriteUnsignedInteger(p);
        w.WriteUnsignedInteger(q);
        w.WriteUnsignedInteger(g);
        w.WriteUnsignedInteger(y);
        w.WriteUnsignedInteger(x);
        w.Pop();
        byte[] der = w.Encode();
        try
        {
            return PrivateKeyInfo.FromDsaPrivateKey(der);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(der);
        }
    }

    private static DSAParameters ExportDsa(PrivateKeyInfo key, bool includePrivate)
    {
        using DSA dsa = Platform.CreateDsa("ssh-dss key");
        dsa.ImportPkcs8PrivateKey(key.Encoded, out _);
        DSAParameters p = dsa.ExportParameters(includePrivate);
        return p.P is { Length: 128 } && p.Q is { Length: 20 }
            ? p
            : throw new NotSupportedException("Only 1024-bit DSA keys with a 160-bit q have an OpenSSH form.");
    }

    private static SshPublicKey DsaPublicKeyOf(PrivateKeyInfo key)
    {
        DSAParameters p = ExportDsa(key, includePrivate: false);
        using var w = new SshWriter();
        w.WriteString("ssh-dss");
        w.WriteMpint(p.P);
        w.WriteMpint(p.Q);
        w.WriteMpint(p.G);
        w.WriteMpint(p.Y);
        return SshPublicKey.Parse(w.Written);
    }

    private static void WriteDsaPrivate(SshWriter s, PrivateKeyInfo key)
    {
        DSAParameters p = ExportDsa(key, includePrivate: true);
        try
        {
            s.WriteMpint(p.P);
            s.WriteMpint(p.Q);
            s.WriteMpint(p.G);
            s.WriteMpint(p.Y);
            s.WriteMpint(p.X);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(p.X);
        }
    }
}
