using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Internal;
using RecursiveAI.OneCrypto.Keys;

namespace RecursiveAI.OneCrypto.Primitives;

/// <summary>
/// The composite ML-DSA algorithms of draft-ietf-lamps-pq-composite-sigs-19 (§6): ML-DSA with one traditional signature algorithm. The numbers are the
/// last arc of the object identifier under 1.3.6.1.5.5.7.6.
/// </summary>
public enum CompositeMlDsaSet
{
    /// <summary>ML-DSA-44 with RSA-2048 and RSASSA-PSS (arc 37).</summary>
    MlDsa44Rsa2048Pss = 37,

    /// <summary>ML-DSA-44 with RSA-2048 and RSASSA-PKCS1-v1_5 (arc 38).</summary>
    MlDsa44Rsa2048Pkcs15 = 38,

    /// <summary>ML-DSA-44 with Ed25519 (arc 39).</summary>
    MlDsa44Ed25519 = 39,

    /// <summary>ML-DSA-44 with ECDSA P-256 (arc 40).</summary>
    MlDsa44EcdsaP256 = 40,

    /// <summary>ML-DSA-65 with RSA-3072 and RSASSA-PSS (arc 41).</summary>
    MlDsa65Rsa3072Pss = 41,

    /// <summary>ML-DSA-65 with RSA-3072 and RSASSA-PKCS1-v1_5 (arc 42).</summary>
    MlDsa65Rsa3072Pkcs15 = 42,

    /// <summary>ML-DSA-65 with RSA-4096 and RSASSA-PSS (arc 43).</summary>
    MlDsa65Rsa4096Pss = 43,

    /// <summary>ML-DSA-65 with RSA-4096 and RSASSA-PKCS1-v1_5 (arc 44).</summary>
    MlDsa65Rsa4096Pkcs15 = 44,

    /// <summary>ML-DSA-65 with ECDSA P-256 (arc 45).</summary>
    MlDsa65EcdsaP256 = 45,

    /// <summary>ML-DSA-65 with ECDSA P-384 (arc 46).</summary>
    MlDsa65EcdsaP384 = 46,

    /// <summary>ML-DSA-65 with ECDSA brainpoolP256r1 (arc 47).</summary>
    MlDsa65EcdsaBrainpoolP256 = 47,

    /// <summary>ML-DSA-65 with Ed25519 (arc 48). The default of the library's <c>Standard</c> policy.</summary>
    MlDsa65Ed25519 = 48,

    /// <summary>ML-DSA-87 with ECDSA P-384 (arc 49).</summary>
    MlDsa87EcdsaP384 = 49,

    /// <summary>ML-DSA-87 with ECDSA brainpoolP384r1 (arc 50).</summary>
    MlDsa87EcdsaBrainpoolP384 = 50,

    /// <summary>ML-DSA-87 with Ed448 (arc 51).</summary>
    MlDsa87Ed448 = 51,

    /// <summary>ML-DSA-87 with RSA-3072 and RSASSA-PSS (arc 52).</summary>
    MlDsa87Rsa3072Pss = 52,

    /// <summary>ML-DSA-87 with RSA-4096 and RSASSA-PSS (arc 53).</summary>
    MlDsa87Rsa4096Pss = 53,

    /// <summary>ML-DSA-87 with ECDSA P-521 (arc 54).</summary>
    MlDsa87EcdsaP521 = 54,
}

/// <summary>Identifiers, labels and the message representative of the composite ML-DSA algorithms (draft-ietf-lamps-pq-composite-sigs-19 §2.2, §6).</summary>
public static class CompositeMlDsa
{
    private const string Arc = "1.3.6.1.5.5.7.6.";

    /// <summary>The longest application context a composite signature accepts (§3.2 step 1).</summary>
    public const int MaxContextSize = 255;

    /// <summary>The object identifier of <paramref name="set"/>.</summary>
    public static string GetOid(CompositeMlDsaSet set) => Arc + (int)set;

    /// <summary>Looks an object identifier up; false if it is not a composite ML-DSA algorithm.</summary>
    public static bool TryFromOid(string oid, out CompositeMlDsaSet set)
    {
        set = default;
        if (oid.StartsWith(Arc, StringComparison.Ordinal) && int.TryParse(oid.AsSpan(Arc.Length), out int n) && n is >= 37 and <= 54)
        {
            set = (CompositeMlDsaSet)n;
            return true;
        }

        return false;
    }

    /// <summary>The ML-DSA parameter set of the first component.</summary>
    public static MlDsaParameterSet GetMlDsaSet(CompositeMlDsaSet set) => Spec(set).MlDsa;

    /// <summary>The signature label of <paramref name="set"/>, which is also the context string of the ML-DSA component (§3.2).</summary>
    public static string GetLabel(CompositeMlDsaSet set) => Spec(set).Label;

    /// <summary>The ML-DSA signature size of <paramref name="set"/>: the first part of every composite signature.</summary>
    public static int GetMlDsaSignatureSize(CompositeMlDsaSet set) => MlDsaScheme.GetSignatureSize(Spec(set).MlDsa);

    internal enum Pre
    {
        Sha256,
        Sha512,
        Shake256,
    }

    internal enum Trad
    {
        RsaPss,
        RsaPkcs1,
        Ecdsa,
        Ed25519,
        Ed448,
    }

    internal readonly record struct SetSpec(
        CompositeMlDsaSet Set, MlDsaParameterSet MlDsa, string Label, Pre Pre, Trad Trad, int RsaBits, HashAlgorithmName TradHash, ECCurve? Curve, int PointSize);

    private static readonly HashAlgorithmName s_s256 = HashAlgorithmName.SHA256;
    private static readonly HashAlgorithmName s_s384 = HashAlgorithmName.SHA384;
    private static readonly HashAlgorithmName s_s512 = HashAlgorithmName.SHA512;

    internal static SetSpec Spec(CompositeMlDsaSet set)
    {
        const MlDsaParameterSet M44 = MlDsaParameterSet.MlDsa44;
        const MlDsaParameterSet M65 = MlDsaParameterSet.MlDsa65;
        const MlDsaParameterSet M87 = MlDsaParameterSet.MlDsa87;
        string L(string name) => "COMPSIG-" + name;
        return set switch
        {
            // §6: the label names the algorithm; the pre-hash PH is chosen to match the stronger component.
            CompositeMlDsaSet.MlDsa44Rsa2048Pss => new(set, M44, L("MLDSA44-RSA2048-PSS-SHA256"), Pre.Sha256, Trad.RsaPss, 2048, s_s256, null, 0),
            CompositeMlDsaSet.MlDsa44Rsa2048Pkcs15 => new(set, M44, L("MLDSA44-RSA2048-PKCS15-SHA256"), Pre.Sha256, Trad.RsaPkcs1, 2048, s_s256, null, 0),
            CompositeMlDsaSet.MlDsa44Ed25519 => new(set, M44, L("MLDSA44-Ed25519-SHA512"), Pre.Sha512, Trad.Ed25519, 0, default, null, 0),
            CompositeMlDsaSet.MlDsa44EcdsaP256 => new(set, M44, L("MLDSA44-ECDSA-P256-SHA256"), Pre.Sha256, Trad.Ecdsa, 0, s_s256, ECCurve.NamedCurves.nistP256, 65),
            CompositeMlDsaSet.MlDsa65Rsa3072Pss => new(set, M65, L("MLDSA65-RSA3072-PSS-SHA512"), Pre.Sha512, Trad.RsaPss, 3072, s_s256, null, 0),
            // Table of §6 as written: the 3072-bit PKCS#1 variant signs with SHA-256, the 4096-bit one with SHA-384.
            CompositeMlDsaSet.MlDsa65Rsa3072Pkcs15 => new(set, M65, L("MLDSA65-RSA3072-PKCS15-SHA512"), Pre.Sha512, Trad.RsaPkcs1, 3072, s_s256, null, 0),
            CompositeMlDsaSet.MlDsa65Rsa4096Pss => new(set, M65, L("MLDSA65-RSA4096-PSS-SHA512"), Pre.Sha512, Trad.RsaPss, 4096, s_s384, null, 0),
            CompositeMlDsaSet.MlDsa65Rsa4096Pkcs15 => new(set, M65, L("MLDSA65-RSA4096-PKCS15-SHA512"), Pre.Sha512, Trad.RsaPkcs1, 4096, s_s384, null, 0),
            CompositeMlDsaSet.MlDsa65EcdsaP256 => new(set, M65, L("MLDSA65-ECDSA-P256-SHA512"), Pre.Sha512, Trad.Ecdsa, 0, s_s256, ECCurve.NamedCurves.nistP256, 65),
            CompositeMlDsaSet.MlDsa65EcdsaP384 => new(set, M65, L("MLDSA65-ECDSA-P384-SHA512"), Pre.Sha512, Trad.Ecdsa, 0, s_s384, ECCurve.NamedCurves.nistP384, 97),
            CompositeMlDsaSet.MlDsa65EcdsaBrainpoolP256 => new(set, M65, L("MLDSA65-ECDSA-BP256-SHA512"), Pre.Sha512, Trad.Ecdsa, 0, s_s256, ECCurve.NamedCurves.brainpoolP256r1, 65),
            CompositeMlDsaSet.MlDsa65Ed25519 => new(set, M65, L("MLDSA65-Ed25519-SHA512"), Pre.Sha512, Trad.Ed25519, 0, default, null, 0),
            CompositeMlDsaSet.MlDsa87EcdsaP384 => new(set, M87, L("MLDSA87-ECDSA-P384-SHA512"), Pre.Sha512, Trad.Ecdsa, 0, s_s384, ECCurve.NamedCurves.nistP384, 97),
            CompositeMlDsaSet.MlDsa87EcdsaBrainpoolP384 => new(set, M87, L("MLDSA87-ECDSA-BP384-SHA512"), Pre.Sha512, Trad.Ecdsa, 0, s_s384, ECCurve.NamedCurves.brainpoolP384r1, 97),
            CompositeMlDsaSet.MlDsa87Ed448 => new(set, M87, L("MLDSA87-Ed448-SHAKE256"), Pre.Shake256, Trad.Ed448, 0, default, null, 0),
            CompositeMlDsaSet.MlDsa87Rsa3072Pss => new(set, M87, L("MLDSA87-RSA3072-PSS-SHA512"), Pre.Sha512, Trad.RsaPss, 3072, s_s256, null, 0),
            CompositeMlDsaSet.MlDsa87Rsa4096Pss => new(set, M87, L("MLDSA87-RSA4096-PSS-SHA512"), Pre.Sha512, Trad.RsaPss, 4096, s_s384, null, 0),
            CompositeMlDsaSet.MlDsa87EcdsaP521 => new(set, M87, L("MLDSA87-ECDSA-P521-SHA512"), Pre.Sha512, Trad.Ecdsa, 0, s_s512, ECCurve.NamedCurves.nistP521, 133),
            _ => throw new ArgumentOutOfRangeException(nameof(set), set, "Not a composite ML-DSA algorithm."),
        };
    }

    private static ReadOnlySpan<byte> Prefix => "CompositeAlgorithmSignatures2025"u8;

    /// <summary>
    /// The message representative M' = Prefix || Label || len(ctx) || ctx || PH(M) (§2.2). The pre-hash PH is part of the algorithm: SHA-256, SHA-512 or
    /// SHAKE256 with 64 bytes of output.
    /// </summary>
    internal static byte[] MessageRepresentative(in SetSpec spec, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context)
    {
        if (context.Length > MaxContextSize)
        {
            throw new ArgumentException("A composite ML-DSA context is at most 255 octets (draft §3.2).", nameof(context));
        }

        byte[] label = System.Text.Encoding.ASCII.GetBytes(spec.Label);
        int phSize = spec.Pre == Pre.Sha256 ? 32 : 64;
        byte[] m = new byte[Prefix.Length + label.Length + 1 + context.Length + phSize];
        int o = 0;
        Prefix.CopyTo(m);
        o += Prefix.Length;
        label.CopyTo(m.AsSpan(o));
        o += label.Length;
        m[o++] = (byte)context.Length;
        context.CopyTo(m.AsSpan(o));
        o += context.Length;
        Span<byte> ph = m.AsSpan(o);
        switch (spec.Pre)
        {
            case Pre.Sha256:
                SHA256.HashData(message, ph);
                break;
            case Pre.Sha512:
                SHA512.HashData(message, ph);
                break;
            default:
                EdHash.Shake256(ph, message);
                break;
        }

        return m;
    }

    // The traditional component's public key as a SubjectPublicKeyInfo, so verification runs through the library's one signature checker (with its
    // platform fallbacks) rather than a second one.
    internal static PublicKeyInfo TradPublicKeyInfo(in SetSpec spec, ReadOnlySpan<byte> tradPublic)
    {
        byte[] algorithm = spec.Trad switch
        {
            Trad.RsaPss or Trad.RsaPkcs1 => DerWriter.Sequence(DerWriter.Oid(KnownOids.RsaEncryption), DerWriter.Null()),
            Trad.Ecdsa => DerWriter.Sequence(DerWriter.Oid(KnownOids.EcPublicKey), DerWriter.Oid(spec.Curve!.Value.Oid.Value!)),
            Trad.Ed25519 => DerWriter.Sequence(DerWriter.Oid(KnownOids.Ed25519)),
            _ => DerWriter.Sequence(DerWriter.Oid(KnownOids.Ed448)),
        };
        return PublicKeyInfo.Parse(DerWriter.Sequence(algorithm, DerWriter.Tlv(0x03, [0, .. tradPublic])));
    }

    internal static SignatureSpec TradSpec(in SetSpec spec) => spec.Trad switch
    {
        Trad.RsaPss => SignatureSpec.RsaPss(spec.TradHash),
        Trad.RsaPkcs1 => SignatureSpec.RsaPkcs1(spec.TradHash),
        Trad.Ecdsa => SignatureSpec.Ecdsa(spec.TradHash),
        Trad.Ed25519 => SignatureSpec.Ed25519(),
        _ => SignatureSpec.Ed448(),
    };
}

/// <summary>
/// A composite ML-DSA public key: the ML-DSA public key followed by the traditional public key (draft §4.1). The traditional key is an RSAPublicKey
/// or an uncompressed EC point; Ed25519 and Ed448 keys are raw. Immutable. Verification handles public data only.
/// </summary>
public sealed class CompositeMlDsaPublicKey
{
    private readonly byte[] _bytes;

    private CompositeMlDsaPublicKey(CompositeMlDsaSet set, byte[] bytes)
    {
        Set = set;
        _bytes = bytes;
    }

    /// <summary>The algorithm.</summary>
    public CompositeMlDsaSet Set { get; }

    /// <summary>Reads a public key.</summary>
    /// <exception cref="CryptographicException">The length is wrong or the traditional component is not a valid public key of the algorithm's size or curve.</exception>
    public static CompositeMlDsaPublicKey FromBytes(CompositeMlDsaSet set, ReadOnlySpan<byte> publicKey)
    {
        CompositeMlDsa.SetSpec spec = CompositeMlDsa.Spec(set);
        int ml = MlDsaScheme.GetPublicKeySize(spec.MlDsa);
        if (publicKey.Length <= ml)
        {
            throw new CryptographicException("The composite ML-DSA public key is too short.");
        }

        ReadOnlySpan<byte> trad = publicKey[ml..];
        switch (spec.Trad)
        {
            case CompositeMlDsa.Trad.Ed25519 when trad.Length != Ed25519.PublicKeySize:
            case CompositeMlDsa.Trad.Ed448 when trad.Length != Ed448.PublicKeySize:
            case CompositeMlDsa.Trad.Ecdsa when trad.Length != spec.PointSize || trad[0] != 4:
                throw new CryptographicException("The traditional component of the composite ML-DSA public key has the wrong size or encoding.");
            case CompositeMlDsa.Trad.RsaPss or CompositeMlDsa.Trad.RsaPkcs1:
                if (!RsaModulusBits(trad, out int bits) || bits != spec.RsaBits)
                {
                    throw new CryptographicException($"The composite ML-DSA public key needs an RSA-{spec.RsaBits} key.");
                }

                break;
        }

        return new CompositeMlDsaPublicKey(set, publicKey.ToArray());
    }

    // RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER } (RFC 8017 A.1.1): the size is the modulus's bit length.
    private static bool RsaModulusBits(ReadOnlySpan<byte> rsaPublicKey, out int bits)
    {
        bits = 0;
        try
        {
            var r = new Asn1Reader(rsaPublicKey, Asn1Rules.Der);
            Asn1Reader s = r.ReadSequence();
            ReadOnlySpan<byte> n = s.ReadUnsignedIntegerBytes();
            s.ReadUnsignedIntegerBytes();
            s.ThrowIfNotEmpty();
            r.ThrowIfNotEmpty();
            while (n.Length > 0 && n[0] == 0)
            {
                n = n[1..];
            }

            if (n.IsEmpty)
            {
                return false;
            }

            bits = (n.Length * 8) - System.Numerics.BitOperations.LeadingZeroCount((uint)n[0]) + 24;
            return true;
        }
        catch (Asn1ParseException)
        {
            return false;
        }
    }

    /// <summary>The encoded key (ML-DSA public key, then the traditional public key) as a new array.</summary>
    public byte[] ToArray() => (byte[])_bytes.Clone();

    /// <summary>The size of the encoded key.</summary>
    public int Size => _bytes.Length;

    /// <summary>
    /// Verifies a composite signature (draft §3.3): the message representative M' is checked under both components, and the signature is valid only if
    /// both verify. The ML-DSA component uses the algorithm's label as its context.
    /// </summary>
    /// <param name="message">The message.</param>
    /// <param name="context">The application context, at most 255 octets; empty by default.</param>
    /// <param name="signature">The composite signature: the ML-DSA signature followed by the traditional one.</param>
    /// <returns>True if both components verify; false for every malformed or mismatching input.</returns>
    public bool Verify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, ReadOnlySpan<byte> signature)
    {
        CompositeMlDsa.SetSpec spec = CompositeMlDsa.Spec(Set);
        int mlSig = MlDsaScheme.GetSignatureSize(spec.MlDsa);
        if (context.Length > CompositeMlDsa.MaxContextSize || signature.Length <= mlSig)
        {
            return false;
        }

        int mlPub = MlDsaScheme.GetPublicKeySize(spec.MlDsa);
        byte[] mPrime = CompositeMlDsa.MessageRepresentative(spec, message, context);
        PostQuantum.CountOwnCall();
        if (!MlDsaScheme.Verify(spec.MlDsa, _bytes.AsSpan(0, mlPub), mPrime, System.Text.Encoding.ASCII.GetBytes(spec.Label), signature[..mlSig]))
        {
            return false;
        }

        try
        {
            PublicKeyInfo trad = CompositeMlDsa.TradPublicKeyInfo(spec, _bytes.AsSpan(mlPub));
            return CompositeMlDsa.TradSpec(spec).Verify(trad, mPrime, signature[mlSig..]).IsValid;
        }
        catch (Exception e) when (e is X509ParseException or Asn1ParseException or CryptographicException or ArgumentException)
        {
            return false;
        }
    }
}

/// <summary>
/// A composite ML-DSA private key (draft §4.2): the 32-byte ML-DSA seed, then the traditional private key (a PKCS#1 RSAPrivateKey, an RFC 5915
/// ECPrivateKey without the public key, or the 32- or 57-byte EdDSA seed). The ML-DSA and EdDSA secrets sit in pinned buffers zeroed on dispose; RSA and
/// ECDSA keys stay inside platform handles, as RSA and ECDSA private-key operations never run in managed code.
/// </summary>
public sealed class CompositeMlDsaPrivateKey : IDisposable
{
    private readonly MlDsaPrivateKey _ml;
    private readonly RSA? _rsa;
    private readonly ECDsa? _ec;
    private readonly Ed25519PrivateKey? _ed25519;
    private readonly Ed448PrivateKey? _ed448;

    private CompositeMlDsaPrivateKey(CompositeMlDsaSet set, MlDsaPrivateKey ml, RSA? rsa, ECDsa? ec, Ed25519PrivateKey? ed25519, Ed448PrivateKey? ed448)
    {
        Set = set;
        _ml = ml;
        _rsa = rsa;
        _ec = ec;
        _ed25519 = ed25519;
        _ed448 = ed448;
        CompositeMlDsa.SetSpec spec = CompositeMlDsa.Spec(set);
        byte[] trad = rsa is not null ? rsa.ExportRSAPublicKey()
            : ec is not null ? EcPoint(ec, spec.PointSize)
            : ed25519 is not null ? ed25519.PublicKey.ToArray()
            : ed448!.PublicKey.ToArray();
        PublicKey = CompositeMlDsaPublicKey.FromBytes(set, [.. ml.PublicKey.ToArray(), .. trad]);
    }

    /// <summary>The algorithm.</summary>
    public CompositeMlDsaSet Set { get; }

    /// <summary>The public key.</summary>
    public CompositeMlDsaPublicKey PublicKey { get; }

    private static byte[] EcPoint(ECDsa ec, int size)
    {
        ECParameters p = ec.ExportParameters(false);
        int c = (size - 1) / 2;
        byte[] r = new byte[size];
        r[0] = 4;
        byte[] qx = p.Q.X ?? throw new CryptographicException("The point has no X coordinate.");
        byte[] qy = p.Q.Y ?? throw new CryptographicException("The point has no Y coordinate.");
        qx.CopyTo(r.AsSpan(1 + c - qx.Length));
        qy.CopyTo(r.AsSpan(1 + 2 * c - qy.Length));
        return r;
    }

    /// <summary>Generates a key from fresh randomness for both components (draft §3.1 forbids reusing component keys between keys).</summary>
    /// <exception cref="AlgorithmNotSupportedException">The platform lacks the traditional component (for example a Brainpool curve).</exception>
    public static CompositeMlDsaPrivateKey Generate(CompositeMlDsaSet set)
    {
        CompositeMlDsa.SetSpec spec = CompositeMlDsa.Spec(set);
        MlDsaPrivateKey ml = MlDsaPrivateKey.Generate(spec.MlDsa);
        try
        {
            switch (spec.Trad)
            {
                case CompositeMlDsa.Trad.RsaPss or CompositeMlDsa.Trad.RsaPkcs1:
                    return new(set, ml, RSA.Create(spec.RsaBits), null, null, null);
                case CompositeMlDsa.Trad.Ecdsa:
                    return new(set, ml, null, ECDsa.Create(spec.Curve!.Value), null, null);
                case CompositeMlDsa.Trad.Ed25519:
                    return new(set, ml, null, null, Ed25519PrivateKey.Generate(), null);
                default:
                    return new(set, ml, null, null, null, Ed448PrivateKey.Generate());
            }
        }
        catch (PlatformNotSupportedException e)
        {
            ml.Dispose();
            throw Platform.CurveNotSupported("Composite ML-DSA", e);
        }
        catch
        {
            ml.Dispose();
            throw;
        }
    }

    /// <summary>Reads a private key in the serialisation of draft §4.2.</summary>
    /// <exception cref="CryptographicException">The octets are not a valid key for the algorithm.</exception>
    public static CompositeMlDsaPrivateKey FromBytes(CompositeMlDsaSet set, ReadOnlySpan<byte> privateKey)
    {
        CompositeMlDsa.SetSpec spec = CompositeMlDsa.Spec(set);
        if (privateKey.Length <= MlDsaScheme.SeedSize)
        {
            throw new CryptographicException("The composite ML-DSA private key is too short.");
        }

        MlDsaPrivateKey ml = MlDsaPrivateKey.FromSeed(spec.MlDsa, privateKey[..MlDsaScheme.SeedSize]);
        ReadOnlySpan<byte> trad = privateKey[MlDsaScheme.SeedSize..];
        try
        {
            switch (spec.Trad)
            {
                case CompositeMlDsa.Trad.RsaPss or CompositeMlDsa.Trad.RsaPkcs1:
                    var rsa = RSA.Create();
                    try
                    {
                        rsa.ImportRSAPrivateKey(trad, out int readRsa);
                        if (readRsa != trad.Length || rsa.KeySize != spec.RsaBits)
                        {
                            throw new CryptographicException($"The composite ML-DSA private key needs an RSA-{spec.RsaBits} key.");
                        }

                        return new(set, ml, rsa, null, null, null);
                    }
                    catch
                    {
                        rsa.Dispose();
                        throw;
                    }

                case CompositeMlDsa.Trad.Ecdsa:
                    var ec = ECDsa.Create();
                    try
                    {
                        ec.ImportECPrivateKey(trad, out int readEc);
                        if (readEc != trad.Length || !string.Equals(ec.ExportParameters(false).Curve.Oid.Value, spec.Curve!.Value.Oid.Value, StringComparison.Ordinal))
                        {
                            throw new CryptographicException("The ECPrivateKey does not match the algorithm's curve.");
                        }

                        return new(set, ml, null, ec, null, null);
                    }
                    catch (PlatformNotSupportedException e)
                    {
                        // The platform's key import refuses curves it lacks (Brainpool on macOS); say so by name rather than leak its exception.
                        ec.Dispose();
                        throw Platform.CurveNotSupported("Composite ML-DSA", e);
                    }
                    catch
                    {
                        ec.Dispose();
                        throw;
                    }

                case CompositeMlDsa.Trad.Ed25519:
                    return new(set, ml, null, null, Ed25519PrivateKey.FromSeed(trad), null);
                default:
                    return new(set, ml, null, null, null, Ed448PrivateKey.FromSeed(trad));
            }
        }
        catch (ArgumentException e)
        {
            ml.Dispose();
            throw new CryptographicException("The composite ML-DSA private key is not valid.", e);
        }
        catch
        {
            ml.Dispose();
            throw;
        }
    }

    /// <summary>Writes the key as the ML-DSA seed followed by the traditional private key. The caller zeroes the result.</summary>
    public byte[] ExportBytes()
    {
        byte[] seed = new byte[MlDsaScheme.SeedSize];
        _ml.ExportSeed(seed);
        byte[] trad;
        if (_rsa is not null)
        {
            trad = _rsa.ExportRSAPrivateKey();
        }
        else if (_ec is not null)
        {
            trad = EcPrivateKeyWithoutPublic(_ec);
        }
        else if (_ed25519 is not null)
        {
            trad = new byte[Ed25519.SeedSize];
            _ed25519.ExportSeed(trad);
        }
        else
        {
            trad = new byte[Ed448.SeedSize];
            _ed448!.ExportSeed(trad);
        }

        byte[] all = [.. seed, .. trad];
        CryptographicOperations.ZeroMemory(seed);
        CryptographicOperations.ZeroMemory(trad);
        return all;
    }

    /// <summary>RFC 5915 <c>ECPrivateKey</c> with version 1, the fixed-width private value and the curve, and no public key (draft §4.2).</summary>
    private static byte[] EcPrivateKeyWithoutPublic(ECDsa ec)
    {
        ECParameters p = ec.ExportParameters(true);
        try
        {
            var w = new Asn1Writer();
            w.PushSequence();
            w.WriteInteger(1);
            w.WriteOctetString(p.D!);
            w.PushSequence(Asn1Tag.Context(0, true));
            w.WriteObjectIdentifier(p.Curve.Oid.Value!);
            w.Pop();
            w.Pop();
            return w.Encode();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(p.D);
        }
    }

    /// <summary>
    /// Signs (draft §3.2): both components sign the message representative M' independently, the ML-DSA component with the label as its context and
    /// hedged randomness, and the results are concatenated.
    /// </summary>
    /// <param name="message">The message.</param>
    /// <param name="context">The application context, at most 255 octets.</param>
    /// <returns>The composite signature.</returns>
    /// <exception cref="ArgumentException">The context is longer than 255 octets.</exception>
    public byte[] Sign(ReadOnlySpan<byte> message, ReadOnlySpan<byte> context)
    {
        CompositeMlDsa.SetSpec spec = CompositeMlDsa.Spec(Set);
        byte[] mPrime = CompositeMlDsa.MessageRepresentative(spec, message, context);
        byte[] label = System.Text.Encoding.ASCII.GetBytes(spec.Label);
        byte[] mlSig = new byte[MlDsaScheme.GetSignatureSize(spec.MlDsa)];
        Span<byte> rnd = stackalloc byte[MlDsaScheme.RandomnessSize]; // fixed size, 32 bytes
        RandomNumberGenerator.Fill(rnd);
        bool signed = _ml.TrySign(mPrime, label, rnd, mlSig, out int written);
            CryptographicOperations.ZeroMemory(rnd);
            if (!signed || written != mlSig.Length)
        {
            throw new CryptographicException("ML-DSA signing failed.");
        }

        byte[] tradSig;
        if (_rsa is not null)
        {
            tradSig = _rsa.SignData(mPrime, spec.TradHash, spec.Trad == CompositeMlDsa.Trad.RsaPss ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1);
        }
        else if (_ec is not null)
        {
            tradSig = _ec.SignData(mPrime, spec.TradHash, DSASignatureFormat.Rfc3279DerSequence);
        }
        else if (_ed25519 is not null)
        {
            tradSig = new byte[Ed25519.SignatureSize];
            if (!_ed25519.TrySign(mPrime, tradSig, out int w) || w != tradSig.Length)
            {
                throw new CryptographicException("Ed25519 signing failed.");
            }
        }
        else
        {
            tradSig = new byte[Ed448.SignatureSize];
            if (!_ed448!.TrySign(mPrime, default, tradSig, out int w) || w != tradSig.Length)
            {
                throw new CryptographicException("Ed448 signing failed.");
            }
        }

        return [.. mlSig, .. tradSig];
    }

    /// <summary>Zeroes the secrets this object holds in pinned buffers and releases the platform key handles.</summary>
    public void Dispose()
    {
        _ml.Dispose();
        _rsa?.Dispose();
        _ec?.Dispose();
        _ed25519?.Dispose();
        _ed448?.Dispose();
    }
}
