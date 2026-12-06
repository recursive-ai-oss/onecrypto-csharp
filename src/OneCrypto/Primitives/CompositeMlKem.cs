using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Internal;
using RecursiveAI.OneCrypto.Primitives.Fallback;

namespace RecursiveAI.OneCrypto.Primitives;

/// <summary>
/// The composite ML-KEM algorithms that pair ML-KEM with X25519, X448 or ECDH (draft-ietf-lamps-pq-composite-kem, revision 24).
/// The name carries the last arc of the algorithm's object identifier under <c>1.3.6.1.5.5.7.6</c>.
/// </summary>
public enum CompositeMlKemSet
{
    /// <summary>ML-KEM-768 with X25519 (id-MLKEM768-X25519-SHA3-256, arc 58).</summary>
    MlKem768X25519 = 58,

    /// <summary>ML-KEM-768 with ECDH P-256 (arc 59).</summary>
    MlKem768P256 = 59,

    /// <summary>ML-KEM-768 with ECDH P-384 (arc 60).</summary>
    MlKem768P384 = 60,

    /// <summary>ML-KEM-1024 with ECDH P-384 (arc 63).</summary>
    MlKem1024P384 = 63,

    /// <summary>ML-KEM-1024 with X448 (arc 65).</summary>
    MlKem1024X448 = 65,

    /// <summary>ML-KEM-1024 with ECDH P-521 (arc 66).</summary>
    MlKem1024P521 = 66,
}

/// <summary>Sizes, identifiers and the combiner of the composite ML-KEM algorithms.</summary>
public static class CompositeMlKem
{
    /// <summary>The size of the shared secret in bytes: the SHA3-256 combiner output.</summary>
    public const int SharedSecretSize = 32;

    /// <summary>The object identifier of the algorithm.</summary>
    public static string GetOid(CompositeMlKemSet set) => "1.3.6.1.5.5.7.6." + (int)set;

    /// <summary>The composite set for an object identifier, or false when it is not one this library implements.</summary>
    public static bool TryFromOid(string oid, out CompositeMlKemSet set)
    {
        const string Arc = "1.3.6.1.5.5.7.6.";
        set = default;
        if (!oid.StartsWith(Arc, StringComparison.Ordinal) || !int.TryParse(oid.AsSpan(Arc.Length), out int n))
        {
            return false;
        }

        set = (CompositeMlKemSet)n;
        return Enum.IsDefined(set);
    }

    /// <summary>The size of the encoded composite public key: the ML-KEM encapsulation key followed by the traditional public key.</summary>
    public static int GetPublicKeySize(CompositeMlKemSet set) => MlKemFips203.EncapsulationKeySize(Spec(set).Kem) + Spec(set).TradPublicSize;

    /// <summary>The size of the composite ciphertext: the ML-KEM ciphertext followed by the traditional ciphertext.</summary>
    public static int GetCiphertextSize(CompositeMlKemSet set) => MlKemFips203.CiphertextSize(Spec(set).Kem) + Spec(set).TradPublicSize;

    /// <summary>The ML-KEM parameter set inside the composite.</summary>
    public static MlKemSet GetMlKemSet(CompositeMlKemSet set) => Spec(set).Kem;

    internal readonly record struct SetSpec(MlKemSet Kem, Trad Kind, int TradPublicSize, byte[] Label, ECCurve? Curve);

    internal enum Trad
    {
        X25519,
        X448,
        Ecdh,
    }

    internal static SetSpec Spec(CompositeMlKemSet set) => set switch
    {
        // The X25519 label is the six octets 5c 2e 2f 2f 5e 5c; the others are ASCII text (draft §6).
        CompositeMlKemSet.MlKem768X25519 => new(MlKemSet.MlKem768, Trad.X25519, 32, [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c], null),
        CompositeMlKemSet.MlKem768P256 => new(MlKemSet.MlKem768, Trad.Ecdh, 65, "MLKEM768-P256"u8.ToArray(), ECCurve.NamedCurves.nistP256),
        CompositeMlKemSet.MlKem768P384 => new(MlKemSet.MlKem768, Trad.Ecdh, 97, "MLKEM768-P384"u8.ToArray(), ECCurve.NamedCurves.nistP384),
        CompositeMlKemSet.MlKem1024P384 => new(MlKemSet.MlKem1024, Trad.Ecdh, 97, "MLKEM1024-P384"u8.ToArray(), ECCurve.NamedCurves.nistP384),
        CompositeMlKemSet.MlKem1024X448 => new(MlKemSet.MlKem1024, Trad.X448, 56, "MLKEM1024-X448"u8.ToArray(), null),
        CompositeMlKemSet.MlKem1024P521 => new(MlKemSet.MlKem1024, Trad.Ecdh, 133, "MLKEM1024-P521"u8.ToArray(), ECCurve.NamedCurves.nistP521),
        _ => throw new ArgumentOutOfRangeException(nameof(set)),
    };

    /// <summary>ss = SHA3-256(mlkemSS || tradSS || tradCT || tradPK || Label) (draft §3.4). The secrets are zeroed before return.</summary>
    internal static byte[] Combine(in SetSpec spec, ReadOnlySpan<byte> mlkemSecret, ReadOnlySpan<byte> tradSecret, ReadOnlySpan<byte> tradCiphertext, ReadOnlySpan<byte> tradPublic)
    {
        byte[] input = new byte[mlkemSecret.Length + tradSecret.Length + tradCiphertext.Length + tradPublic.Length + spec.Label.Length];
        try
        {
            int n = 0;
            mlkemSecret.CopyTo(input.AsSpan(n));
            n += mlkemSecret.Length;
            tradSecret.CopyTo(input.AsSpan(n));
            n += tradSecret.Length;
            tradCiphertext.CopyTo(input.AsSpan(n));
            n += tradCiphertext.Length;
            tradPublic.CopyTo(input.AsSpan(n));
            n += tradPublic.Length;
            spec.Label.CopyTo(input.AsSpan(n));
            byte[] ss = new byte[SharedSecretSize];
            Keccak.Hash(Keccak.RateSha3_256, Keccak.SuffixSha3, ss, input);
            return ss;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
        }
    }

    internal static byte[] EcdhPublic(ECDiffieHellman ecdh, int size)
    {
        ECParameters p = ecdh.ExportParameters(false);
        int c = (size - 1) / 2;
        byte[] r = new byte[size];
        r[0] = 4;
        byte[] qx = p.Q.X ?? throw new CryptographicException("The point has no X coordinate.");
        byte[] qy = p.Q.Y ?? throw new CryptographicException("The point has no Y coordinate.");
        qx.CopyTo(r.AsSpan(1 + c - qx.Length));
        qy.CopyTo(r.AsSpan(1 + 2 * c - qy.Length));
        return r;
    }

    internal static ECDiffieHellman EcdhFromPublic(ECCurve curve, ReadOnlySpan<byte> point)
    {
        if (point.Length < 3 || point[0] != 4)
        {
            throw new CryptographicException("The elliptic-curve point must be uncompressed.");
        }

        int c = (point.Length - 1) / 2;
        try
        {
            return ECDiffieHellman.Create(new ECParameters { Curve = curve, Q = new ECPoint { X = point.Slice(1, c).ToArray(), Y = point.Slice(1 + c, c).ToArray() } });
        }
        catch (PlatformNotSupportedException e)
        {
            // Windows reports a point that is not on the curve as an unsupported curve; for a received ciphertext that is a malformed point.
            throw new CryptographicException("The elliptic-curve point is not on the curve.", e);
        }
    }
}

/// <summary>A composite ML-KEM public key: the ML-KEM encapsulation key followed by the traditional public key (draft §4.1).</summary>
public sealed class CompositeMlKemPublicKey
{
    private readonly byte[] _bytes;

    private CompositeMlKemPublicKey(CompositeMlKemSet set, byte[] bytes)
    {
        Set = set;
        _bytes = bytes;
    }

    /// <summary>The algorithm.</summary>
    public CompositeMlKemSet Set { get; }

    /// <summary>Reads a public key.</summary>
    /// <exception cref="CryptographicException">The length is wrong or a component is not a valid public key.</exception>
    public static CompositeMlKemPublicKey FromBytes(CompositeMlKemSet set, ReadOnlySpan<byte> publicKey)
    {
        if (publicKey.Length != CompositeMlKem.GetPublicKeySize(set))
        {
            throw new CryptographicException("The composite ML-KEM public key has the wrong length.");
        }

        CompositeMlKem.SetSpec spec = CompositeMlKem.Spec(set);
        int ek = MlKemFips203.EncapsulationKeySize(spec.Kem);
        if (!MlKemFips203.CheckEncapsulationKey(spec.Kem, publicKey[..ek]))
        {
            throw new CryptographicException("The ML-KEM encapsulation key fails the FIPS 203 §7.2 check.");
        }

        return new CompositeMlKemPublicKey(set, publicKey.ToArray());
    }

    /// <summary>The encoded key.</summary>
    public byte[] ToArray() => (byte[])_bytes.Clone();

    /// <summary>
    /// Encapsulates a fresh shared secret to this key (draft §3.2): both components encapsulate, and the SHA3-256 combiner binds the traditional
    /// ciphertext, the traditional public key and the algorithm's label into the 32-octet result.
    /// </summary>
    /// <param name="ciphertext">Receives the composite ciphertext.</param>
    /// <returns>The shared secret.</returns>
    public byte[] Encapsulate(out byte[] ciphertext)
    {
        CompositeMlKem.SetSpec spec = CompositeMlKem.Spec(Set);
        int ekSize = MlKemFips203.EncapsulationKeySize(spec.Kem);
        MlKemEncapsulationKey ek = MlKemEncapsulationKey.FromBytes(spec.Kem, _bytes.AsSpan(0, ekSize));
        ReadOnlySpan<byte> tradPublic = _bytes.AsSpan(ekSize);
        int mlCt = MlKemFips203.CiphertextSize(spec.Kem);
        ciphertext = new byte[mlCt + spec.TradPublicSize];
        byte[] mlSecret = new byte[MlKemFips203.SharedSecretSize];
        byte[] tradSecret = new byte[spec.Kind == CompositeMlKem.Trad.X448 ? 56 : spec.Kind == CompositeMlKem.Trad.X25519 ? 32 : (spec.TradPublicSize - 1) / 2];
        try
        {
            if (!ek.TryEncapsulate(ciphertext.AsSpan(0, mlCt), mlSecret))
            {
                throw new CryptographicException("ML-KEM encapsulation failed.");
            }

            Span<byte> tradCt = ciphertext.AsSpan(mlCt);
            switch (spec.Kind)
            {
                case CompositeMlKem.Trad.X25519:
                    using (X25519PrivateKey eph = X25519PrivateKey.Generate())
                    {
                        eph.PublicKey.Export(tradCt);
                        if (!eph.TryDeriveSharedSecret(X25519PublicKey.FromBytes(tradPublic), tradSecret))
                        {
                            throw new CryptographicException("The X25519 public key has small order.");
                        }
                    }

                    break;
                case CompositeMlKem.Trad.X448:
                    using (X448PrivateKey eph = X448PrivateKey.Generate())
                    {
                        eph.PublicKey.Export(tradCt);
                        if (!eph.TryDeriveSharedSecret(X448PublicKey.FromBytes(tradPublic), tradSecret))
                        {
                            throw new CryptographicException("The X448 public key has small order.");
                        }
                    }

                    break;
                default:
                    try
                    {
                        using ECDiffieHellman eph = ECDiffieHellman.Create(spec.Curve!.Value);
                        using ECDiffieHellman peer = CompositeMlKem.EcdhFromPublic(spec.Curve.Value, tradPublic);
                        CompositeMlKem.EcdhPublic(eph, spec.TradPublicSize).CopyTo(tradCt);
                        tradSecret = eph.DeriveRawSecretAgreement(peer.PublicKey);
                    }
                    catch (PlatformNotSupportedException e)
                    {
                        throw Platform.CurveNotSupported("Composite ML-KEM ECDH", e);
                    }

                    break;
            }

            return CompositeMlKem.Combine(spec, mlSecret, tradSecret, tradCt, tradPublic);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(mlSecret);
            CryptographicOperations.ZeroMemory(tradSecret);
        }
    }
}

/// <summary>
/// A composite ML-KEM private key: the 64-octet ML-KEM seed followed by the traditional private key (draft §4.2): the raw value for X25519 and X448,
/// a DER <c>ECPrivateKey</c> with the curve and no public key for ECDH. The secrets are held in pinned buffers (or a platform key handle for ECDH)
/// and released by <see cref="Dispose"/>.
/// </summary>
public sealed class CompositeMlKemPrivateKey : IDisposable
{
    private readonly MlKemDecapsulationKey _kem;
    private readonly X25519PrivateKey? _x25519;
    private readonly X448PrivateKey? _x448;
    private readonly ECDiffieHellman? _ecdh;
    private readonly CompositeMlKemPublicKey _public;

    private CompositeMlKemPrivateKey(CompositeMlKemSet set, MlKemDecapsulationKey kem, X25519PrivateKey? x25519, X448PrivateKey? x448, ECDiffieHellman? ecdh)
    {
        Set = set;
        _kem = kem;
        _x25519 = x25519;
        _x448 = x448;
        _ecdh = ecdh;
        CompositeMlKem.SetSpec spec = CompositeMlKem.Spec(set);
        byte[] trad = x25519 is not null ? x25519.PublicKey.ToArray() : x448 is not null ? x448.PublicKey.ToArray() : CompositeMlKem.EcdhPublic(ecdh!, spec.TradPublicSize);
        byte[] pub = [.. kem.EncapsulationKey.ToArray(), .. trad];
        _public = CompositeMlKemPublicKey.FromBytes(set, pub);
    }

    /// <summary>The algorithm.</summary>
    public CompositeMlKemSet Set { get; }

    /// <summary>The public key.</summary>
    public CompositeMlKemPublicKey PublicKey => _public;

    /// <summary>Generates a key from fresh randomness for both components (draft §3.1 forbids reusing component keys).</summary>
    public static CompositeMlKemPrivateKey Generate(CompositeMlKemSet set)
    {
        CompositeMlKem.SetSpec spec = CompositeMlKem.Spec(set);
        MlKemDecapsulationKey kem = MlKemDecapsulationKey.Generate(spec.Kem);
        try
        {
            return spec.Kind switch
            {
                CompositeMlKem.Trad.X25519 => new CompositeMlKemPrivateKey(set, kem, X25519PrivateKey.Generate(), null, null),
                CompositeMlKem.Trad.X448 => new CompositeMlKemPrivateKey(set, kem, null, X448PrivateKey.Generate(), null),
                _ => new CompositeMlKemPrivateKey(set, kem, null, null, ECDiffieHellman.Create(spec.Curve!.Value)),
            };
        }
        catch (PlatformNotSupportedException e)
        {
            kem.Dispose();
            throw Platform.CurveNotSupported("Composite ML-KEM ECDH", e);
        }
        catch
        {
            kem.Dispose();
            throw;
        }
    }

    /// <summary>Reads a private key in the serialisation of draft §4.2.</summary>
    /// <exception cref="CryptographicException">The octets are not a valid key for the algorithm.</exception>
    public static CompositeMlKemPrivateKey FromBytes(CompositeMlKemSet set, ReadOnlySpan<byte> privateKey)
    {
        CompositeMlKem.SetSpec spec = CompositeMlKem.Spec(set);
        if (privateKey.Length <= MlKemFips203.SeedSize)
        {
            throw new CryptographicException("The composite ML-KEM private key is too short.");
        }

        MlKemDecapsulationKey kem = MlKemDecapsulationKey.FromSeed(spec.Kem, privateKey[..MlKemFips203.SeedSize]);
        ReadOnlySpan<byte> trad = privateKey[MlKemFips203.SeedSize..];
        try
        {
            switch (spec.Kind)
            {
                case CompositeMlKem.Trad.X25519:
                    return new CompositeMlKemPrivateKey(set, kem, X25519PrivateKey.FromBytes(trad), null, null);
                case CompositeMlKem.Trad.X448:
                    return new CompositeMlKemPrivateKey(set, kem, null, X448PrivateKey.FromBytes(trad), null);
                default:
                    ECDiffieHellman ecdh = ECDiffieHellman.Create();
                    try
                    {
                        ecdh.ImportECPrivateKey(trad, out int read);
                        if (read != trad.Length || !ecdh.ExportParameters(false).Curve.Oid.Value!.Equals(spec.Curve!.Value.Oid.Value, StringComparison.Ordinal))
                        {
                            throw new CryptographicException("The ECPrivateKey does not match the algorithm's curve.");
                        }

                        return new CompositeMlKemPrivateKey(set, kem, null, null, ecdh);
                    }
                    catch (PlatformNotSupportedException e)
                    {
                        ecdh.Dispose();
                        throw Platform.CurveNotSupported("Composite ML-KEM ECDH", e);
                    }
                    catch
                    {
                        ecdh.Dispose();
                        throw;
                    }
            }
        }
        catch (ArgumentException e)
        {
            kem.Dispose();
            throw new CryptographicException("The composite ML-KEM private key is not valid.", e);
        }
        catch
        {
            kem.Dispose();
            throw;
        }
    }

    /// <summary>Writes the key as the seed followed by the traditional private key. The caller zeroes the result.</summary>
    public byte[] ExportBytes()
    {
        byte[] seed = new byte[MlKemFips203.SeedSize];
        _kem.ExportSeed(seed);
        byte[] trad;
        if (_x25519 is not null)
        {
            trad = new byte[32];
            _x25519.Export(trad);
        }
        else if (_x448 is not null)
        {
            trad = new byte[56];
            _x448.Export(trad);
        }
        else
        {
            trad = EcPrivateKeyWithoutPublic(_ecdh!);
        }

        byte[] all = [.. seed, .. trad];
        CryptographicOperations.ZeroMemory(seed);
        CryptographicOperations.ZeroMemory(trad);
        return all;
    }

    /// <summary>RFC 5915 <c>ECPrivateKey</c> with version 1, the fixed-width private value and the curve, and no public key.</summary>
    private static byte[] EcPrivateKeyWithoutPublic(ECDiffieHellman ecdh)
    {
        ECParameters p = ecdh.ExportParameters(true);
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
    /// Decapsulates a composite ciphertext (draft §3.3). A ciphertext of the wrong length is refused; one whose ML-KEM part was altered yields the
    /// implicit-rejection secret of FIPS 203 §6.3, so the caller learns nothing from the result except through later use.
    /// </summary>
    /// <exception cref="CryptographicException">The ciphertext has the wrong length, or the traditional part is not a valid public key.</exception>
    public byte[] Decapsulate(ReadOnlySpan<byte> ciphertext)
    {
        CompositeMlKem.SetSpec spec = CompositeMlKem.Spec(Set);
        int mlCt = MlKemFips203.CiphertextSize(spec.Kem);
        if (ciphertext.Length != mlCt + spec.TradPublicSize)
        {
            throw new CryptographicException("The composite ML-KEM ciphertext has the wrong length.");
        }

        ReadOnlySpan<byte> tradCt = ciphertext[mlCt..];
        byte[] mlSecret = new byte[MlKemFips203.SharedSecretSize];
        byte[] tradSecret = new byte[spec.Kind == CompositeMlKem.Trad.X448 ? 56 : spec.Kind == CompositeMlKem.Trad.X25519 ? 32 : (spec.TradPublicSize - 1) / 2];
        try
        {
            if (!_kem.TryDecapsulate(ciphertext[..mlCt], mlSecret))
            {
                throw new CryptographicException("The ML-KEM ciphertext has the wrong length.");
            }

            switch (spec.Kind)
            {
                case CompositeMlKem.Trad.X25519:
                    if (!_x25519!.TryDeriveSharedSecret(X25519PublicKey.FromBytes(tradCt), tradSecret))
                    {
                        throw new CryptographicException("The X25519 ciphertext has small order.");
                    }

                    break;
                case CompositeMlKem.Trad.X448:
                    if (!_x448!.TryDeriveSharedSecret(X448PublicKey.FromBytes(tradCt), tradSecret))
                    {
                        throw new CryptographicException("The X448 ciphertext has small order.");
                    }

                    break;
                default:
                    using (ECDiffieHellman peer = CompositeMlKem.EcdhFromPublic(spec.Curve!.Value, tradCt))
                    {
                        tradSecret = _ecdh!.DeriveRawSecretAgreement(peer.PublicKey);
                    }

                    break;
            }

            return CompositeMlKem.Combine(spec, mlSecret, tradSecret, tradCt, _public.ToArray().AsSpan(MlKemFips203.EncapsulationKeySize(spec.Kem)));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(mlSecret);
            CryptographicOperations.ZeroMemory(tradSecret);
        }
    }

    /// <summary>Zeroes and releases the secrets.</summary>
    public void Dispose()
    {
        _kem.Dispose();
        _x25519?.Dispose();
        _x448?.Dispose();
        _ecdh?.Dispose();
    }
}
