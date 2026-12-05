using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Primitives;

namespace RecursiveAI.OneCrypto.Pkcs;

/// <summary>Which of the three private-key encodings of RFC 9935 (ML-KEM) and RFC 9881 (ML-DSA) is written.</summary>
public enum PqKeyForm
{
    /// <summary>The 64-octet FIPS seed alone, <c>[0] IMPLICIT OCTET STRING</c>. The smallest form and the one the standards recommend.</summary>
    Seed = 0,

    /// <summary>The expanded key alone, as FIPS 203 or FIPS 204 define it, an <c>OCTET STRING</c>.</summary>
    Expanded = 1,

    /// <summary>A <c>SEQUENCE</c> holding the seed and the expanded key; a reader checks that the seed expands to the key.</summary>
    Both = 2,
}

public sealed partial class PrivateKeyInfo
{
    private static MlKemSet MlKemSetOf(string oid) => oid switch
    {
        KnownOids.MlKem512 => MlKemSet.MlKem512,
        KnownOids.MlKem768 => MlKemSet.MlKem768,
        KnownOids.MlKem1024 => MlKemSet.MlKem1024,
        _ => throw new NotSupportedException("Not an ML-KEM key."),
    };

    private static string MlKemOid(MlKemSet set) => set switch
    {
        MlKemSet.MlKem512 => KnownOids.MlKem512,
        MlKemSet.MlKem768 => KnownOids.MlKem768,
        _ => KnownOids.MlKem1024,
    };

    /// <summary>
    /// The key as this library's ML-KEM decapsulation key, from the seed, expanded or both form of RFC 9935 §6. It runs on the library's own implementation
    /// on every platform. A both-form key whose seed does not expand to the stated key is refused. The caller disposes the result.
    /// </summary>
    /// <exception cref="InvalidOperationException">The key is not an ML-KEM key.</exception>
    /// <exception cref="PkcsParseException">The private-key field is not one of the three forms.</exception>
    public MlKemDecapsulationKey ToMlKemDecapsulationKey()
    {
        Require(KeyAlgorithm.MlKem);
        MlKemSet set = MlKemSetOf(Algorithm.Oid);
        try
        {
            var r = new Asn1Reader(PrivateKey, Asn1Rules.Der);
            Asn1Tag t = r.PeekTag();
            MlKemDecapsulationKey key;
            if (t.TagClass == Asn1TagClass.ContextSpecific && t.TagNumber == 0 && !t.IsConstructed)
            {
                ReadOnlySpan<byte> seed = r.ReadOctetString(Asn1Tag.Context(0));
                r.ThrowIfNotEmpty();
                key = MlKemDecapsulationKey.FromSeed(set, seed);
            }
            else if (t.TagClass == Asn1TagClass.Universal && !t.IsConstructed)
            {
                ReadOnlySpan<byte> expanded = r.ReadOctetString();
                r.ThrowIfNotEmpty();
                key = MlKemDecapsulationKey.FromExpanded(set, expanded);
            }
            else
            {
                Asn1Reader both = r.ReadSequence();
                ReadOnlySpan<byte> seed = both.ReadOctetString();
                ReadOnlySpan<byte> expanded = both.ReadOctetString();
                both.ThrowIfNotEmpty();
                r.ThrowIfNotEmpty();
                key = MlKemDecapsulationKey.FromSeed(set, seed);
                Span<byte> check = new byte[expanded.Length];
                try
                {
                    // RFC 9935 §6: a reader that sees both forms checks that they agree.
                    if (expanded.Length != MlKemFips203.DecapsulationKeySize(set))
                    {
                        throw PkcsFail.Invalid("ML-KEM-PrivateKey", "The expanded key has the wrong length.");
                    }

                    key.ExportExpanded(check);
                    if (!CryptographicOperations.FixedTimeEquals(check, expanded))
                    {
                        throw PkcsFail.Invalid("ML-KEM-PrivateKey", "The seed does not expand to the stated key.");
                    }
                }
                catch
                {
                    key.Dispose();
                    throw;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(check);
                }
            }

            return key;
        }
        catch (Asn1ParseException ex)
        {
            throw new PkcsParseException("ML-KEM-PrivateKey", ex);
        }
        catch (CryptographicException ex)
        {
            throw PkcsFail.Invalid("ML-KEM-PrivateKey", ex.Message);
        }
    }

    /// <summary>An ML-KEM key as PKCS#8 (RFC 9935). A key made from an expanded key alone has no seed, so only <see cref="PqKeyForm.Expanded"/> can be written for it.</summary>
    public static PrivateKeyInfo FromMlKemDecapsulationKey(MlKemDecapsulationKey key, PqKeyForm form = PqKeyForm.Seed)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (form != PqKeyForm.Expanded && !key.HasSeed)
        {
            throw new InvalidOperationException("The key was imported from an expanded key and has no seed; write the Expanded form.");
        }

        byte[] seed = new byte[MlKemFips203.SeedSize];
        byte[] expanded = new byte[MlKemFips203.DecapsulationKeySize(key.Set)];
        try
        {
            if (form != PqKeyForm.Expanded)
            {
                key.ExportSeed(seed);
            }

            if (form != PqKeyForm.Seed)
            {
                key.ExportExpanded(expanded);
            }

            var inner = new Asn1Writer();
            switch (form)
            {
                case PqKeyForm.Seed:
                    inner.WriteOctetString(seed, Asn1Tag.Context(0));
                    break;
                case PqKeyForm.Expanded:
                    inner.WriteOctetString(expanded);
                    break;
                default:
                    inner.PushSequence();
                    inner.WriteOctetString(seed);
                    inner.WriteOctetString(expanded);
                    inner.Pop();
                    break;
            }

            byte[] innerBytes = inner.Encode();
            try
            {
                var w = new Asn1Writer();
                w.PushSequence();
                w.WriteInteger(0);
                w.PushSequence();
                w.WriteObjectIdentifier(MlKemOid(key.Set));
                w.Pop();
                w.WriteOctetString(innerBytes);
                w.Pop();
                return Wrap(w);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(innerBytes);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
            CryptographicOperations.ZeroMemory(expanded);
        }
    }

    internal static MlDsaParameterSet MlDsaSetOf(string oid) => oid switch
    {
        KnownOids.MlDsa44 => MlDsaParameterSet.MlDsa44,
        KnownOids.MlDsa65 => MlDsaParameterSet.MlDsa65,
        KnownOids.MlDsa87 => MlDsaParameterSet.MlDsa87,
        _ => throw new NotSupportedException("Not an ML-DSA key."),
    };

    internal static string MlDsaOid(MlDsaParameterSet set) => set switch
    {
        MlDsaParameterSet.MlDsa44 => KnownOids.MlDsa44,
        MlDsaParameterSet.MlDsa65 => KnownOids.MlDsa65,
        _ => KnownOids.MlDsa87,
    };

    /// <summary>
    /// The key as this library's ML-DSA private key, from the seed, expanded or both form of RFC 9881 §6. It runs on the library's own implementation
    /// on every platform. A both-form key whose seed does not expand to the stated key is refused. The caller disposes the result.
    /// </summary>
    /// <exception cref="InvalidOperationException">The key is not an ML-DSA key.</exception>
    /// <exception cref="PkcsParseException">The private-key field is not one of the three forms, or the key is inconsistent.</exception>
    public MlDsaPrivateKey ToMlDsaPrivateKey()
    {
        Require(KeyAlgorithm.MlDsa);
        MlDsaParameterSet set = MlDsaSetOf(Algorithm.Oid);
        try
        {
            var r = new Asn1Reader(PrivateKey, Asn1Rules.Der);
            Asn1Tag t = r.PeekTag();
            MlDsaPrivateKey key;
            if (t.TagClass == Asn1TagClass.ContextSpecific && t.TagNumber == 0 && !t.IsConstructed)
            {
                ReadOnlySpan<byte> seed = r.ReadOctetString(Asn1Tag.Context(0));
                r.ThrowIfNotEmpty();
                key = MlDsaPrivateKey.FromSeed(set, seed);
            }
            else if (t.TagClass == Asn1TagClass.Universal && !t.IsConstructed)
            {
                ReadOnlySpan<byte> expanded = r.ReadOctetString();
                r.ThrowIfNotEmpty();
                key = MlDsaPrivateKey.FromExpanded(set, expanded);
            }
            else
            {
                Asn1Reader both = r.ReadSequence();
                ReadOnlySpan<byte> seed = both.ReadOctetString();
                ReadOnlySpan<byte> expanded = both.ReadOctetString();
                both.ThrowIfNotEmpty();
                r.ThrowIfNotEmpty();
                key = MlDsaPrivateKey.FromSeed(set, seed);
                Span<byte> check = new byte[expanded.Length];
                try
                {
                    // RFC 9881 §6: a reader that sees both forms checks that they agree.
                    if (expanded.Length != MlDsaScheme.GetSecretKeySize(set))
                    {
                        throw PkcsFail.Invalid("ML-DSA-PrivateKey", "The expanded key has the wrong length.");
                    }

                    key.ExportExpanded(check);
                    if (!CryptographicOperations.FixedTimeEquals(check, expanded))
                    {
                        throw PkcsFail.Invalid("ML-DSA-PrivateKey", "The seed does not expand to the stated key.");
                    }
                }
                catch
                {
                    key.Dispose();
                    throw;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(check);
                }
            }

            return key;
        }
        catch (Asn1ParseException ex)
        {
            throw new PkcsParseException("ML-DSA-PrivateKey", ex);
        }
        catch (ArgumentException ex)
        {
            throw PkcsFail.Invalid("ML-DSA-PrivateKey", ex.Message);
        }
        catch (CryptographicException ex)
        {
            throw PkcsFail.Invalid("ML-DSA-PrivateKey", ex.Message);
        }
    }

    /// <summary>An ML-DSA key as PKCS#8 (RFC 9881). A key made from an expanded key alone has no seed, so only <see cref="PqKeyForm.Expanded"/> can be written for it.</summary>
    public static PrivateKeyInfo FromMlDsaPrivateKey(MlDsaPrivateKey key, PqKeyForm form = PqKeyForm.Seed)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (form != PqKeyForm.Expanded && !key.HasSeed)
        {
            throw new InvalidOperationException("The key was imported from an expanded key and has no seed; write the Expanded form.");
        }

        byte[] seed = new byte[MlDsaScheme.SeedSize];
        byte[] expanded = new byte[MlDsaScheme.GetSecretKeySize(key.Parameters)];
        try
        {
            if (form != PqKeyForm.Expanded)
            {
                key.ExportSeed(seed);
            }

            if (form != PqKeyForm.Seed)
            {
                key.ExportExpanded(expanded);
            }

            var inner = new Asn1Writer();
            switch (form)
            {
                case PqKeyForm.Seed:
                    inner.WriteOctetString(seed, Asn1Tag.Context(0));
                    break;
                case PqKeyForm.Expanded:
                    inner.WriteOctetString(expanded);
                    break;
                default:
                    inner.PushSequence();
                    inner.WriteOctetString(seed);
                    inner.WriteOctetString(expanded);
                    inner.Pop();
                    break;
            }

            byte[] innerBytes = inner.Encode();
            try
            {
                var w = new Asn1Writer();
                w.PushSequence();
                w.WriteInteger(0);
                w.PushSequence();
                w.WriteObjectIdentifier(MlDsaOid(key.Parameters));
                w.Pop();
                w.WriteOctetString(innerBytes);
                w.Pop();
                return Wrap(w);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(innerBytes);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
            CryptographicOperations.ZeroMemory(expanded);
        }
    }

    /// <summary>
    /// The key as this library's composite ML-KEM private key (draft-ietf-lamps-pq-composite-kem §5.1: the privateKey octets are the raw
    /// ML-KEM seed followed by the traditional private key). The caller disposes the result.
    /// </summary>
    /// <exception cref="InvalidOperationException">The key is not a composite ML-KEM key.</exception>
    /// <exception cref="PkcsParseException">The octets are not a valid key for the algorithm.</exception>
    public CompositeMlKemPrivateKey ToCompositeMlKemPrivateKey()
    {
        Require(KeyAlgorithm.CompositeMlKem);
        _ = CompositeMlKem.TryFromOid(Algorithm.Oid, out CompositeMlKemSet set);
        try
        {
            return CompositeMlKemPrivateKey.FromBytes(set, PrivateKey);
        }
        catch (CryptographicException ex)
        {
            throw PkcsFail.Invalid("CompositeMlKemPrivateKey", ex.Message);
        }
    }

    /// <summary>A composite ML-KEM key as PKCS#8.</summary>
    public static PrivateKeyInfo FromCompositeMlKemPrivateKey(CompositeMlKemPrivateKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        byte[] raw = key.ExportBytes();
        try
        {
            var w = new Asn1Writer();
            w.PushSequence();
            w.WriteInteger(0);
            w.PushSequence();
            w.WriteObjectIdentifier(CompositeMlKem.GetOid(key.Set));
            w.Pop();
            w.WriteOctetString(raw);
            w.Pop();
            return Wrap(w);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(raw);
        }
    }

    /// <summary>
    /// The key as this library's composite ML-DSA private key (draft-ietf-lamps-pq-composite-sigs §4.2 and §5.1: the privateKey octets are the 32-octet
    /// ML-DSA seed followed by the traditional private key). The caller disposes the result.
    /// </summary>
    /// <exception cref="InvalidOperationException">The key is not a composite ML-DSA key.</exception>
    /// <exception cref="PkcsParseException">The octets are not a valid key for the algorithm.</exception>
    public CompositeMlDsaPrivateKey ToCompositeMlDsaPrivateKey()
    {
        Require(KeyAlgorithm.CompositeMlDsa);
        _ = CompositeMlDsa.TryFromOid(Algorithm.Oid, out CompositeMlDsaSet set);
        try
        {
            return CompositeMlDsaPrivateKey.FromBytes(set, PrivateKey);
        }
        catch (CryptographicException ex)
        {
            throw PkcsFail.Invalid("CompositeMlDsaPrivateKey", ex.Message);
        }
    }

    /// <summary>A composite ML-DSA key as PKCS#8.</summary>
    public static PrivateKeyInfo FromCompositeMlDsaPrivateKey(CompositeMlDsaPrivateKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        byte[] raw = key.ExportBytes();
        try
        {
            var w = new Asn1Writer();
            w.PushSequence();
            w.WriteInteger(0);
            w.PushSequence();
            w.WriteObjectIdentifier(CompositeMlDsa.GetOid(key.Set));
            w.Pop();
            w.WriteOctetString(raw);
            w.Pop();
            return Wrap(w);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(raw);
        }
    }

    /// <summary>
    /// The key as this library's SLH-DSA private key (RFC 9909 §6: the privateKey octets are the 4n-octet FIPS 205 private key).
    /// It runs on the library's own implementation on every platform. The caller disposes the result.
    /// </summary>
    /// <exception cref="InvalidOperationException">The key is not an SLH-DSA key.</exception>
    /// <exception cref="PkcsParseException">The private key has the wrong length for its parameter set.</exception>
    public SlhDsaPrivateKey ToSlhDsaPrivateKey()
    {
        Require(KeyAlgorithm.SlhDsa);
        if (!PostQuantum.TrySlhDsaSet(Algorithm.Oid, out SlhDsaVariant set))
        {
            throw new NotSupportedException("Unknown SLH-DSA parameter set.");
        }

        if (PrivateKey.Length != SlhDsaScheme.GetPrivateKeySize(set))
        {
            throw PkcsFail.Invalid("SLH-DSA-PrivateKey", $"{Algorithm.Name} private keys are {SlhDsaScheme.GetPrivateKeySize(set)} octets (RFC 9909 §6).");
        }

        try
        {
            return SlhDsaPrivateKey.FromPrivateKey(set, PrivateKey);
        }
        catch (CryptographicException ex)
        {
            throw PkcsFail.Invalid("SLH-DSA-PrivateKey", ex.Message);
        }
    }

    /// <summary>An SLH-DSA key as PKCS#8 (RFC 9909 §6: the FIPS 205 private key as the privateKey octets).</summary>
    public static PrivateKeyInfo FromSlhDsaPrivateKey(SlhDsaPrivateKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        byte[] sk = new byte[SlhDsaScheme.GetPrivateKeySize(key.ParameterSet)];
        try
        {
            key.ExportPrivateKey(sk);
            var w = new Asn1Writer();
            w.PushSequence();
            w.WriteInteger(0);
            w.PushSequence();
            w.WriteObjectIdentifier(PostQuantum.SlhDsaOid(key.ParameterSet));
            w.Pop();
            w.WriteOctetString(sk);
            w.Pop();
            return Wrap(w);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sk);
        }
    }
}
