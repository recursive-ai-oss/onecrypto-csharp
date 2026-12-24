using System.Collections.Concurrent;
using System.Numerics;
using System.Threading;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Validation;

/// <summary>
/// The signature checks of one search, limited by what they cost in units: the keys and the signed data come from the input. An ordinary check is one unit;
/// one with a long RSA modulus or exponent, or over much data, is many.
/// </summary>
internal sealed class SignatureBudget
{
    // One unit of RSA work is a check with a 4096-bit modulus and the exponent 65537, which takes 17 modular operations.
    private const long UnitCost = 4096L * 4096 * 17;

    // Far beyond any key that is accepted; with both lengths clamped the product stays within 64 bits.
    private const long MaxModulusBits = 1 << 20;
    private const long MaxOperations = 1 << 21;

    private const int DataPerUnit = 256 * 1024;

    /// <summary>The checks charged so far.</summary>
    public int Checks { get; private set; }

    /// <summary>The units charged so far.</summary>
    public int Used { get; private set; }

    /// <summary>Charges one check. False, and nothing charged, when it does not fit: the check must then not be made.</summary>
    public bool TryCharge(int units, int limit)
    {
        if (units > limit - Used)
        {
            return false;
        }

        Checks++;
        Used += units;
        return true;
    }

    /// <summary>What checking the signature of a certificate, CRL or OCSP response with <paramref name="key"/> costs.</summary>
    public static int Units(object signed, PublicKeyInfo key) => signed switch
    {
        Certificate c => Units(key, c.Signature.Length, c.TbsCertificate.Length),
        CertificateRevocationList l => Units(key, l.Signature.Length, l.TbsCertList.Length),
        OcspBasicResponse o => Units(key, o.Signature.Length, o.TbsResponseData.Length),
        _ => throw new ArgumentException("Not a signed object of a certification path.", nameof(signed)),
    };

    /// <summary>The cost of the key, and one unit more for each full 256 KiB of signed data, which is hashed for every key tried.</summary>
    internal static int Units(PublicKeyInfo key, int signatureLength, int dataLength) => (int)Math.Min(int.MaxValue, (long)KeyUnits(key, signatureLength) + (dataLength / DataPerUnit));

    // max(1, ceil(bits^2 * operations / (4096^2 * 17))) for RSA, one for every other algorithm.
    private static int KeyUnits(PublicKeyInfo key, int signatureLength)
    {
        if (key.KeyAlgorithm is not (KeyAlgorithm.Rsa or KeyAlgorithm.RsaPss or KeyAlgorithm.RsaOaep))
        {
            return 1;
        }

        // A key that does not read, and a signature that is not as long as the modulus (RFC 8017 section 8.2.2 step 1), are refused before any arithmetic.
        var r = new Asn1Reader(key.KeyBits.Span, Asn1Rules.Ber);
        if (!r.TryReadSequence(out Asn1Reader s) || !s.TryReadUnsignedIntegerBytes(out ReadOnlySpan<byte> n) || !s.TryReadUnsignedIntegerBytes(out ReadOnlySpan<byte> e))
        {
            return 1;
        }

        n = n.TrimStart((byte)0);
        e = e.TrimStart((byte)0);
        if (n.IsEmpty || e.IsEmpty || signatureLength != n.Length)
        {
            return 1;
        }

        long modulus = Math.Min(BitLength(n), MaxModulusBits);
        long ones = 0;
        foreach (byte b in e)
        {
            ones += BitOperations.PopCount(b);
        }

        // Square and multiply: a squaring for each bit after the first, a multiplication for each further one bit.
        long operations = Math.Min(BitLength(e) - 1 + ones - 1, MaxOperations);
        return (int)Math.Clamp(((modulus * modulus * operations) + UnitCost - 1) / UnitCost, 1, int.MaxValue);

        static long BitLength(ReadOnlySpan<byte> value) => ((value.Length - 1) * 8L) + 32 - BitOperations.LeadingZeroCount((uint)value[0]);
    }
}

/// <summary>
/// What all the path validations of one verification call share (a message with many signers, a document with many signatures, a time-stamp and its authority):
/// the signatures already computed, and twice the units one validation has. A computed result is not charged again.
/// </summary>
internal sealed class CallBudget
{
    private static readonly AsyncLocal<CallBudget?> s_current = new();

    private readonly SignatureBudget _budget = new();
    private readonly int _limit;

    private CallBudget(int limit) => _limit = limit;

    /// <summary>The call this code runs in, or null for a single validation.</summary>
    public static CallBudget? Current => s_current.Value;

    // Concurrent because a caller's certificate or revocation source runs inside the call and may verify in parallel.
    public ConcurrentDictionary<(object, PublicKeyInfo, bool), SignatureVerification> Verifications { get; } = new();

    /// <summary>Starts a call, unless one is running: a verification made as part of another draws on the other's budget.</summary>
    public static Scope Enter(ValidationLimits? limits)
    {
        if (s_current.Value is not null)
        {
            return default;
        }

        s_current.Value = new CallBudget((int)Math.Min(int.MaxValue, 2L * (limits ?? ValidationLimits.Default).MaxSignatureChecks));
        return new Scope(true);
    }

    public bool TryCharge(int units)
    {
        lock (_budget)
        {
            return _budget.TryCharge(units, _limit);
        }
    }

    internal readonly struct Scope(bool owner) : IDisposable
    {
        public void Dispose()
        {
            if (owner)
            {
                s_current.Value = null;
            }
        }
    }
}
