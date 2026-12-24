using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Internal;
using RecursiveAI.OneCrypto.Primitives.Fallback;

namespace RecursiveAI.OneCrypto.Pkcs;

// Private keys that write their curve out (RFC 3279 §2.3.5 ECParameters) instead of naming it. Only a set of parameters
// that is exactly P-256, P-384 or P-521 is taken, and from then on the key names the curve. Public keys and certificates are
// not read this way. The parameters are public values.
internal static class ExplicitEcParameters
{
    public const string Unknown = "The key writes out curve parameters that are not those of P-256, P-384 or P-521.";

    private const string PrimeField = "1.2.840.10045.1.1";

    private static readonly (string Oid, EcCurve Curve)[] s_curves =
        [(KnownOids.P256, EcCurve.NistP256), (KnownOids.P384, EcCurve.NistP384), (KnownOids.P521, EcCurve.NistP521)];

    // True when the key writes parameters out, in the algorithm identifier or in the ECPrivateKey (RFC 5915). curve is then the
    // one curve they and any identifier beside them agree on, or null.
    public static bool Inspect(ReadOnlySpan<byte> algorithmParameters, ReadOnlySpan<byte> ecPrivateKey, out string? curve)
    {
        string? outer = null;
        bool written = false, agree = true;
        curve = null;
        try
        {
            if (!algorithmParameters.IsEmpty)
            {
                var p = new Asn1Reader(algorithmParameters, Asn1Rules.Ber);
                Read(ref p, ref outer, ref written, ref agree);
            }

            var r = new Asn1Reader(ecPrivateKey, Asn1Rules.Ber);
            Asn1Reader s = r.ReadSequence();
            s.ReadInt32();
            s.ReadOctetString();
            if (s.HasData && s.PeekTag() == Asn1Tag.Context(0, true))
            {
                Asn1Reader p = s.ReadSequence(Asn1Tag.Context(0, true));
                Read(ref p, ref outer, ref written, ref agree);
            }
        }
        catch (Asn1ParseException)
        {
            // Not an ECPrivateKey: refused if something was written out, left to whoever uses the key otherwise.
            agree = false;
        }

        curve = written && agree ? outer : null;
        return written;
    }

    private static void Read(ref Asn1Reader parameters, ref string? curve, ref bool written, ref bool agree)
    {
        string? here = null;
        Asn1Tag tag = parameters.PeekTag();
        if (tag == Asn1Tag.Sequence)
        {
            written = true;
            here = Match(parameters.ReadEncodedValue());
        }
        else if (!parameters.TryReadObjectIdentifier(out here))
        {
            return; // NULL or nothing: says no curve.
        }

        agree &= here is not null && (curve is null || curve == here);
        curve ??= here;
    }

    // The identifier of the curve these parameters are, or null.
    public static string? Match(ReadOnlySpan<byte> specified)
    {
        try
        {
            var r = new Asn1Reader(specified, Asn1Rules.Ber);
            Asn1Reader s = r.ReadSequence();
            if (s.ReadInt32() != 1)
            {
                return null;
            }

            Asn1Reader field = s.ReadSequence();
            if (field.ReadObjectIdentifier() != PrimeField)
            {
                return null;
            }

            ReadOnlySpan<byte> p = field.ReadIntegerBytes();
            Asn1Reader equation = s.ReadSequence();
            ReadOnlySpan<byte> a = equation.ReadOctetString();
            ReadOnlySpan<byte> b = equation.ReadOctetString();
            if (equation.HasData)
            {
                equation.ReadBitStringBytes(out _); // The seed b was derived from: no parameter of the curve.
            }

            ReadOnlySpan<byte> g = s.ReadOctetString();
            ReadOnlySpan<byte> n = s.ReadIntegerBytes();
            if ((s.HasData && s.ReadInt32() != 1) || s.HasData || field.HasData || equation.HasData)
            {
                return null;
            }

            foreach ((string oid, EcCurve curve) in s_curves)
            {
                byte[][] v = Array.ConvertAll(EcdsaVerifier.NistParameters(curve), Convert.FromHexString);
                (byte[] prime, byte[] gx, byte[] gy) = (v[0], v[3], v[4]);
                bool generator = g.Length == 1 + (2 * gx.Length) && g[0] == 4 && g[1..(1 + gx.Length)].SequenceEqual(gx) && g[(1 + gx.Length)..].SequenceEqual(gy);
                if (generator && SameNumber(p, prime) && a.SequenceEqual(v[1]) && b.SequenceEqual(v[2]) && SameNumber(n, v[5]))
                {
                    return oid;
                }
            }

            return null;
        }
        catch (Asn1ParseException)
        {
            return null;
        }
    }

    // A positive INTEGER's content against a fixed-width magnitude.
    private static bool SameNumber(ReadOnlySpan<byte> integer, ReadOnlySpan<byte> magnitude) =>
        !integer.IsEmpty && integer[0] < 0x80 && integer.TrimStart((byte)0).SequenceEqual(magnitude.TrimStart((byte)0));

    // The same PrivateKeyInfo with the curve's identifier in place of the written parameters. The result holds the secret key.
    public static byte[] Name(ReadOnlySpan<byte> privateKeyInfo, string curve)
    {
        var r = new Asn1Reader(privateKeyInfo, Asn1Rules.Ber);
        Asn1Reader s = r.ReadSequence();
        var w = new Asn1Writer();
        w.PushSequence();
        w.WriteEncodedValue(s.ReadEncodedValue()); // version
        s.ReadEncodedValue();
        w.PushSequence();
        w.WriteObjectIdentifier(KnownOids.EcPublicKey);
        w.WriteObjectIdentifier(curve);
        w.Pop();

        var inner = new Asn1Reader(s.ReadOctetString(), Asn1Rules.Ber);
        Asn1Reader k = inner.ReadSequence();
        var key = new Asn1Writer();
        key.PushSequence();
        while (k.HasData)
        {
            if (k.PeekTag() == Asn1Tag.Context(0, true))
            {
                k.ReadEncodedValue();
                key.PushSequence(Asn1Tag.Context(0, true));
                key.WriteObjectIdentifier(curve);
                key.Pop();
            }
            else
            {
                key.WriteEncodedValue(k.ReadEncodedValue());
            }
        }

        key.Pop();
        byte[] ecPrivateKey = key.Encode();
        w.WriteOctetString(ecPrivateKey);
        CryptographicOperations.ZeroMemory(ecPrivateKey);
        while (s.HasData)
        {
            w.WriteEncodedValue(s.ReadEncodedValue()); // attributes and publicKey
        }

        w.Pop();
        return w.Encode();
    }
}
