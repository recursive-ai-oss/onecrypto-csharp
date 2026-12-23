using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Wire.Cms;

namespace RecursiveAI.OneCrypto;

/// <summary>
/// Recognises content that is itself an encoded set of signed or authenticated attributes. A signature or MAC made without attributes covers the content
/// (RFC 5652 §5.4, §9.2), one made with them covers their SET OF encoding, so the two are only told apart by refusing such content where there are no
/// attributes.
/// </summary>
internal static class SignedAttributeSet
{
    /// <summary>
    /// True when <paramref name="content"/> is exactly one SET (definite or indefinite length) of <c>Attribute</c> values holding a message-digest.
    /// Content-type is not asked for: a countersignature's attributes have none (RFC 5652 §11.4).
    /// </summary>
    public static bool Matches(ReadOnlySpan<byte> content)
    {
        // Cheap first test: a SET starts with this octet.
        if (content.IsEmpty || content[0] != 0x31)
        {
            return false;
        }

        var reader = new Asn1Reader(content, Asn1Rules.Ber);
        if (!reader.TryReadSet(out Asn1Reader set) || reader.HasData)
        {
            return false;
        }

        bool digest = false;
        while (set.HasData)
        {
            if (!set.TryReadSequence(out Asn1Reader attribute) || !attribute.TryReadObjectIdentifier(out string oid)
                || !attribute.TryReadSet(out Asn1Reader values) || attribute.HasData)
            {
                return false;
            }

            while (values.HasData)
            {
                if (!values.TrySkipValue())
                {
                    return false;
                }
            }

            digest |= oid == CmsOids.MessageDigest;
        }

        return digest;
    }
}
