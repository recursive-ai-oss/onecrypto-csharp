using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Wire.Cms;

namespace RecursiveAI.OneCrypto.AdES.Cades;

/// <summary>The archive-time-stamp-v3 computations of ETSI EN 319 122-1 §5.5.2 and §5.5.3.</summary>
internal static class CadesArchive
{
    /// <summary>
    /// The hash of the signed data (§5.5.3 step 2): of the encapsulated content, or of the detached content. A detached signature without its content falls back to the
    /// message-digest attribute when it was made with the same algorithm (NOTE 1: the hash can come from an external trusted source); otherwise the content is required.
    /// </summary>
    public static byte[] ContentHash(SignedData cms, SignerInfo si, HashAlgorithmName hash, ReadOnlyMemory<byte> detached) => ContentHash(cms, si, hash, new DetachedContent(detached, null));

    internal static byte[] ContentHash(SignedData cms, SignerInfo si, HashAlgorithmName hash, DetachedContent d)
    {
        ReadOnlyMemory<byte> detached = d.Bytes;
        if (!cms.HasEncapsulatedContent && d.Hash(hash) is { } streamed)
        {
            return streamed;
        }

        if (cms.HasEncapsulatedContent)
        {
            return AdesDigest.Hash(hash, cms.EncapsulatedContent.Span);
        }

        if (!detached.IsEmpty)
        {
            return AdesDigest.Hash(hash, detached.Span);
        }

        if (DigestNames.TryGetOid(hash, out string? oid) && oid == si.DigestAlgorithm.Oid && si.FindSigned(CmsOids.MessageDigest) is { Values.Count: 1 } md
            && TryOctets(md.Values[0], out byte[] digest))
        {
            return digest;
        }

        throw new CadesException(CadesError.MissingContent, "The signature is detached and its content was not supplied; the archive time-stamp hashes the content with " + hash.Name + ".");
    }

    private static bool TryOctets(ReadOnlyMemory<byte> value, out byte[] octets)
    {
        octets = [];
        try
        {
            var r = new Asn1Reader(value.Span, Asn1Rules.Ber);
            octets = r.ReadOctetString().ToArray();
            return true;
        }
        catch (Asn1ParseException)
        {
            return false;
        }
    }

    /// <summary>The octets of <c>attrType</c> as encoded in the attribute: the first element of the Attribute SEQUENCE.</summary>
    public static byte[] AttributeType(CmsAttributeEntry attribute)
    {
        var r = new Asn1Reader(attribute.Encoded.Span, Asn1Rules.Ber);
        Asn1Reader seq = r.ReadSequence();
        return seq.ReadEncodedValue().ToArray();
    }

    /// <summary>
    /// ATSHashIndexV3 (§5.5.2): the hash of every CertificateChoices, every RevocationInfoChoice and every unsigned attribute value (attrType followed by the value, each
    /// as received) of the signer, in the order they appear.
    /// </summary>
    public static byte[] HashIndex(SignedData cms, SignerInfo si, HashAlgorithmName hash)
    {
        if (!DigestNames.TryGetOid(hash, out string? oid) || oid is null)
        {
            throw new CadesException(CadesError.InvalidArgument, "The hash algorithm " + hash.Name + " has no object identifier.");
        }

        byte[][] certs = [.. cms.CertificateElements.Select(e => DerWriter.OctetString(AdesDigest.Hash(hash, e.Span)))];
        byte[][] crls = [.. cms.RevocationElements.Select(e => DerWriter.OctetString(AdesDigest.Hash(hash, e.Span)))];
        var attrs = new List<byte[]>();
        foreach (CmsAttributeEntry a in si.UnsignedAttributes ?? [])
        {
            byte[] type = AttributeType(a);
            foreach (ReadOnlyMemory<byte> v in a.Values)
            {
                byte[] both = new byte[type.Length + v.Length];
                type.CopyTo(both, 0);
                v.Span.CopyTo(both.AsSpan(type.Length));
                attrs.Add(DerWriter.OctetString(AdesDigest.Hash(hash, both)));
            }
        }

        return DerWriter.Sequence(DerWriter.Sequence(DerWriter.Oid(oid)), DerWriter.Sequence(certs), DerWriter.Sequence(crls), DerWriter.Sequence([.. attrs]));
    }

    /// <summary>
    /// The fields of the SignerInfo the imprint covers (§5.5.3 step 3): version, sid, digestAlgorithm, signedAttrs, signatureAlgorithm and signature, as encoded.
    /// </summary>
    public static byte[] SignerFields(SignerInfo si)
    {
        var r = new Asn1Reader(si.Encoded.Span, Asn1Rules.Ber);
        Asn1Reader seq = r.ReadSequence();
        var parts = new List<byte[]>
        {
            seq.ReadEncodedValue().ToArray(),
            seq.ReadEncodedValue().ToArray(),
            seq.ReadEncodedValue().ToArray(),
        };
        if (seq.HasData && seq.PeekTag() == Asn1Tag.Context(0, true))
        {
            parts.Add(seq.ReadEncodedValue().ToArray());
        }

        parts.Add(seq.ReadEncodedValue().ToArray());
        parts.Add(seq.ReadEncodedValue().ToArray());
        return [.. parts.SelectMany(static p => p)];
    }

    /// <summary>The message imprint input (§5.5.3): eContentType, the hash of the signed data, the signer fields and the ATSHashIndexV3, concatenated.</summary>
    public static byte[] ImprintInput(SignedData cms, SignerInfo si, byte[] contentHash, byte[] hashIndex)
    {
        byte[] type = DerWriter.Oid(cms.EncapsulatedContentType);
        byte[] fields = SignerFields(si);
        var all = new byte[type.Length + contentHash.Length + fields.Length + hashIndex.Length];
        int at = 0;
        foreach (byte[] part in new[] { type, contentHash, fields, hashIndex })
        {
            part.CopyTo(all, at);
            at += part.Length;
        }

        return all;
    }

    /// <summary>The message imprint of an archive time-stamp made with <paramref name="hash"/>.</summary>
    public static byte[] Imprint(SignedData cms, SignerInfo si, HashAlgorithmName hash, byte[] contentHash, byte[] hashIndex) =>
        AdesDigest.Hash(hash, ImprintInput(cms, si, contentHash, hashIndex));

    /// <summary>
    /// Checks an ats-hash-index-v3 against the signature (§5.5.2): every hash it lists must match a certificate, a revocation value or an unsigned attribute value present now.
    /// Returns what is missing, empty when all references resolve. Elements added after the time-stamp are not a problem; only references without an original are.
    /// </summary>
    public static List<string> MissingReferences(SignedData cms, SignerInfo si, ReadOnlyMemory<byte> hashIndex, out HashAlgorithmName hash)
    {
        var missing = new List<string>();
        hash = default;
        try
        {
            var r = new Asn1Reader(hashIndex.Span, Asn1Rules.Ber);
            Asn1Reader seq = r.ReadSequence();
            AlgorithmIdentifierOid(seq.ReadEncodedValue(), out string oid);
            if (!DigestNames.TryGetHashAlgorithmName(oid, out hash))
            {
                missing.Add("the hash algorithm " + oid + " of the index is not supported");
                return missing;
            }

            HashAlgorithmName alg = hash;
            var certHashes = new HashSet<string>(cms.CertificateElements.Select(e => Convert.ToHexString(AdesDigest.Hash(alg, e.Span))), StringComparer.Ordinal);
            var crlHashes = new HashSet<string>(cms.RevocationElements.Select(e => Convert.ToHexString(AdesDigest.Hash(alg, e.Span))), StringComparer.Ordinal);
            var attrHashes = new HashSet<string>(StringComparer.Ordinal);
            foreach (CmsAttributeEntry a in si.UnsignedAttributes ?? [])
            {
                byte[] type = AttributeType(a);
                foreach (ReadOnlyMemory<byte> v in a.Values)
                {
                    byte[] both = [.. type, .. v.Span];
                    attrHashes.Add(Convert.ToHexString(AdesDigest.Hash(alg, both)));
                }
            }

            Check(ref seq, certHashes, "certificate", missing);
            Check(ref seq, crlHashes, "revocation value", missing);
            Check(ref seq, attrHashes, "unsigned attribute value", missing);
        }
        catch (Asn1ParseException e)
        {
            missing.Add("the ats-hash-index-v3 cannot be read: " + e.Message);
        }

        return missing;
    }

    /// <summary>Whether the ats-hash-index-v3 lists this value of this unsigned attribute (§5.5.2).</summary>
    public static bool Lists(ReadOnlyMemory<byte> hashIndex, CmsAttributeEntry attribute, ReadOnlyMemory<byte> value)
    {
        try
        {
            var r = new Asn1Reader(hashIndex.Span, Asn1Rules.Ber);
            Asn1Reader seq = r.ReadSequence();
            AlgorithmIdentifierOid(seq.ReadEncodedValue(), out string oid);
            if (!DigestNames.TryGetHashAlgorithmName(oid, out HashAlgorithmName alg))
            {
                return false;
            }

            seq.ReadEncodedValue(); // certificate hashes
            seq.ReadEncodedValue(); // revocation value hashes
            byte[] wanted = AdesDigest.Hash(alg, [.. AttributeType(attribute), .. value.Span]);
            Asn1Reader list = seq.ReadSequence();
            while (list.HasData)
            {
                if (list.ReadOctetString().SequenceEqual(wanted))
                {
                    return true;
                }
            }

            return false;
        }
        catch (Asn1ParseException)
        {
            return false;
        }
    }

    private static void Check(ref Asn1Reader seq, HashSet<string> present, string what, List<string> missing)
    {
        Asn1Reader list = seq.ReadSequence();
        int i = 0;
        while (list.HasData)
        {
            string h = Convert.ToHexString(list.ReadOctetString());
            if (!present.Contains(h))
            {
                missing.Add($"the {what} #{i} named by the index ({h[..Math.Min(16, h.Length)]}…) is not in the signature");
            }

            i++;
        }
    }

    private static void AlgorithmIdentifierOid(ReadOnlySpan<byte> encoded, out string oid)
    {
        var r = new Asn1Reader(encoded, Asn1Rules.Ber);
        Asn1Reader seq = r.ReadSequence();
        oid = seq.ReadObjectIdentifier();
    }
}
