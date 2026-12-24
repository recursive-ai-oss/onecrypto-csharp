using System.Security.Cryptography;
using RecursiveAI.OneCrypto.AdES.Validation;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Tsp;
using RecursiveAI.OneCrypto.Wire.Cms;

namespace RecursiveAI.OneCrypto.AdES.Asic;

/// <summary>
/// Before a container's evidence is raised or protected: are its files still what was signed (EN 319 162-1 §4.4.4.2, §A.4)? A higher level over a changed
/// file would only preserve a signature that does not hold. This compares digests; it does not verify signatures.
/// </summary>
internal static class AsicUnchanged
{
    /// <summary>What differs, or null. Only evidence of the named kinds is looked at, with the manifests that name it.</summary>
    internal static string? Problem(AsicContainer container, params AsicEvidenceKind[] kinds)
    {
        foreach (AsicEntry entry in container.Entries.Where(static e => AsicNames.IsManifest(e.Name)))
        {
            if (!AsicManifest.TryParse(entry.Content.Span, out AsicManifest? manifest, out _) || manifest is null)
            {
                return $"The manifest {entry.Name} cannot be read, so the files it covers cannot be checked.";
            }

            if (AsicNames.EvidenceKind(manifest.SignatureFile) is not { } named || !kinds.Contains(named))
            {
                continue;
            }

            foreach (AsicDataObjectReference r in manifest.DataObjects)
            {
                if (container.Find(r.Name) is not { IsDirectory: false } target || !AsicZip.TryDigest(r.DigestMethod, target.Content.Span, out byte[] actual)
                    || !CryptographicOperations.FixedTimeEquals(actual, r.Digest.Span))
                {
                    return $"{r.Name} is missing or is not what the manifest {entry.Name} digested.";
                }
            }
        }

        foreach ((AsicEntry file, AsicEvidenceKind kind) in container.EvidenceFiles)
        {
            if (!kinds.Contains(kind))
            {
                continue;
            }

            if (kind == AsicEvidenceKind.XadesSignatures)
            {
                foreach (SignatureValidationInput input in AsicXades.Read(container, file, null, null))
                {
                    if (input.FormatFindings.Any(static f => f.Fatal) || input.References.Any(static r => Differs(r)))
                    {
                        return $"A signature in {file.Name} cannot be read, or something it references is missing, cannot be checked or has changed.";
                    }
                }
            }
            else if (AsicVerifier.SignedBytesOf(container, file.Name) is { } signed && SignedData.TryParse(file.Content, out SignedData? cms, null, allowTrailingZeros: true)
                && cms is not null && !Digested(cms, kind, signed.Span))
            {
                return $"{file.Name} does not digest the data it covers in this container: a file has changed, or the digest cannot be checked.";
            }
        }

        return null;
    }

    // A ds:Manifest entry is the application's to judge (XML Signature §5.1): only one that was checked and differs counts.
    private static bool Differs(SignedDataReference r) => r.Kind == SignedDataReferenceKind.Manifest
        ? r.UnresolvedReason is null && !r.ComputedDigest.Span.SequenceEqual(r.DeclaredDigest.Span)
        : r.UnresolvedReason is not null || !r.ComputedDigest.Span.SequenceEqual(r.DeclaredDigest.Span);

    private static bool Digested(SignedData cms, AsicEvidenceKind kind, ReadOnlySpan<byte> signed)
    {
        // RFC 3161 §2.4.2: a token names what it stamps in the imprint; RFC 5652 §11.2: a signature in the message-digest attribute of each signer.
        if (kind == AsicEvidenceKind.TimeStampToken)
        {
            return TstInfo.TryParse(cms.EncapsulatedContent, out TstInfo? info) && info is not null
                && CmsDigest.TryHash(info.HashAlgorithm.Oid, signed, out byte[] imprint) && info.MessageImprint.Span.SequenceEqual(imprint);
        }

        foreach (SignerInfo signer in cms.Signers)
        {
            if (signer.FindSigned(CmsOids.MessageDigest) is not { Values.Count: 1 } attribute || !CmsDigest.TryHash(signer.DigestAlgorithm.Oid, signed, out byte[] digest))
            {
                return false;
            }

            try
            {
                var reader = new Asn1Reader(attribute.Values[0].Span, Asn1Rules.Ber);
                if (!reader.ReadOctetString().SequenceEqual(digest))
                {
                    return false;
                }
            }
            catch (Asn1ParseException)
            {
                return false;
            }
        }

        return true;
    }
}
