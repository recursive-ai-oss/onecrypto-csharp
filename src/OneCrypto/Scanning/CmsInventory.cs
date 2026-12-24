using System.Linq;
using RecursiveAI.OneCrypto.Wire.Cms;
using RecursiveAI.OneCrypto.Tsp;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Scanning;

/// <summary>Inventories CMS messages (RFC 5652): signatures with their signer certificates and time-stamps, and encrypted messages with every recipient's key-protection algorithm. Nothing is decrypted or verified.</summary>
public static class CmsInventory
{
    private const string Pkcs1Rsa = "1.2.840.113549.1.1.1";
    private const int MaxCountersignatureDepth = 8;

    /// <summary>
    /// Reads a DER or BER CMS <c>ContentInfo</c> and adds what it holds. Returns false when the data is not a ContentInfo this method reads;
    /// a ContentInfo of a type it does not inventory is reported as an issue and still returns true.
    /// </summary>
    /// <param name="ctx">The scan context.</param>
    /// <param name="data">The encoded ContentInfo; trailing zero octets are tolerated.</param>
    /// <param name="where">Where it was found.</param>
    /// <param name="signatureFormat">The format name recorded on signature assets (<c>cms-signed-data</c>, <c>pdf-signature</c>, ...).</param>
    /// <param name="context">The use the signed or encrypted data is put to.</param>
    public static bool Inspect(ScanContext ctx, ReadOnlyMemory<byte> data, ScanLocation where, string signatureFormat = "cms-signed-data", UseContext context = UseContext.General)
    {
        if (!ContentInfo.TryParse(data, out ContentInfo? ci, null, allowTrailingZeros: true) || ci is null)
        {
            return false;
        }

        switch (ci.ContentType)
        {
            case CmsOids.SignedData:
                return Signed(ctx, ci, where, signatureFormat, context);
            case CmsOids.EnvelopedData:
                {
                    if (!EnvelopedData.TryParse(ci.Encoded, out EnvelopedData? e) || e is null)
                    {
                        ctx.Issue(where, ScanIssueKind.Malformed, "EnvelopedData that cannot be read.");
                        return true;
                    }

                    Enveloped(ctx, where, "cms-enveloped-data", e.RecipientInfos, e.ContentEncryptionAlgorithm);
                    return true;
                }

            case CmsOids.AuthEnvelopedData:
                {
                    if (!AuthEnvelopedData.TryParse(ci.Encoded, out AuthEnvelopedData? e) || e is null)
                    {
                        ctx.Issue(where, ScanIssueKind.Malformed, "AuthEnvelopedData that cannot be read.");
                        return true;
                    }

                    Enveloped(ctx, where, "cms-auth-enveloped-data", e.RecipientInfos, e.ContentEncryptionAlgorithm);
                    return true;
                }

            case CmsOids.EncryptedData:
                {
                    if (EncryptedData.TryParse(ci.Encoded, out EncryptedData? e) && e is not null)
                    {
                        var asset = new CryptoAsset(string.Empty, AssetKind.EncryptedData, "cms-encrypted-data", "password- or key-encrypted data", where) { Context = UseContext.Encryption };
                        asset.Algorithms.Add(AlgorithmCatalog.Cipher(ctx, e.ContentEncryptionAlgorithm));
                        ctx.Add(asset);
                    }

                    return true;
                }

            case CmsOids.Data or CmsOids.DigestedData or CmsOids.CompressedData or CmsOids.AuthenticatedData:
                // Carries no public-key algorithm of its own; its inner content is not unpacked.
                return true;
            default:
                ctx.Issue(where, ScanIssueKind.Unrecognised, "CMS content type " + ci.ContentType + " is not inventoried.");
                return true;
        }
    }

    private static bool Signed(ScanContext ctx, ContentInfo ci, ScanLocation where, string format, UseContext context)
    {
        if (!SignedData.TryParse(ci.Encoded, out SignedData? sd) || sd is null)
        {
            ctx.Issue(where, ScanIssueKind.Malformed, "SignedData that cannot be read.");
            return true;
        }

        var certIds = new List<(Certificate Cert, string Id)>();
        int index = 0;
        foreach (Certificate c in SafeCertificates(sd))
        {
            CryptoAsset ca = AssetBuilder.Certificate(ctx, c, where.Child("certificates[" + index++ + "]"));
            certIds.Add((c, ctx.Add(ca)));
        }

        // A SEQUENCE in the certificate set is an X.509 certificate (RFC 5652 §10.2.2): one that cannot be read is missing from the list above.
        int unread = sd.CertificateElements.Count(static e => !e.IsEmpty && e.Span[0] == 0x30) - index;
        if (unread > 0)
        {
            ctx.Issue(where, ScanIssueKind.Malformed, $"{unread} certificate(s) in the message cannot be read and are not listed.");
        }

        bool timestamp = sd.EncapsulatedContentType == CmsOids.TstInfo;
        int n = 0;
        foreach (SignerInfo si in sd.Signers)
        {
            n++;
            (Certificate Cert, string Id) signer = certIds.FirstOrDefault(x => si.Identifier.Matches(x.Cert));
            string name = signer.Cert is not null ? SubjectOrDefault(signer.Cert) : "signer " + n;
            var asset = new CryptoAsset(string.Empty, timestamp ? AssetKind.Timestamp : AssetKind.Signature, timestamp ? "rfc3161-timestamp-token" : format, name, where)
            {
                Context = timestamp ? UseContext.Signing : context,
            };
            if (signer.Cert is not null)
            {
                asset.NotBefore = signer.Cert.NotBefore;
                asset.NotAfter = signer.Cert.NotAfter;
            }

            AddSignerAlgorithms(ctx, asset, si, signer.Cert);
            AlgorithmUse digest = ctx.Algorithm(AlgorithmCatalog.HashName(si.DigestAlgorithm.Oid), AlgorithmRole.Hash, si.DigestAlgorithm.Oid);
            if (!asset.Algorithms.Any(x => x.Role == AlgorithmRole.Hash && x.Key == digest.Key))
            {
                asset.Algorithms.Add(digest);
            }

            if (signer.Id is not null)
            {
                asset.DependsOn.Add(signer.Id);
            }

            if (timestamp)
            {
                try
                {
                    TstInfo info = TstInfo.FromSignedData(sd);
                    asset.With("genTime", info.GenTime.UtcDateTime.ToString("O", System.Globalization.CultureInfo.InvariantCulture));
                    asset.With("imprintHash", AlgorithmCatalog.HashName(info.HashAlgorithm.Oid));
                }
                catch (FormatException)
                {
                    asset.With("tstInfo", "unreadable");
                }
            }

            if (si.FindSigned(CmsOids.SigningTime) is not null)
            {
                asset.With("signedAttributes", "present");
            }

            ctx.Add(asset);

            Countersignatures(ctx, si, certIds, where.Child("countersignature"), format, context, asset.Name, 1);

            // RFC 5126 / RFC 3161 Annex A: a signature time-stamp is a ContentInfo in the unsigned attributes.
            CmsAttributeEntry? ts = si.FindUnsigned(CmsOids.SignatureTimeStampToken);
            if (ts is not null)
            {
                foreach (ReadOnlyMemory<byte> v in ts.Values)
                {
                    Inspect(ctx, v, where.Child("signature-time-stamp"), "cms-signed-data", context);
                }
            }
        }

        if (sd.Signers.Count == 0 && certIds.Count == 0)
        {
            ctx.Issue(where, ScanIssueKind.Unrecognised, "SignedData with no signers and no certificates.");
        }

        return true;
    }

    // RFC 5652 §11.4: a countersignature is a SignerInfo in the unsigned attributes, with algorithms of its own, and can be countersigned in turn.
    private static void Countersignatures(ScanContext ctx, SignerInfo countered, List<(Certificate Cert, string Id)> certIds, ScanLocation where, string format, UseContext context, string over, int depth)
    {
        int claimed = countered.UnsignedAttributes?.Where(static a => a.Oid == CmsOids.Countersignature).Sum(static a => a.Values.Count) ?? 0;
        if (claimed == 0)
        {
            return;
        }

        if (depth > MaxCountersignatureDepth)
        {
            ctx.Issue(where, ScanIssueKind.Unrecognised, "Countersignatures nested deeper than " + MaxCountersignatureDepth + " are not listed.");
            return;
        }

        if (claimed > countered.Countersignatures.Count)
        {
            ctx.Issue(where, ScanIssueKind.Malformed, $"{claimed - countered.Countersignatures.Count} countersignature(s) cannot be read and are not listed.");
        }

        foreach (SignerInfo si in countered.Countersignatures)
        {
            (Certificate Cert, string Id) signer = certIds.FirstOrDefault(x => si.Identifier.Matches(x.Cert));
            string name = signer.Cert is not null ? SubjectOrDefault(signer.Cert) : "countersigner";
            var asset = new CryptoAsset(string.Empty, AssetKind.Signature, format, name, where) { Context = context };
            if (signer.Cert is not null)
            {
                asset.NotBefore = signer.Cert.NotBefore;
                asset.NotAfter = signer.Cert.NotAfter;
                asset.DependsOn.Add(signer.Id);
            }

            AddSignerAlgorithms(ctx, asset, si, signer.Cert);
            AlgorithmUse digest = ctx.Algorithm(AlgorithmCatalog.HashName(si.DigestAlgorithm.Oid), AlgorithmRole.Hash, si.DigestAlgorithm.Oid);
            if (!asset.Algorithms.Any(x => x.Role == AlgorithmRole.Hash && x.Key == digest.Key))
            {
                asset.Algorithms.Add(digest);
            }

            asset.With("countersigns", over);
            ctx.Add(asset);
            Countersignatures(ctx, si, certIds, where.Child("countersignature"), format, context, name, depth + 1);
        }
    }

    private static IReadOnlyList<Certificate> SafeCertificates(SignedData sd)
    {
        try
        {
            return sd.Certificates;
        }
        catch (FormatException)
        {
            return [];
        }
    }

    private static string SubjectOrDefault(Certificate c)
    {
        try
        {
            return c.Subject.ToString();
        }
        catch (FormatException)
        {
            return "signer";
        }
    }

    private static void AddSignerAlgorithms(ScanContext ctx, CryptoAsset asset, SignerInfo si, Certificate? cert)
    {
        // RFC 5652 §10.2.2: some signers name the key algorithm (rsaEncryption, id-ecPublicKey) rather than a combined scheme; the digest then comes from digestAlgorithm.
        string oid = si.SignatureAlgorithm.Oid;
        if (oid == Pkcs1Rsa)
        {
            asset.Algorithms.Add(ctx.Algorithm("RSA", AlgorithmRole.Signature, oid, cert?.PublicKey.KeySizeBits is int b and > 0 ? b : null));
            return;
        }

        int? bits = cert is not null && cert.PublicKey.KeySizeBits > 0 ? cert.PublicKey.KeySizeBits : null;
        string? curve = cert?.PublicKey.CurveOid is string c ? AlgorithmNames.Describe(c) : null;
        (string key, string? hash) = AlgorithmCatalog.SplitSignature(si.SignatureAlgorithm);
        asset.Algorithms.Add(ctx.Algorithm(key, AlgorithmRole.Signature, oid, key.StartsWith("RSA", StringComparison.Ordinal) || key.StartsWith("EC", StringComparison.Ordinal) ? bits : null, key.StartsWith("EC", StringComparison.Ordinal) ? curve : null));
        if (hash is not null)
        {
            asset.Algorithms.Add(ctx.Algorithm(hash, AlgorithmRole.Hash));
        }
    }

    /// <summary>The recipient algorithms of an enveloped message, as <see cref="AlgorithmUse"/> entries (RFC 5652 §6.2; RFC 9629 for KEMRecipientInfo).</summary>
    public static IEnumerable<AlgorithmUse> RecipientAlgorithms(ScanContext ctx, IReadOnlyList<RecipientInfo> recipients)
    {
        foreach (RecipientInfo ri in recipients)
        {
            switch (ri)
            {
                case KeyTransRecipientInfo kt:
                    // rsaEncryption (PKCS #1 v1.5) or RSAES-OAEP: the key size lives in the recipient's certificate, which the message does not carry.
                    yield return ctx.Algorithm(kt.KeyEncryptionAlgorithm.Oid == KnownOids.RsaOaep ? "RSAES-OAEP" : "RSA", AlgorithmRole.PublicKeyEncryption, kt.KeyEncryptionAlgorithm.Oid);
                    break;
                case KeyAgreeRecipientInfo ka:
                    yield return ka.OriginatorKey is PublicKeyInfo ok
                        ? AlgorithmCatalog.PublicKey(ctx, ok, AlgorithmRole.KeyEstablishment)
                        : ctx.Algorithm("ECDH", AlgorithmRole.KeyEstablishment, ka.KeyEncryptionAlgorithm.Oid);
                    break;
                case KemRecipientInfo kem:
                    yield return ctx.Algorithm(AlgorithmNames.Describe(kem.Kem.Oid) is { } nm && nm != kem.Kem.Oid ? nm : "KEM " + kem.Kem.Oid, AlgorithmRole.KeyEstablishment, kem.Kem.Oid);
                    break;
                case PasswordRecipientInfo pw:
                    yield return ctx.Algorithm("PBKDF2", AlgorithmRole.KeyDerivation, pw.KeyDerivationAlgorithm?.Oid);
                    yield return AlgorithmCatalog.Cipher(ctx, pw.KeyEncryptionAlgorithm, AlgorithmRole.KeyWrap);
                    break;
                case KekRecipientInfo kek:
                    yield return AlgorithmCatalog.Cipher(ctx, kek.KeyEncryptionAlgorithm, AlgorithmRole.KeyWrap);
                    break;
                default:
                    yield return ctx.Algorithm("recipient type " + ri.GetType().Name, AlgorithmRole.KeyEstablishment, null);
                    break;
            }
        }
    }

    private static void Enveloped(ScanContext ctx, ScanLocation where, string format, IReadOnlyList<RecipientInfo> recipients, AlgorithmIdentifier content)
    {
        var asset = new CryptoAsset(string.Empty, AssetKind.EncryptedData, format, recipients.Count + " recipient(s)", where) { Context = UseContext.Encryption };
        foreach (AlgorithmUse u in RecipientAlgorithms(ctx, recipients))
        {
            asset.Algorithms.Add(u);
        }

        asset.Algorithms.Add(AlgorithmCatalog.Cipher(ctx, content));
        asset.With("recipients", recipients.Count.ToString(System.Globalization.CultureInfo.InvariantCulture));
        ctx.Add(asset);
    }
}
