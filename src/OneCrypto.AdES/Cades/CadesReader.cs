using System.Security.Cryptography;
using RecursiveAI.OneCrypto.AdES.Validation;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Tsp;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.Wire.Cms;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.Cades;

/// <summary>
/// Reads CAdES signatures: which baseline level each signer reaches, and the format-neutral view (<see cref="SignatureValidationInput"/>) the validation process works on.
/// Nothing here fetches or throws on hostile input; a part that cannot be read is left out of the view and reported as a finding.
/// </summary>
public static class CadesReader
{
    // content-type, message-digest and signing-time (RFC 5652 §11.1–§11.3), ESS signing-certificate and -v2 (RFC 2634 §5.4, RFC 5035 §3), signature-policy-identifier,
    // content-hints and mime-type (EN 319 122-1 §5.2: cardinality 0 or 1).
    private static readonly HashSet<string> SingleInstance = new(StringComparer.Ordinal)
    {
        CmsOids.ContentType, CmsOids.MessageDigest, CmsOids.SigningTime, CmsOids.SigningCertificateV2, CmsOids.SigningCertificate, CadesOids.SignaturePolicyId, CadesOids.ContentHints, CadesOids.MimeType,
    };

    /// <summary>The baseline level a signer reaches by structure (EN 319 122-1 §6.3, table 1). It says what is present, not whether it validates.</summary>
    /// <param name="cms">The message.</param>
    /// <param name="signer">One of its signers.</param>
    public static CadesLevel LevelOf(SignedData cms, SignerInfo signer)
    {
        ArgumentNullException.ThrowIfNull(cms);
        ArgumentNullException.ThrowIfNull(signer);
        if (signer.SignedAttributes is null || signer.FindSigned(CmsOids.ContentType) is null || signer.FindSigned(CmsOids.MessageDigest) is null
            || signer.FindSigned(CmsOids.SigningTime) is null
            || (signer.FindSigned(CmsOids.SigningCertificateV2) is null && signer.FindSigned(CmsOids.SigningCertificate) is null))
        {
            return CadesLevel.None;
        }

        if (signer.FindUnsigned(CmsOids.SignatureTimeStampToken) is null)
        {
            return CadesLevel.Basic;
        }

        bool revocation = cms.RevocationElements.Count > 0 || signer.FindUnsigned(CadesOids.RevocationValues) is not null;
        bool certificates = cms.Certificates.Count > 1 || signer.FindUnsigned(CadesOids.CertificateValues) is not null;
        if (!revocation || !certificates)
        {
            return CadesLevel.Timestamped;
        }

        return signer.FindUnsigned(CadesOids.ArchiveTimeStampV3) is not null ? CadesLevel.LongTermArchive : CadesLevel.LongTerm;
    }

    /// <summary>The level name as the standard writes it, for example <c>CAdES-B-LT</c>.</summary>
    /// <param name="level">The level.</param>
    public static string Name(CadesLevel level) => level switch
    {
        CadesLevel.Basic => "CAdES-B-B",
        CadesLevel.Timestamped => "CAdES-B-T",
        CadesLevel.LongTerm => "CAdES-B-LT",
        CadesLevel.LongTermArchive => "CAdES-B-LTA",
        _ => "CAdES (no baseline level)",
    };

    /// <summary>
    /// Fills one <see cref="SignatureValidationInput"/> per signer. The content is hashed as received: the encapsulated content, or <paramref name="detachedContent"/>.
    /// A detached signature without its content gets a reference with <see cref="SignedDataReference.UnresolvedReason"/> set, never a guessed digest.
    /// </summary>
    /// <param name="cms">The message.</param>
    /// <param name="detachedContent">The signed data of a detached signature. The default value means none; an empty array is an empty file.</param>
    public static IReadOnlyList<SignatureValidationInput> ToValidationInputs(SignedData cms, ReadOnlyMemory<byte> detachedContent = default) =>
        ToValidationInputs(cms, new DetachedContent(detachedContent, null));

    internal static IReadOnlyList<SignatureValidationInput> ToValidationInputs(SignedData cms, DetachedContent detachedContent)
    {
        ArgumentNullException.ThrowIfNull(cms);
        var list = new List<SignatureValidationInput>();
        for (int i = 0; i < cms.Signers.Count; i++)
        {
            list.Add(BuildInput(cms, cms.Signers[i], detachedContent, "signer-" + i.ToString(System.Globalization.CultureInfo.InvariantCulture), parentSignature: null, depth: 0));
        }

        return list;
    }

    private static SignatureValidationInput BuildInput(SignedData cms, SignerInfo si, DetachedContent detached, string id, ReadOnlyMemory<byte>? parentSignature, int depth)
    {
        var findings = new List<FormatFinding>();
        bool counter = parentSignature is not null;
        // What the caller supplies is what gets checked; content the message carries as well has to be the same (RFC 5652 §5.2).
        bool supplied = !counter && detached.Supplied;
        ReadOnlyMemory<byte> content = counter ? parentSignature!.Value : supplied ? detached.Bytes : cms.EncapsulatedContent;
        bool haveContent = counter || supplied || cms.HasEncapsulatedContent;
        if (supplied && cms.HasEncapsulatedContent && !detached.Matches(cms.EncapsulatedContent))
        {
            findings.Add(new FormatFinding("content", DetachedContent.Differs, "RFC 5652 §5.2"));
        }

        HashAlgorithmName hash = DigestNames.TryGetHashAlgorithmName(si.DigestAlgorithm.Oid, out HashAlgorithmName h) ? h : default;

        // The issuer name of the signer identifier is received data: a name that cannot be read is a finding, never an exception (RFC 5652 §5.3, issuerAndSerialNumber).
        DistinguishedName? signerIssuer = null;
        if (!si.Identifier.Issuer.IsEmpty && !DistinguishedName.TryParse(si.Identifier.Issuer, out signerIssuer))
        {
            findings.Add(new FormatFinding("signer-identifier", "The issuer name in the signer identifier cannot be read.", "RFC 5652 §5.3"));
        }

        // These signed attributes occur once: a second instance would let a verifier and a reader pick different values for the same signature.
        foreach (IGrouping<string, CmsAttributeEntry> g in (si.SignedAttributes ?? []).GroupBy(static a => a.Oid).Where(static g => g.Count() > 1))
        {
            if (SingleInstance.Contains(g.Key))
            {
                findings.Add(new FormatFinding("cms.duplicate-attribute", "The signed attribute " + g.Key + " appears " + g.Count() + " times; it occurs once.", g.Key is CmsOids.SigningCertificateV2 or CmsOids.SigningCertificate ? "RFC 5035 §3" : "RFC 5652 §11"));
            }
        }

        // EN 319 122-1 §6.3: a CAdES signature signs its attributes, the content type (RFC 5652 §5.3) and the signing certificate among them.
        // Without them the value would cover whatever octets are offered as content.
        if (!counter && si.SignedAttributes is null)
        {
            findings.Add(new FormatFinding("signed-attributes", "A CAdES signature has signed attributes; this signer has none.", "ETSI EN 319 122-1 §6.3; RFC 5652 §5.3"));
        }
        else if (!counter && si.FindSigned(CmsOids.ContentType) is not { Values.Count: 1 })
        {
            findings.Add(new FormatFinding("content-type", "A signature with signed attributes needs exactly one content-type attribute.", "RFC 5652 §11.1"));
        }
        else if (counter && si.FindSigned(CmsOids.ContentType) is not null)
        {
            findings.Add(new FormatFinding("content-type", "A countersignature must not have a content-type attribute.", "RFC 5652 §11.4"));
        }
        else if (counter && si.SignedAttributes is null && SignedAttributeSet.Matches(content.Span))
        {
            findings.Add(new FormatFinding("signed-attributes", "The countersigned value is itself a set of signed attributes, so a countersignature without attributes over it cannot be taken as one over a signature value.", "RFC 5652 §5.4, §11.4"));
        }

        byte[] declared = [];
        if (si.FindSigned(CmsOids.MessageDigest) is { Values.Count: 1 } md)
        {
            try
            {
                var r = new Asn1Reader(md.Values[0].Span, Asn1Rules.Ber);
                declared = r.ReadOctetString().ToArray();
            }
            catch (Asn1ParseException)
            {
                findings.Add(new FormatFinding("message-digest", "The message-digest attribute is not an OCTET STRING.", "RFC 5652 §11.2"));
            }
        }
        else if (si.SignedAttributes is not null)
        {
            findings.Add(new FormatFinding("message-digest", "A signature with signed attributes needs exactly one message-digest attribute.", "RFC 5652 §11.2"));
        }

        string? unresolved = null;
        byte[] computed = [];
        if (hash.Name is null)
        {
            unresolved = "The digest algorithm " + si.DigestAlgorithm.Name + " is not available on this platform.";
        }
        else if (!haveContent)
        {
            unresolved = "The signature is detached and its content was not supplied.";
        }
        else if (!counter && detached.Digests is not null)
        {
            // The content was streamed past a hash: only the digests exist (RFC 5652 §5.4 needs the content itself for a signer without signed attributes).
            if (detached.Hash(hash) is { } streamed && si.SignedAttributes is not null)
            {
                computed = streamed;
            }
            else
            {
                unresolved = si.SignedAttributes is null ? "A signer without signed attributes signs the content itself, which a stream does not give back." : "The content was not hashed with " + hash.Name + ".";
            }
        }
        else
        {
            computed = AdesDigest.Hash(hash, content.Span);
        }

        if (si.SignedAttributes is not null && si.FindSigned(CmsOids.ContentType) is { Values.Count: 1 } ct && !counter)
        {
            try
            {
                var r = new Asn1Reader(ct.Values[0].Span, Asn1Rules.Ber);
                if (r.ReadObjectIdentifier() != cms.EncapsulatedContentType)
                {
                    findings.Add(new FormatFinding("content-type", "The content-type attribute differs from the encapsulated content type.", "RFC 5652 §11.1"));
                }
            }
            catch (Asn1ParseException)
            {
                findings.Add(new FormatFinding("content-type", "The content-type attribute is not an object identifier.", "RFC 5652 §11.1"));
            }
        }

        var references = new List<SignedDataReference>
        {
            new()
            {
                Name = counter ? "signature-value" : "signed-data",
                Kind = SignedDataReferenceKind.SignedContent,
                DigestAlgorithm = hash,
                DeclaredDigest = si.SignedAttributes is null ? computed : declared,
                ComputedDigest = computed,
                UnresolvedReason = unresolved,
            },
        };

        // RFC 5652 §5.4: what the signature covers is the DER SET of the signed attributes, or the content when there are none.
        byte[]? signedAttributes = si.SignedAttributesToVerify();
        ReadOnlyMemory<byte> signedBytes = signedAttributes ?? content;

        var candidates = new List<Certificate>(cms.Certificates);
        CadesAttributes.ReadCertificateValues(si, candidates);
        var crls = new List<CertificateRevocationList>();
        var ocsp = new List<OcspBasicResponse>();
        CadesAttributes.ReadRevocation(cms, si, crls, ocsp);

        var stamps = new List<TimeStampEvidence>();
        if (!counter)
        {
            AddTimeStamps(cms, si, detached, stamps, candidates, findings);
        }

        NoteUnchecked(si, counter, findings);

        var attributes = new List<SignatureProperty>();
        foreach (CmsAttributeEntry a in si.SignedAttributes ?? [])
        {
            attributes.Add(new SignatureProperty(a.Oid, true, a.Encoded));
        }

        foreach (CmsAttributeEntry a in si.UnsignedAttributes ?? [])
        {
            attributes.Add(new SignatureProperty(a.Oid, false, a.Encoded));
        }

        CadesLevel level = counter ? CadesLevel.None : LevelOf(cms, si);
        var counters = new List<SignatureValidationInput>();
        // One level past what the validator checks, so that it can say there is more.
        if (depth <= SignatureValidator.MaxCounterSignatureDepth)
        {
            int claimed = si.UnsignedAttributes?.Where(static a => a.Oid == CmsOids.Countersignature).Sum(static a => a.Values.Count) ?? 0;
            for (int c = 0; c < claimed; c++)
            {
                string counterId = id + ".counter-" + c.ToString(System.Globalization.CultureInfo.InvariantCulture);
                counters.Add(c < si.Countersignatures.Count
                    ? BuildInput(cms, si.Countersignatures[c], default, counterId, si.Signature, depth + 1)
                    : UnreadableCountersignature(counterId));
            }
        }

        return new SignatureValidationInput
        {
            Format = SignatureFormat.CAdES,
            Id = id,
            ClaimedLevel = counter ? null : Name(level),
            References = references,
            Signature = new SignatureCrypto { SignedBytes = signedBytes, Algorithm = SignedData.EffectiveSignatureAlgorithm(si), Value = si.Signature },
            Signer = new SignerIdentifier
            {
                Issuer = signerIssuer,
                SerialNumber = si.Identifier.SerialNumber,
                SubjectKeyIdentifier = si.Identifier.SubjectKeyIdentifier,
            },
            CandidateCertificates = candidates,
            SigningCertificate = ReadSigningCertificate(si),
            ClaimedSigningTime = ReadSigningTime(si),
            SignaturePolicy = ReadPolicy(si),
            Attributes = attributes,
            TimeStamps = stamps,
            ValidationData = new ValidationMaterial
            {
                Certificates = candidates,
                Revocation = crls.Count == 0 && ocsp.Count == 0 ? null : new RevocationData { Crls = crls, OcspResponses = ocsp },
            },
            CounterSignatures = counters,
            FormatFindings = findings,
        };
    }

    // The unsigned attributes that are read and evaluated. Any other, older archive time-stamps among them (RFC 5126 §6.4), is named in the result as not checked,
    // as are the time-stamps of a countersignature.
    private static void NoteUnchecked(SignerInfo si, bool counter, List<FormatFinding> findings)
    {
        foreach (string oid in (si.UnsignedAttributes ?? []).Select(static a => a.Oid).Distinct())
        {
            bool read = oid is CmsOids.Countersignature or CadesOids.CertificateValues or CadesOids.RevocationValues
                || (!counter && oid is CmsOids.SignatureTimeStampToken or CadesOids.ArchiveTimeStampV3);
            if (!read)
            {
                string what = oid switch
                {
                    "1.2.840.113549.1.9.16.2.27" or "1.2.840.113549.1.9.16.2.48" => "an older form of archive time-stamp",
                    CmsOids.SignatureTimeStampToken or CadesOids.ArchiveTimeStampV3 => "a time-stamp on a countersignature",
                    _ => "an unsigned attribute",
                };
                findings.Add(new FormatFinding("not-checked", $"The signature carries {what} ({oid}) that was not checked.", "ETSI EN 319 122-1 §5", Fatal: false));
            }
        }
    }

    // Stands for a countersignature that cannot be read, so that the report lists it as not passed.
    private static SignatureValidationInput UnreadableCountersignature(string id) => new()
    {
        Format = SignatureFormat.CAdES,
        Id = id,
        References = [],
        Signature = new SignatureCrypto { SignedBytes = default, Algorithm = AlgorithmIdentifier.Create(KnownOids.Sha256), Value = default },
        FormatFindings = [new FormatFinding("countersignature", "A countersignature cannot be read, so it was not checked.", "RFC 5652 §11.4")],
    };

    private static void AddTimeStamps(SignedData cms, SignerInfo si, DetachedContent detached, List<TimeStampEvidence> stamps, List<Certificate> candidates, List<FormatFinding> findings)
    {
        int n = 0;
        // An attribute type may occur more than once in the SET (several archive time-stamps), so every instance is read, not the first.
        var found = new List<(CmsAttributeEntry Attr, TimeStampKind Kind)>();
        foreach (CmsAttributeEntry a in si.SignedAttributes ?? [])
        {
            if (a.Oid == CadesOids.ContentTimeStamp)
            {
                found.Add((a, TimeStampKind.Content));
            }
        }

        foreach (CmsAttributeEntry a in si.UnsignedAttributes ?? [])
        {
            if (a.Oid == CmsOids.SignatureTimeStampToken)
            {
                found.Add((a, TimeStampKind.Signature));
            }
            else if (a.Oid == CadesOids.ArchiveTimeStampV3)
            {
                found.Add((a, TimeStampKind.Archive));
            }
        }

        var unsigned = new List<(CmsAttributeEntry Attr, ReadOnlyMemory<byte> Value, TimeStampEvidence Stamp)>();
        var archives = new List<(TimeStampEvidence Stamp, ReadOnlyMemory<byte> Index)>();
        foreach ((CmsAttributeEntry attr, TimeStampKind kind) in found)
        {
            foreach (ReadOnlyMemory<byte> value in attr.Values)
            {
                string name = kind switch
                {
                    TimeStampKind.Content => "content-time-stamp",
                    TimeStampKind.Signature => "signature-time-stamp",
                    _ => "archive-time-stamp-v3",
                } + "-" + (n++).ToString(System.Globalization.CultureInfo.InvariantCulture);
                if (!SignedData.TryParse(value, out SignedData? token, null, allowTrailingZeros: true) || token is null)
                {
                    findings.Add(new FormatFinding(name, "The time-stamp token cannot be read.", "RFC 3161 §2.4.2", Fatal: kind != TimeStampKind.Content));
                    continue;
                }

                candidates.AddRange(token.Certificates.Where(c => !candidates.Contains(c)));
                switch (kind)
                {
                    case TimeStampKind.Signature:
                        stamps.Add(new TimeStampEvidence
                        {
                            Name = name,
                            Kind = kind,
                            Token = value,
                            ComputeImprint = alg => AdesDigest.Hash(alg, si.Signature.Span),
                            CoversSignature = true,
                        });
                        break;
                    case TimeStampKind.Content:
                        stamps.Add(new TimeStampEvidence
                        {
                            Name = name,
                            Kind = kind,
                            Token = value,
                            ComputeImprint = alg => detached.HashOf(cms, alg) ?? [],
                        });
                        break;
                    default:
                        if (AddArchive(cms, si, detached, token, name, value, stamps, findings) is { } index)
                        {
                            archives.Add((stamps[^1], index));
                        }

                        break;
                }

                if (kind != TimeStampKind.Content && stamps.Count > 0 && stamps[^1].Name == name)
                {
                    unsigned.Add((attr, value, stamps[^1]));
                }
            }
        }

        OrderByCoverage(stamps, unsigned, archives);
    }

    // EN 319 122-1 §5.5.2: an archive time-stamp covers the unsigned attribute values its ats-hash-index-v3 lists, and no others; the signed attributes
    // (content time-stamps) always. The attributes are a SET, so their order says nothing: each time-stamp is placed after those it covers.
    private static void OrderByCoverage(List<TimeStampEvidence> stamps, List<(CmsAttributeEntry Attr, ReadOnlyMemory<byte> Value, TimeStampEvidence Stamp)> unsigned,
        List<(TimeStampEvidence Stamp, ReadOnlyMemory<byte> Index)> archives)
    {
        if (archives.Count == 0)
        {
            return;
        }

        foreach ((TimeStampEvidence archive, ReadOnlyMemory<byte> index) in archives)
        {
            var covered = new HashSet<TimeStampEvidence>(stamps.Where(static s => s.Kind == TimeStampKind.Content));
            covered.UnionWith(unsigned.Where(u => u.Stamp != archive && CadesArchive.Lists(index, u.Attr, u.Value)).Select(static u => u.Stamp));
            archive.CoveredTimeStamps = covered;
        }

        // What a time-stamp covers existed before it, so this terminates; anything left over (which no real hashes can produce) keeps its place at the end.
        var waiting = new List<TimeStampEvidence>(stamps);
        var placed = new HashSet<TimeStampEvidence>();
        stamps.Clear();
        while (waiting.Count > 0)
        {
            int next = waiting.FindIndex(s => s.CoveredTimeStamps?.IsSubsetOf(placed) != false);
            TimeStampEvidence s = waiting[Math.Max(next, 0)];
            waiting.RemoveAt(Math.Max(next, 0));
            placed.Add(s);
            stamps.Add(s);
        }
    }

    // Adds the archive time-stamp and returns its ats-hash-index-v3, or null when there is none to add.
    private static ReadOnlyMemory<byte>? AddArchive(SignedData cms, SignerInfo si, DetachedContent detached, SignedData token, string name, ReadOnlyMemory<byte> value,
        List<TimeStampEvidence> stamps, List<FormatFinding> findings)
    {
        // EN 319 122-1 §5.5.2: the time-stamp token's own signer carries the ats-hash-index-v3 that went into the imprint.
        CmsAttributeEntry? index = token.Signers.Count == 1 ? token.Signers[0].FindUnsigned(CadesOids.AtsHashIndexV3) : null;
        if (index is not { Values.Count: 1 })
        {
            findings.Add(new FormatFinding(name, "The archive time-stamp has no single ats-hash-index-v3 attribute.", "ETSI EN 319 122-1 §5.5.2"));
            return null;
        }

        ReadOnlyMemory<byte> hashIndex = index.Values[0];
        List<string> missing = CadesArchive.MissingReferences(cms, si, hashIndex, out _);
        foreach (string m in missing)
        {
            findings.Add(new FormatFinding("ats-hash-index-v3", m, "ETSI EN 319 122-1 §5.5.2"));
        }

        stamps.Add(new TimeStampEvidence
        {
            Name = name,
            Kind = TimeStampKind.Archive,
            Token = value,
            CoversSignature = true,
            CoversValidationData = true,
            CoversPreviousTimeStamps = true,
            ComputeImprint = alg =>
            {
                // The index fixes its own hash algorithm; an imprint of another algorithm cannot be built from it (§5.5.2).
                if (missing.Count > 0 || !DigestNames.TryGetOid(alg, out string? oid) || oid is null || !IndexUses(hashIndex.Span, oid))
                {
                    return [];
                }

                byte[] contentHash;
                try
                {
                    contentHash = CadesArchive.ContentHash(cms, si, alg, detached);
                }
                catch (CadesException)
                {
                    return [];
                }

                return CadesArchive.Imprint(cms, si, alg, contentHash, hashIndex.ToArray());
            },
        });
        return hashIndex;
    }

    private static bool IndexUses(ReadOnlySpan<byte> hashIndex, string oid)
    {
        try
        {
            var r = new Asn1Reader(hashIndex, Asn1Rules.Ber);
            Asn1Reader seq = r.ReadSequence();
            Asn1Reader alg = seq.ReadSequence();
            return alg.ReadObjectIdentifier() == oid;
        }
        catch (Asn1ParseException)
        {
            return false;
        }
    }

    private static DateTimeOffset? ReadSigningTime(SignerInfo si)
    {
        if (si.FindSigned(CmsOids.SigningTime) is not { Values.Count: 1 } t)
        {
            return null;
        }

        try
        {
            var r = new Asn1Reader(t.Values[0].Span, Asn1Rules.Ber);
            return r.ReadTime();
        }
        catch (Asn1ParseException)
        {
            return null;
        }
    }

    /// <summary>RFC 5035 §4 ESSCertIDv2 and RFC 2634 §5.4 ESSCertID: the first certificate named by the attribute.</summary>
    private static SigningCertificateReference? ReadSigningCertificate(SignerInfo si)
    {
        CmsAttributeEntry? v2 = si.FindSigned(CmsOids.SigningCertificateV2);
        CmsAttributeEntry? a = v2 ?? si.FindSigned(CmsOids.SigningCertificate);
        if (a is not { Values.Count: 1 })
        {
            return null;
        }

        try
        {
            var top = new Asn1Reader(a.Values[0].Span, Asn1Rules.Ber);
            Asn1Reader sc = top.ReadSequence();
            Asn1Reader certs = sc.ReadSequence();
            Asn1Reader id = certs.ReadSequence();
            string hashOid = v2 is not null ? KnownOids.Sha256 : KnownOids.Sha1;
            if (v2 is not null && id.HasData && id.PeekTag() == Asn1Tag.Sequence)
            {
                Asn1Reader alg = id.ReadSequence();
                hashOid = alg.ReadObjectIdentifier();
            }

            byte[] certHash = id.ReadOctetString().ToArray();
            DistinguishedName? issuer = null;
            ReadOnlyMemory<byte> serial = default;
            if (id.HasData)
            {
                Asn1Reader issuerSerial = id.ReadSequence();
                Asn1Reader names = issuerSerial.ReadSequence();
                while (names.HasData)
                {
                    ReadOnlySpan<byte> gn = names.ReadEncodedValue();
                    if (issuer is null && gn.Length > 0 && gn[0] == 0xA4)
                    {
                        // directoryName [4] EXPLICIT Name
                        var inner = new Asn1Reader(gn, Asn1Rules.Ber);
                        Asn1Reader explicitName = inner.ReadSequence(Asn1Tag.Context(4, true));
                        issuer = DistinguishedName.Parse(explicitName.ReadEncodedValue().ToArray());
                    }
                }

                serial = issuerSerial.ReadIntegerBytes().ToArray();
            }

            return DigestNames.TryGetHashAlgorithmName(hashOid, out HashAlgorithmName hn)
                ? new SigningCertificateReference { DigestAlgorithm = hn, CertificateDigest = certHash, Issuer = issuer, SerialNumber = serial }
                : null;
        }
        catch (Asn1ParseException)
        {
            return null;
        }
        catch (X509ParseException)
        {
            return null;
        }
    }

    private static SignaturePolicyIdentifier? ReadPolicy(SignerInfo si)
    {
        if (si.FindSigned(CadesOids.SignaturePolicyId) is not { Values.Count: 1 } p)
        {
            return null;
        }

        try
        {
            var top = new Asn1Reader(p.Values[0].Span, Asn1Rules.Ber);
            if (top.TryReadNull())
            {
                return null; // signaturePolicyImplied
            }

            top = new Asn1Reader(p.Values[0].Span, Asn1Rules.Ber);
            Asn1Reader id = top.ReadSequence();
            string oid = id.ReadObjectIdentifier();
            Asn1Reader hashAndValue = id.ReadSequence();
            Asn1Reader alg = hashAndValue.ReadSequence();
            string hashOid = alg.ReadObjectIdentifier();
            byte[] digest = hashAndValue.ReadOctetString().ToArray();
            return new SignaturePolicyIdentifier(oid, DigestNames.TryGetHashAlgorithmName(hashOid, out HashAlgorithmName hn) ? hn : null, digest);
        }
        catch (Asn1ParseException)
        {
            return null;
        }
    }
}

/// <summary>
/// The content of a detached signature: its octets, or, when it was streamed past a hash, the digests computed on the way (one per algorithm the signature and its
/// time-stamps need). Nothing but the digests is kept for a streamed content, so memory stays constant.
/// </summary>
internal readonly struct DetachedContent(ReadOnlyMemory<byte> bytes, IReadOnlyDictionary<HashAlgorithmName, byte[]>? digests, bool supplied = false)
{
    internal ReadOnlyMemory<byte> Bytes { get; } = bytes;

    internal IReadOnlyDictionary<HashAlgorithmName, byte[]>? Digests { get; } = digests;

    internal const string Differs = "The message carries content of its own, which differs from the content supplied (RFC 5652 §5.2).";

    // The default value reads as nothing supplied; anything else, an empty array included, is content: an empty file.
    internal bool Supplied => supplied || !Bytes.Equals(default(ReadOnlyMemory<byte>)) || Digests is not null;

    /// <summary>Whether <paramref name="embedded"/> is the content supplied.</summary>
    internal bool Matches(ReadOnlyMemory<byte> embedded) => Digests is null
        ? Bytes.Span.SequenceEqual(embedded.Span)
        : Digests.Count > 0 && Digests.All(d => AdesDigest.Hash(d.Key, embedded.Span).AsSpan().SequenceEqual(d.Value));

    /// <summary>The digest of the signed content: of what was supplied, else of what the message carries.</summary>
    internal byte[]? HashOf(SignedData cms, HashAlgorithmName algorithm) =>
        Supplied && Hash(algorithm) is { } own ? own
        : cms.HasEncapsulatedContent && (!Supplied || Matches(cms.EncapsulatedContent)) ? AdesDigest.Hash(algorithm, cms.EncapsulatedContent.Span)
        : null;

    /// <summary>The digest of the content with <paramref name="algorithm"/>, or null when it is not available.</summary>
    internal byte[]? Hash(HashAlgorithmName algorithm)
    {
        if (Digests is not null)
        {
            return Digests.TryGetValue(algorithm, out byte[]? d) ? d : null;
        }

        return Supplied ? AdesDigest.Hash(algorithm, Bytes.Span) : null;
    }
}
