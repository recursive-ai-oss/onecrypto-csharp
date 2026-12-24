using System.Security.Cryptography;
using RecursiveAI.OneCrypto.AdES.Cades;
using RecursiveAI.OneCrypto.AdES.Validation;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.Pades;

/// <summary>
/// One signature or document time-stamp of a PDF file as a PDF parser reports it: the CMS in <c>/Contents</c>, and the octets the <c>/ByteRange</c> covers. This is all the EN 319 102-1
/// process needs from the file, so this package judges PAdES without knowing how a PDF is read. The caller (the <c>.Pdf</c> package, the <c>onecrypto</c> tool, or code holding both
/// libraries) fills it from its PDF parser.
/// </summary>
public sealed class PadesSignatureView
{
    /// <summary>The signature field's name, for reports; null when unnamed.</summary>
    public string? FieldName { get; init; }

    /// <summary>The <c>/SubFilter</c>: <c>adbe.pkcs7.detached</c> or <c>ETSI.CAdES.detached</c> for a signature, <c>ETSI.RFC3161</c> for a document time-stamp (ETSI EN 319 142-1 §5.4, ISO 32000-2 §12.8.5).</summary>
    public required string SubFilter { get; init; }

    /// <summary>The <c>/Contents</c> value as stored: the DER or BER CMS, with the zero padding of the reserved space allowed after it.</summary>
    public required ReadOnlyMemory<byte> Contents { get; init; }

    /// <summary>Opens the octets the byte range covers (everything but the <c>/Contents</c> hole), read from the original file, never from a re-serialisation; null when the byte range is invalid. Called once per hash the process needs.</summary>
    public required Func<Stream?> OpenSignedData { get; init; }

    /// <summary>Where this signature sits in the file (the offset where its second byte range starts). A document time-stamp covers the signatures whose position is smaller than its own.</summary>
    public required long Position { get; init; }

    /// <summary>The change check of the parser that made the view; null when the view carries none. Null is not a pass: the result then warns that changes made after signing were not checked.</summary>
    internal Func<PadesTrust, PadesChange>? CheckChanges { get; init; }

    /// <summary>The validation data the document keeps for this signature alone (its /VRI entry, EN 319 142-1 §5.4.2); null when there is none.</summary>
    internal ValidationMaterial? OwnMaterial { get; init; }
}

/// <summary>
/// The document security store (ISO 32000-2 §12.8.4.3) as raw objects: certificates, CRLs and OCSP responses, as the PDF keeps them. <see cref="ToMaterial"/> reads them into the form the
/// process uses; an object that cannot be read is left out and named, never fatal on its own, because the store is evidence a signer or a validator added later.
/// </summary>
public sealed class PadesDss
{
    /// <summary>The DER certificates of <c>/Certs</c>.</summary>
    public IReadOnlyList<ReadOnlyMemory<byte>> Certificates { get; init; } = [];

    /// <summary>The DER CRLs of <c>/CRLs</c>.</summary>
    public IReadOnlyList<ReadOnlyMemory<byte>> Crls { get; init; } = [];

    /// <summary>The DER OCSP responses (<c>OCSPResponse</c>) of <c>/OCSPs</c>.</summary>
    public IReadOnlyList<ReadOnlyMemory<byte>> OcspResponses { get; init; } = [];

    /// <summary>Reads the objects.</summary>
    /// <param name="unreadable">The kinds and positions of the objects that could not be read.</param>
    /// <returns>The validation material.</returns>
    public ValidationMaterial ToMaterial(out IReadOnlyList<string> unreadable)
    {
        var bad = new List<string>();
        var certs = new List<Certificate>();
        var crls = new List<CertificateRevocationList>();
        var ocsp = new List<OcspBasicResponse>();
        for (int i = 0; i < Certificates.Count; i++)
        {
            if (Certificate.TryParse(Certificates[i], out Certificate? c) && c is not null)
            {
                certs.Add(c);
            }
            else
            {
                bad.Add("certificate " + i);
            }
        }

        for (int i = 0; i < Crls.Count; i++)
        {
            if (CertificateRevocationList.TryParse(Crls[i], out CertificateRevocationList? l) && l is not null)
            {
                crls.Add(l);
            }
            else
            {
                bad.Add("CRL " + i);
            }
        }

        for (int i = 0; i < OcspResponses.Count; i++)
        {
            if (OcspResponse.TryParse(OcspResponses[i].ToArray(), out OcspResponse? r) && r?.BasicResponse is { } basic)
            {
                ocsp.Add(basic);
            }
            else
            {
                bad.Add("OCSP response " + i);
            }
        }

        unreadable = bad;
        return new ValidationMaterial { Certificates = certs, Revocation = new RevocationData { Crls = crls, OcspResponses = ocsp } };
    }
}

/// <summary>
/// Maps the signatures of a PDF onto the format-neutral input of the EN 319 102-1 process (ETSI EN 319 142-1 §5, ISO 32000-2 §12.8): a PAdES signature is a CAdES signature over the
/// byte range, with the signature time-stamp as an unsigned attribute, and the document time-stamps (<c>ETSI.RFC3161</c>) that follow it as archive time-stamps. The octets are hashed as
/// they were read, by streaming, in one pass per signature.
/// </summary>
public static class PadesMapper
{
    private const string Pades = "ETSI EN 319 142-1";

    /// <summary>Builds one input per signature (document time-stamps are evidence for the signatures before them, not inputs of their own), in file order.</summary>
    /// <param name="signatures">Every signature and document time-stamp of the file.</param>
    /// <param name="dss">The document security store as raw objects, or null.</param>
    /// <returns>The inputs. A signature whose CMS cannot be read, or that has other than one signer, gives an input with a fatal format finding, never an exception.</returns>
    public static IReadOnlyList<SignatureValidationInput> ToInputs(IReadOnlyList<PadesSignatureView> signatures, PadesDss? dss = null) =>
        ToInputs(signatures, dss?.ToMaterial(out _));

    /// <summary>Builds one input per signature with validation material the caller already read.</summary>
    /// <remarks>
    /// For views made by the <c>.Pdf</c> package, a signature followed by a change that is not permitted, or that could not be checked, gets a fatal <c>pades.changes</c> format finding,
    /// so validating the input cannot pass (<see cref="PadesValidator"/> reports the finer indications). Views a caller fills itself carry no change information: their inputs get a
    /// non-fatal <c>pades.changes</c> finding that says so, and the caller has to check what was changed after signing (ISO 32000-2 §12.8).
    /// </remarks>
    /// <param name="signatures">Every signature and document time-stamp of the file.</param>
    /// <param name="material">Certificates and revocation data, or null.</param>
    public static IReadOnlyList<SignatureValidationInput> ToInputs(IReadOnlyList<PadesSignatureView> signatures, ValidationMaterial? material)
    {
        ArgumentNullException.ThrowIfNull(signatures);
        return
        [
            .. Map(signatures, material).Select(static m => m.Change is not { } c ? m.Input : m.Input.CloneWith(
                m.Input.Format, m.Input.Id, [.. m.Input.FormatFindings, new FormatFinding("pades.changes", c.Reason, "ISO 32000-2 §12.8")], m.Input.TimeStamps, m.Input.ValidationData)),
        ];
    }

    /// <summary>The inputs, each with the worst change finding that is not a pass: its own, or that of a document time-stamp made after it, which is also a change after the signature.</summary>
    internal static List<(SignatureValidationInput Input, PadesChange? Change)> Map(IReadOnlyList<PadesSignatureView> signatures, ValidationMaterial? material, PadesTrust? trust = null)
    {
        var stamps = new List<(PadesSignatureView View, SignedData Token)>();
        foreach (PadesSignatureView v in signatures.Where(static v => v.SubFilter == "ETSI.RFC3161"))
        {
            if (SignedData.TryParse(v.Contents, out SignedData? t, null, allowTrailingZeros: true) && t is not null)
            {
                stamps.Add((v, t));
            }
        }

        // A document time-stamp that cannot be read is no evidence for any signature, and every signature's result says that it was not checked.
        FormatFinding[] unread =
        [
            .. signatures.Where(v => v.SubFilter == "ETSI.RFC3161" && !stamps.Any(s => ReferenceEquals(s.View, v)))
                .Select(static v => new FormatFinding("pades.document-time-stamp", $"The document time-stamp {v.FieldName ?? "(unnamed)"} cannot be read, so it was not checked.", "ISO 32000-2 §12.8.5", Fatal: false)),
        ];
        var inputs = new List<(SignatureValidationInput, PadesChange?)>();
        // One check per view and call: the answer depends on what this caller trusts.
        var changes = new Dictionary<PadesSignatureView, PadesChange?>(ReferenceEqualityComparer.Instance);
        PadesChange? ChangeOf(PadesSignatureView s) => changes.TryGetValue(s, out PadesChange? known) ? known : changes[s] = s.CheckChanges?.Invoke(trust ?? PadesTrust.None);
        foreach (PadesSignatureView v in signatures.Where(static v => v.SubFilter != "ETSI.RFC3161").OrderBy(static v => v.Position))
        {
            SignatureValidationInput input = Build(v, stamps.Where(s => s.View.Position > v.Position).OrderBy(static s => s.View.Position).ToList(), material ?? ValidationMaterial.Empty);
            PadesChange? worst = signatures.Where(s => ReferenceEquals(s, v) || (s.SubFilter == "ETSI.RFC3161" && s.Position > v.Position))
                .Select(ChangeOf)
                .Where(static c => c is not null && c.Status != PadesChangeStatus.Permitted)
                .MaxBy(static c => c!.Status);
            if (v.CheckChanges is null)
            {
                input = input.CloneWith(input.Format, input.Id,
                    [.. input.FormatFindings, new FormatFinding("pades.changes", "What was added to the file after this signature has not been checked.", "ISO 32000-2 §12.8", Fatal: false)],
                    input.TimeStamps, input.ValidationData);
            }

            if (unread.Length > 0)
            {
                input = input.CloneWith(input.Format, input.Id, [.. input.FormatFindings, .. unread], input.TimeStamps, input.ValidationData);
            }

            inputs.Add((input, worst));
        }

        return inputs;
    }

    private static SignatureValidationInput Build(PadesSignatureView view, List<(PadesSignatureView View, SignedData Token)> later, ValidationMaterial material)
    {
        string id = view.FieldName ?? "signature";
        if (!SignedData.TryParse(view.Contents, out SignedData? cms, null, allowTrailingZeros: true) || cms is null)
        {
            return Broken(id, "The signature's /Contents is not a CMS SignedData message.");
        }

        // ISO 32000-2 §12.8.3.3.1 and EN 319 142-1 §6.3: one signer per signature dictionary.
        if (cms.Signers.Count != 1)
        {
            return Broken(id, $"The signature holds {cms.Signers.Count} signers; a PDF signature has exactly one.");
        }

        var findings = new List<FormatFinding>();
        var algorithms = new List<HashAlgorithmName>();
        if (DigestNames.TryGetHashAlgorithmName(cms.Signers[0].DigestAlgorithm.Oid, out HashAlgorithmName signerHash))
        {
            algorithms.Add(signerHash);
        }

        foreach (SignedData token in CadesAugmenter.Tokens(cms, cms.Signers[0], out _))
        {
            if (token.HasEncapsulatedContent && RecursiveAI.OneCrypto.Tsp.TstInfo.TryParse(token.EncapsulatedContent, out RecursiveAI.OneCrypto.Tsp.TstInfo? info) && info is not null
                && DigestNames.TryGetHashAlgorithmName(info.HashAlgorithm.Oid, out HashAlgorithmName h))
            {
                algorithms.Add(h);
            }
        }

        // The byte range is hashed in one pass, as received (ISO 32000-2 §12.8.1: the signature is over the bytes the range names).
        Dictionary<HashAlgorithmName, byte[]> digests = [];
        using (Stream? signed = view.OpenSignedData())
        {
            if (signed is null)
            {
                findings.Add(new FormatFinding("pades.byte-range", "The signature's /ByteRange is not valid for this file, so the signed octets cannot be read.", "ISO 32000-2 §12.8.1"));
            }
            else
            {
                digests = HashOnce(signed, algorithms);
            }
        }

        // ISO 32000-2 §12.8.3.3: the signature is detached; its content is the byte range, so content inside it is not accepted even when it is the same.
        if (cms.HasEncapsulatedContent)
        {
            findings.Add(new FormatFinding("pades.attached-content", "The signature carries content of its own; a PDF signature is detached.", "ISO 32000-2 §12.8.3.3"));
        }

        SignatureValidationInput basis = CadesReader.ToValidationInputs(cms, new DetachedContent(default, digests))[0];
        var stamps = new List<TimeStampEvidence>(basis.TimeStamps);

        // A document time-stamp covers everything before it: this signature, the store and the earlier document time-stamps (EN 319 142-1 §5.4.3).
        int n = 0;
        foreach ((PadesSignatureView View, SignedData Token) d in later)
        {
            PadesSignatureView source = d.View;
            stamps.Add(new TimeStampEvidence
            {
                Name = "document-time-stamp-" + (++n),
                Kind = TimeStampKind.Archive,
                Token = d.Token.Encoded,
                ComputeImprint = alg => HashOne(source, alg),
                CoversSignature = true,
                CoversValidationData = true,
                CoversPreviousTimeStamps = true,
            });
        }

        return basis.CloneWith(SignatureFormat.PAdES, id, [.. basis.FormatFindings, .. findings], stamps, Merge(basis.ValidationData, view.OwnMaterial is { } own ? Merge(material, own) : material));
    }

    private static SignatureValidationInput Broken(string id, string reason) => new()
    {
        Format = SignatureFormat.PAdES,
        Id = id,
        References = [],
        Signature = new SignatureCrypto { SignedBytes = default, Algorithm = AlgorithmIdentifier.Create(KnownOids.Sha256), Value = default },
        FormatFindings = [new FormatFinding("pades.signature", reason, Pades + " §6.3")],
    };

    private static ValidationMaterial Merge(ValidationMaterial a, ValidationMaterial b) => new()
    {
        Certificates = [.. a.Certificates, .. b.Certificates],
        Revocation = new RevocationData
        {
            Crls = [.. a.Revocation?.Crls ?? [], .. b.Revocation?.Crls ?? []],
            OcspResponses = [.. a.Revocation?.OcspResponses ?? [], .. b.Revocation?.OcspResponses ?? []],
        },
    };

    private static byte[] HashOne(PadesSignatureView view, HashAlgorithmName algorithm)
    {
        using Stream? s = view.OpenSignedData();
        if (s is null)
        {
            return [];
        }

        if (HashOnce(s, [algorithm]).TryGetValue(algorithm, out byte[]? digest))
        {
            return digest;
        }

        // SHA-3 where the platform lacks it cannot be fed in pieces, so the covered octets are gathered first.
        using Stream? again = view.OpenSignedData();
        using var buffered = new MemoryStream();
        again!.CopyTo(buffered);
        return AdesDigest.Hash(algorithm, buffered.GetBuffer().AsSpan(0, (int)buffered.Length));
    }

    private static Dictionary<HashAlgorithmName, byte[]> HashOnce(Stream content, IEnumerable<HashAlgorithmName> algorithms)
    {
        Dictionary<HashAlgorithmName, CmsDigest> hashes = AdesDigest.Incremental(algorithms);
        try
        {
            byte[] buffer = new byte[1 << 16];
            int n;
            while ((n = content.Read(buffer, 0, buffer.Length)) > 0)
            {
                foreach (CmsDigest h in hashes.Values)
                {
                    h.Append(buffer.AsSpan(0, n));
                }
            }

            return hashes.ToDictionary(static p => p.Key, static p => p.Value.Finish());
        }
        finally
        {
            foreach (CmsDigest h in hashes.Values)
            {
                h.Dispose();
            }
        }
    }
}

/// <summary>Runs the EN 319 102-1 validation process over every signature of a PDF file, given as <see cref="PadesSignatureView"/>s. Nothing is fetched and no clock is read.</summary>
/// <remarks>
/// Whether what was added to the file after a signature is permitted (ISO 32000-2 §12.8) is decided by the PDF parser, not here. Views made by the <c>.Pdf</c> package carry that check,
/// and a signature with a change that is not permitted, or not checked, does not pass. The check is made with the trust anchors of the policy at the validation time: a later signature that
/// shows on the page counts only when it leads to one of them. Views a caller fills itself carry none: each result has a warning that says so, and
/// TOTAL-PASSED then says nothing about later changes.
/// </remarks>
public static class PadesValidator
{
    /// <summary>Validates every signature, in file order.</summary>
    /// <param name="signatures">Every signature and document time-stamp of the file.</param>
    /// <param name="dss">The document security store, or null.</param>
    /// <param name="policy">The validation constraints and trust source.</param>
    /// <param name="validationTime">The instant of validation; there is no default.</param>
    /// <param name="process">The process to run; <see cref="ValidationProcess.Auto"/> chooses from the time-stamps the signature carries.</param>
    /// <returns>One result per signature (document time-stamps are evidence, not results); each can be written as a TS 119 102-2 report with <see cref="ValidationReportWriter"/>.</returns>
    public static IReadOnlyList<SignatureValidationResult> ValidateAll(IReadOnlyList<PadesSignatureView> signatures, PadesDss? dss, ValidationPolicy policy, DateTimeOffset validationTime, ValidationProcess process = ValidationProcess.Auto)
    {
        ArgumentNullException.ThrowIfNull(signatures);
        ArgumentNullException.ThrowIfNull(policy);
        return Validate(signatures, dss?.ToMaterial(out _), policy, validationTime, process);
    }

    private static PadesTrust TrustOf(ValidationPolicy policy, DateTimeOffset at) =>
        new([.. policy.TrustSource.GetAnchors(at).Select(static a => a.Certificate).OfType<Certificate>()], [.. policy.ExtraCertificates], at);

    internal static SignatureValidationResult[] Validate(IReadOnlyList<PadesSignatureView> signatures, ValidationMaterial? material, ValidationPolicy policy, DateTimeOffset validationTime, ValidationProcess process = ValidationProcess.Auto)
    {
        // One budget for every signature of the document.
        using CallBudget.Scope call = CallBudget.Enter(policy.Limits);
        return
        [
            .. PadesMapper.Map(signatures, material, TrustOf(policy, validationTime)).Select(m =>
            {
                SignatureValidationResult result = SignatureValidator.Validate(m.Input, policy, validationTime, process);
                if (m.Change is { } change)
                {
                    PadesChanges.Apply(result, change);
                }

                return result;
            }),
        ];
    }
}
