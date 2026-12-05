using System.Security.Cryptography;
using OnePdf;
using RecursiveAI.OneCrypto.AdES.Validation;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.Tests.Pades;

// Maps the signatures of a PDF onto the format-neutral input of the EN 319 102-1 process. It lives with the tests because `.Pdf` may not
// reference `.AdES` (and the reverse would drag OnePDF into it): a caller that has both fills the contract like this.
// What it reads: the CMS in /Contents, the signed byte ranges (hashed as received, never re-serialised), the signature time-stamp attribute and
// the document time-stamps (ETSI.RFC3161) that follow the signature. Validation data (the DSS) is passed in by the caller as `material`.
internal static class PadesMapper
{
    private const string SignatureTimeStampToken = "1.2.840.113549.1.9.16.2.14";

    public static IReadOnlyList<SignatureValidationInput> ToInputs(PdfDocument document, ValidationMaterial? material = null)
    {
        var all = document.GetSignatures();
        var documentStamps = new List<(PdfSignature Signature, SignedData Token, byte[] Covered)>();
        foreach (PdfSignature s in all.Where(static s => s.SubFilter == "ETSI.RFC3161"))
        {
            if (s.Contents is { } c && SignedData.TryParse(c, out SignedData? t, null, allowTrailingZeros: true) && t is not null)
            {
                documentStamps.Add((s, t, Covered(s)));
            }
        }

        var inputs = new List<SignatureValidationInput>();
        foreach (PdfSignature s in all.Where(static s => s.SubFilter != "ETSI.RFC3161"))
        {
            if (s.Contents is { } c && SignedData.TryParse(c, out SignedData? cms, null, allowTrailingZeros: true) && cms is not null && cms.Signers.Count == 1)
            {
                inputs.Add(Build(s, cms, documentStamps.Where(d => Offset(d.Signature) > Offset(s)).ToList(), material ?? ValidationMaterial.Empty));
            }
        }

        return inputs;
    }

    private static long Offset(PdfSignature s) => s.ByteRange is { Count: 4 } r ? r[2] : long.MaxValue;

    private static byte[] Covered(PdfSignature s)
    {
        using Stream? st = s.OpenSignedData();
        if (st is null)
        {
            return [];
        }

        using var ms = new MemoryStream();
        st.CopyTo(ms);
        return ms.ToArray();
    }

    private static SignatureValidationInput Build(PdfSignature pdfSignature, SignedData cms, List<(PdfSignature Signature, SignedData Token, byte[] Covered)> later, ValidationMaterial material)
    {
        SignerInfo si = cms.Signers[0];
        byte[] covered = Covered(pdfSignature);
        HashAlgorithmName hash = DigestNames.TryGetHashAlgorithmName(si.DigestAlgorithm.Oid, out HashAlgorithmName h) ? h : default;
        byte[] declared = [];
        if (si.FindSigned("1.2.840.113549.1.9.4") is { Values.Count: 1 } md)
        {
            var r = new Asn1Reader(md.Values[0].Span, Asn1Rules.Ber);
            declared = r.ReadOctetString().ToArray();
        }

        byte[] computed = hash.Name is null ? [] : CryptographicOperations.HashData(hash, covered);
        byte[]? signedAttributes = si.SignedAttributesToVerify();

        // The hash belongs in the algorithm (an adapter's job): rsaEncryption + SHA-256 is sha256WithRSAEncryption.
        AlgorithmIdentifier algorithm = si.SignatureAlgorithm;
        if (algorithm.Oid == "1.2.840.113549.1.1.1" && hash.Name is not null)
        {
            string combined = hash.Name switch
            {
                "SHA256" => "1.2.840.113549.1.1.11",
                "SHA384" => "1.2.840.113549.1.1.12",
                "SHA512" => "1.2.840.113549.1.1.13",
                _ => "1.2.840.113549.1.1.5",
            };
            algorithm = AlgorithmIdentifier.WithNull(combined);
        }

        var stamps = new List<TimeStampEvidence>();
        if (si.FindUnsigned(SignatureTimeStampToken) is { Values.Count: > 0 } ts)
        {
            ReadOnlyMemory<byte> token = ts.Values[0];
            stamps.Add(new TimeStampEvidence
            {
                Name = "signature-time-stamp",
                Kind = TimeStampKind.Signature,
                Token = token,
                ComputeImprint = a => CryptographicOperations.HashData(a, si.Signature.Span),
                CoversSignature = true,
            });
        }

        // A document time-stamp covers everything before it, signature, DSS and earlier document time-stamps included (EN 319 142-1 §5.4.3).
        int n = 0;
        foreach (var d in later)
        {
            byte[] bytes = d.Covered;
            stamps.Add(new TimeStampEvidence
            {
                Name = "document-time-stamp-" + (++n),
                Kind = TimeStampKind.Archive,
                Token = d.Token.Encoded,
                ComputeImprint = a => CryptographicOperations.HashData(a, bytes),
                CoversSignature = true,
                CoversValidationData = true,
                CoversPreviousTimeStamps = true,
            });
        }

        var candidates = new List<Certificate>(cms.Certificates);
        return new SignatureValidationInput
        {
            Format = SignatureFormat.PAdES,
            Id = pdfSignature.FieldName ?? "signature",
            References = [new SignedDataReference { Name = "byte-range", DigestAlgorithm = hash, DeclaredDigest = signedAttributes is null ? computed : declared, ComputedDigest = computed }],
            Signature = new SignatureCrypto { SignedBytes = signedAttributes ?? covered, Algorithm = algorithm, Value = si.Signature },
            Signer = new SignerIdentifier
            {
                Issuer = si.Identifier.Issuer.IsEmpty ? null : DistinguishedName.Parse(si.Identifier.Issuer),
                SerialNumber = si.Identifier.SerialNumber,
                SubjectKeyIdentifier = si.Identifier.SubjectKeyIdentifier,
            },
            CandidateCertificates = candidates,
            TimeStamps = stamps,
            ValidationData = material,
        };
    }
}
