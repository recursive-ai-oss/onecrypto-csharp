using System.Security.Cryptography;
using RecursiveAI.OneCrypto.AdES.Validation;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.Wire.Xml;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.Xades;

/// <summary>
/// Turns one XAdES signature into the format-neutral view the ETSI validation process works on. Everything the process needs from the XML is computed here
/// over the original document: reference digests, the canonical SignedInfo, the octets each time-stamp covers.
/// </summary>
public static class XadesValidationInput
{
    /// <summary>Reads one signature of a parsed document into a <see cref="SignatureValidationInput"/>.</summary>
    /// <param name="tree">The parsed document.</param>
    /// <param name="signatureElement">The <c>ds:Signature</c> element.</param>
    /// <param name="resolver">Resolves detached references; without it they are reported as unresolved.</param>
    /// <param name="extraCertificates">Further certificates the process may use as candidates for the signer (KeyInfo and CertificateValues are always read).</param>
    /// <returns>The view; a signature that cannot be read gives a view with no references and a fatal format finding.</returns>
    public static SignatureValidationInput Create(XmlTree tree, XmlNode signatureElement, XmlReferenceResolver? resolver = null, IReadOnlyList<Certificate>? extraCertificates = null)
    {
        ArgumentNullException.ThrowIfNull(tree);
        ArgumentNullException.ThrowIfNull(signatureElement);
        return Create(tree, signatureElement, resolver, extraCertificates, new XmlDigestBudget(), resolver);
    }

    // The budget is one per document, so callers that read every signature pass the same one.
    internal static SignatureValidationInput Create(XmlTree tree, XmlNode signatureElement, XmlReferenceResolver? resolver, IReadOnlyList<Certificate>? extraCertificates, XmlDigestBudget budget,
        XmlReferenceResolver? manifestResolver)
    {
        try
        {
            return Read(tree, signatureElement, resolver, extraCertificates, budget, manifestResolver);
        }
        catch (XmlSignatureParseException e)
        {
            // Malformed, or a limit met while canonicalising.
            return Unreadable(signatureElement, e);
        }
    }

    private static SignatureValidationInput Unreadable(XmlNode signatureElement, XmlSignatureParseException e) => new()
    {
        Format = SignatureFormat.XAdES,
        Id = signatureElement.GetAttribute("Id") ?? "signature",
        References = [],
        Signature = new SignatureCrypto { SignedBytes = default, Algorithm = AlgorithmIdentifier.Create(KnownOids.Sha256), Value = default },
        FormatFindings = [new FormatFinding("structure", e.Message, "XML Signature §4")],
    };

    private static SignatureValidationInput Read(XmlTree tree, XmlNode signatureElement, XmlReferenceResolver? resolver, IReadOnlyList<Certificate>? extraCertificates, XmlDigestBudget budget,
        XmlReferenceResolver? manifestResolver)
    {
        List<FormatFinding> findings = [];
        XmlSignature sig = XmlSignature.Parse(signatureElement, tree.Limits);

        XadesProperties? props = XadesProperties.Parse(sig);
        List<Certificate> pool = [.. extraCertificates ?? [], .. sig.KeyInfoCertificates];
        if (props is not null)
        {
            pool.AddRange(props.Certificates);
        }

        List<SignedDataReference> refs = [];
        List<XmlReferenceReport> reports = [];
        for (int i = 0; i < sig.References.Count; i++)
        {
            XmlReferenceReport r = XmlReferenceProcessor.Process(tree, sig, i, sig.References[i], resolver, budget);
            reports.Add(r);
            XmlReference x = sig.References[i];
            SignedDataReferenceKind kind = x.Type == XadesNames.SignedPropertiesType ? SignedDataReferenceKind.SignedProperties
                : r.Target is { } t && sig.KeyInfo is not null && ReferenceEquals(t, sig.KeyInfo) ? SignedDataReferenceKind.KeyInfo
                : SignedDataReferenceKind.SignedContent;
            XmlAlgorithms.TryDigest(x.DigestMethod, out HashAlgorithmName h);
            refs.Add(new SignedDataReference
            {
                Name = x.Id ?? x.Uri ?? ("reference " + i),
                Kind = kind,
                DigestAlgorithm = h.Name is null ? HashAlgorithmName.SHA256 : h,
                DeclaredDigest = x.DigestValue,
                ComputedDigest = r.Resolved ? r.ComputedDigest : default,
                UnresolvedReason = r.Resolved ? null : r.UnresolvedReason,
            });
            if (kind == SignedDataReferenceKind.SignedProperties && r.Resolved && props is not null && !ReferenceEquals(r.Target, props.SignedProperties))
            {
                findings.Add(new FormatFinding("signed-properties", "the reference of the SignedProperties type does not point at this signature's SignedProperties element", "EN 319 132-1 §4.4.2"));
            }
        }

        // The parts listed in signed manifests follow the references of SignedInfo.
        foreach (XmlManifestEntry e in XmlManifestProcessor.Process(tree, sig, reports, manifestResolver, budget))
        {
            refs.Add(new SignedDataReference
            {
                Name = e.Name,
                Kind = SignedDataReferenceKind.Manifest,
                DigestAlgorithm = e.Hash ?? HashAlgorithmName.SHA256,
                DeclaredDigest = e.DeclaredDigest,
                ComputedDigest = e.ComputedDigest,
                UnresolvedReason = e.UncheckedReason is null ? null : e.Description + " was not checked: " + e.UncheckedReason,
            });
        }

        if (props is not null && !sig.References.Any(static r => r.Type == XadesNames.SignedPropertiesType))
        {
            findings.Add(new FormatFinding("signed-properties", "no reference of the SignedProperties type: the qualifying properties are not under the signature", "EN 319 132-1 §4.4.2"));
        }

        if (props is null)
        {
            findings.Add(new FormatFinding("qualifying-properties", "the signature has no QualifyingProperties targeting it", "EN 319 132-1 §4.3", Fatal: false));
        }

        // Signature value: SignedInfo canonicalised, the algorithm as an X.509-style identifier, ECDSA converted from r||s to DER for it.
        byte[] signedInfo = [];
        if (XmlCanonicalizer.TryFromUri(sig.CanonicalizationMethod, out C14nMethod method))
        {
            signedInfo = XmlCanonicalizer.Canonicalize(new XmlNodeSet(sig.SignedInfo, includesComments: true), method, sig.CanonicalizationPrefixes);
        }
        else
        {
            findings.Add(new FormatFinding("canonicalization-method", "the canonicalisation method " + sig.CanonicalizationMethod + " is not supported", "XML Signature §6.5"));
        }

        Certificate? signer = props is { SigningCertificates.Count: > 0 } ? pool.FirstOrDefault(props.SigningCertificates[0].Matches) : null;
        SignatureCrypto crypto = BuildCrypto(sig, signedInfo, signer, findings);

        SigningCertificateReference? signingRef = null;
        if (props is { SigningCertificates.Count: > 0 })
        {
            XadesCertificateReference c = props.SigningCertificates[0];
            XmlAlgorithms.TryDigest(c.DigestMethod, out HashAlgorithmName ch);
            signingRef = new SigningCertificateReference
            {
                DigestAlgorithm = ch.Name is null ? HashAlgorithmName.SHA256 : ch,
                CertificateDigest = c.DigestValue,
                Issuer = c.Issuer,
                SerialNumber = c.SerialNumber,
                IsSigned = true,
            };
        }

        List<SignatureProperty> attrs = [];
        List<TimeStampEvidence> stamps = [];
        if (props is not null)
        {
            if (props.SignedProperties is { } sp)
            {
                foreach (XmlNode e in sp.Descendants(XadesNames.V132, "SignedSignatureProperties").Concat(sp.Descendants(XadesNames.V132, "SignedDataObjectProperties")).SelectMany(static p => p.ChildElements()))
                {
                    attrs.Add(new SignatureProperty(e.LocalName, true, XmlCanonicalizer.Canonicalize(e, method)));
                }
            }

            if (props.UnsignedSignatureProperties is { } usp)
            {
                foreach (XmlNode e in usp.ChildElements())
                {
                    attrs.Add(new SignatureProperty(e.LocalName, false, XmlCanonicalizer.Canonicalize(e, method)));
                }
            }

            // In document order: an archive time-stamp covers the unsigned properties before it and none after it (EN 319 132-1 §5.5.2).
            int n = 0;
            List<XmlNode> unsigned = props.UnsignedSignatureProperties is { } u ? [.. u.ChildElements()] : [];
            foreach (XadesTimeStampProperty t in props.SignatureTimeStamps.Concat(props.ArchiveTimeStamps).OrderBy(t => unsigned.FindIndex(e => ReferenceEquals(e, t.Element))))
            {
                if (t.IsArchive)
                {
                    C14nMethod am = TimeStampMethod(t, sig);
                    byte[] covered = reports.TrueForAll(static r => r.Resolved) ? XadesImprints.ArchiveTimeStampInput(tree, sig, reports, props, t.Element, am, t.InclusiveNamespaces) : [];
                    HashSet<TimeStampEvidence> earlier = [.. stamps];
                    foreach (byte[] token in t.Tokens)
                    {
                        stamps.Add(new TimeStampEvidence
                        {
                            Name = "ArchiveTimeStamp " + (++n),
                            Kind = TimeStampKind.Archive,
                            Token = token,
                            ComputeImprint = h => XmlAlgorithms.Hash(h, covered) ?? [],
                            CoversSignature = true,
                            CoversValidationData = true,
                            CoversPreviousTimeStamps = true,
                            CoveredTimeStamps = earlier,
                        });
                    }

                    continue;
                }

                C14nMethod m = TimeStampMethod(t, sig);
                byte[] input = XadesImprints.SignatureTimeStampInput(sig, m, t.InclusiveNamespaces);
                foreach (byte[] token in t.Tokens)
                {
                    stamps.Add(new TimeStampEvidence { Name = "SignatureTimeStamp " + (++n), Kind = TimeStampKind.Signature, Token = token, ComputeImprint = h => XmlAlgorithms.Hash(h, input) ?? [], CoversSignature = true });
                }
            }
        }

        if (props is { UncheckedTimeStamps.Count: > 0 })
        {
            findings.Add(new FormatFinding("time-stamp-not-checked", "not checked: " + string.Join(", ", props.UncheckedTimeStamps), "EN 319 132-1 §5", Fatal: false));
        }

        return new SignatureValidationInput
        {
            Format = SignatureFormat.XAdES,
            Id = sig.Id ?? "signature",
            ClaimedLevel = props is null ? null : props.ArchiveTimeStamps.Count > 0 ? "XAdES-B-LTA" : props.HasCertificateValues && props.HasRevocationValues ? "XAdES-B-LT" : props.SignatureTimeStamps.Count > 0 ? "XAdES-B-T" : "XAdES-B-B",
            References = refs,
            Signature = crypto,
            Signer = props is { SigningCertificates.Count: > 0 } && props.SigningCertificates[0].Issuer is { } iss ? new SignerIdentifier { Issuer = iss, SerialNumber = props.SigningCertificates[0].SerialNumber ?? default } : null,
            CandidateCertificates = pool,
            SigningCertificate = signingRef,
            ClaimedSigningTime = props?.SigningTime,
            SignaturePolicy = props is null ? null : new SignaturePolicyIdentifier(props.PolicyIdentifier, props.PolicyDigest is { } d && XmlAlgorithms.TryDigest(d.Method, out HashAlgorithmName ph) ? ph : null, props.PolicyDigest?.Value ?? default),
            Attributes = attrs,
            TimeStamps = stamps,
            ValidationData = props is null ? ValidationMaterial.Empty : new ValidationMaterial { Certificates = props.Certificates, Revocation = new RevocationData { Crls = props.Crls, OcspResponses = props.OcspResponses } },
            FormatFindings = findings,
        };
    }

    private static C14nMethod TimeStampMethod(XadesTimeStampProperty t, XmlSignature sig)
    {
        if (t.CanonicalizationMethod is { } alg && XmlCanonicalizer.TryFromUri(alg, out C14nMethod m))
        {
            return m;
        }

        return XmlCanonicalizer.TryFromUri(sig.CanonicalizationMethod, out C14nMethod sm) ? sm : C14nMethod.Canonical10;
    }

    private static SignatureCrypto BuildCrypto(XmlSignature sig, byte[] signedInfo, Certificate? signer, List<FormatFinding> findings)
    {
        AlgorithmIdentifier alg;
        byte[] value = sig.SignatureValue;
        if (!XmlAlgorithms.TrySignature(sig.SignatureMethod, null, out SignatureSpec spec))
        {
            findings.Add(new FormatFinding("signature-algorithm", "the signature method " + sig.SignatureMethod + " is not supported", "XML Signature §6.4"));
            return new SignatureCrypto { SignedBytes = signedInfo, Algorithm = AlgorithmIdentifier.Create(KnownOids.Sha256), Value = value };
        }

        if (spec.Kind == SignatureKind.Ecdsa)
        {
            // XML Signature carries ECDSA as r||s (RFC 4050 §3.3); the process takes the DER form every certificate-style identifier uses.
            if (signer is not null && SignatureGlue.TryToDer(signer.PublicKey, value, out byte[] der))
            {
                value = der;
            }
            else
            {
                findings.Add(new FormatFinding("signature-value", "the ECDSA signature value could not be converted from r||s without the signer's key", "RFC 4050 §3.3"));
            }

            spec = SignatureSpec.Ecdsa(spec.Hash);
        }

        try
        {
            alg = spec.ToAlgorithmIdentifier(signer?.PublicKey);
        }
        catch (NotSupportedException e)
        {
            findings.Add(new FormatFinding("signature-algorithm", e.Message, "XML Signature §6.4"));
            alg = AlgorithmIdentifier.Create(KnownOids.Sha256);
        }

        return new SignatureCrypto { SignedBytes = signedInfo, Algorithm = alg, Value = value };
    }
}
