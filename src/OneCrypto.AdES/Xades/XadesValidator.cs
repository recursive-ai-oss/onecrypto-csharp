using RecursiveAI.OneCrypto.AdES.Validation;
using RecursiveAI.OneCrypto.Wire.Xml;

namespace RecursiveAI.OneCrypto.AdES.Xades;

/// <summary>
/// Runs the EN 319 102-1 validation process over every XAdES signature in a document: the signatures are parsed, turned into the format-neutral view
/// (<see cref="XadesValidationInput"/>) and handed to <see cref="SignatureValidator"/>. Nothing is fetched and no clock is read.
/// </summary>
public static class XadesValidator
{
    /// <summary>Validates every <c>ds:Signature</c> of an XML document, in document order.</summary>
    /// <param name="xml">The signed document, as received. It is hashed as received, never re-serialised.</param>
    /// <param name="policy">The validation constraints and trust source.</param>
    /// <param name="validationTime">The instant of validation. There is no default: the caller says which instant the verdict is for.</param>
    /// <param name="resolver">Gives the octets of detached references by URI; <see langword="null"/> means detached references cannot be resolved and fail the signature.</param>
    /// <param name="extraCertificates">Certificates to use for path building beyond those in the signature.</param>
    /// <param name="process">The process to run; <see cref="ValidationProcess.Auto"/> chooses from the time-stamps the signature carries.</param>
    /// <param name="limits">The parser limits; the defaults when <see langword="null"/>.</param>
    /// <returns>One result per signature; empty when the document holds none.</returns>
    /// <exception cref="XmlSignatureParseException">The document is not well-formed XML within the limits, or holds a DTD.</exception>
    public static IReadOnlyList<SignatureValidationResult> ValidateAll(ReadOnlyMemory<byte> xml, ValidationPolicy policy, DateTimeOffset validationTime, XmlReferenceResolver? resolver = null, IReadOnlyList<Certificate>? extraCertificates = null, ValidationProcess process = ValidationProcess.Auto, XmlLimits? limits = null)
    {
        ArgumentNullException.ThrowIfNull(policy);
        XmlTree tree = XmlTree.Parse(xml, limits);
        List<SignatureValidationResult> results = [];
        XmlDigestBudget budget = new();
        foreach (XmlSignature signature in XmlSignature.FindAll(tree))
        {
            results.Add(SignatureValidator.Validate(XadesValidationInput.Create(tree, signature.Element, resolver, extraCertificates, budget, resolver), policy, validationTime, process));
        }

        return results;
    }
}
