using OnePdf;
using RecursiveAI.OneCrypto.AdES.Pades;
using RecursiveAI.OneCrypto.AdES.Validation;

namespace RecursiveAI.OneCrypto.AdES.Tests.Pades;

// Fills the package's PDF-neutral view from OnePDF's parser through the `.Pdf` bridge; the mapping itself,
// the document time-stamps as archive evidence and the digests of the byte range, is `RecursiveAI.OneCrypto.AdES.Pades.PadesMapper`.
internal static class PadesMapper
{
    public static IReadOnlyList<SignatureValidationInput> ToInputs(PdfDocument document, ValidationMaterial? material = null) =>
        RecursiveAI.OneCrypto.AdES.Pades.PadesMapper.ToInputs(Views(document), material);

    public static IReadOnlyList<PadesSignatureView> Views(PdfDocument document) => RecursiveAI.OneCrypto.Pdf.PdfEtsiValidation.ToPadesViews(document);
}
