using OnePdf;
using RecursiveAI.OneCrypto.AdES.Pades;
using RecursiveAI.OneCrypto.AdES.Validation;

namespace RecursiveAI.OneCrypto.AdES.Tests.Pades;

// Fills the package's PDF-neutral view from OnePDF's parser. `.AdES` cannot reference OnePDF (nor `.Pdf`), so a caller that holds both libraries does this step; the mapping itself,
// the document time-stamps as archive evidence and the digests of the byte range, is `RecursiveAI.OneCrypto.AdES.Pades.PadesMapper`.
internal static class PadesMapper
{
    public static IReadOnlyList<SignatureValidationInput> ToInputs(PdfDocument document, ValidationMaterial? material = null) =>
        RecursiveAI.OneCrypto.AdES.Pades.PadesMapper.ToInputs(Views(document), material);

    public static IReadOnlyList<PadesSignatureView> Views(PdfDocument document) =>
    [
        .. document.GetSignatures().Where(static s => !s.Contents.IsEmpty).Select(static s => new PadesSignatureView
        {
            FieldName = s.FieldName,
            SubFilter = s.SubFilter ?? string.Empty,
            Contents = s.Contents,
            OpenSignedData = s.OpenSignedData,
            Position = s.ByteRange is { Count: 4 } r ? r[2] : long.MaxValue,
        }),
    ];
}
