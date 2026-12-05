using OnePdf;
using RecursiveAI.OneCrypto.AdES.Validation;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.Tests.Pades;

public class PadesMapperTests
{
    private static string Fixture(string name, [System.Runtime.CompilerServices.CallerFilePath] string here = "") =>
        Path.GetFullPath(Path.Combine(Path.GetDirectoryName(here)!, "..", "..", "..", "testdata", "scan", "pdf", name));

    [Fact]
    public void ASignedPdfMapsToAnInputWhoseSignatureAndByteRangeVerify()
    {
        using PdfDocument doc = PdfDocument.Open(File.ReadAllBytes(Fixture("signed-rsa2048.pdf")));
        IReadOnlyList<SignatureValidationInput> inputs = PadesMapper.ToInputs(doc);
        SignatureValidationInput input = Assert.Single(inputs);
        Assert.Equal(SignatureFormat.PAdES, input.Format);

        // The fixture's chain is not ours to trust; trusting its own top certificate lets the cryptographic building blocks speak.
        Certificate top = input.CandidateCertificates.First(c => c.IsSelfIssued);
        var policy = new ValidationPolicy { TrustSource = StaticTrustSource.FromCertificates("fixture", [top]), Revocation = RevocationScope.None, Crypto = CryptoPolicy.Permissive };
        SignatureValidationResult r = SignatureValidator.Validate(input, policy, new DateTimeOffset(2026, 12, 5, 0, 0, 0, TimeSpan.Zero));
        Assert.Contains(r.BuildingBlocks, b => b.Name == "CryptographicVerification" && b.Indication == ValidationIndication.TotalPassed);
        Assert.Contains(r.BuildingBlocks, b => b.Name == "IdentificationOfTheSigningCertificate" && b.Indication == ValidationIndication.TotalPassed);
    }
}
