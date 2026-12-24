using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.X509;
using OnePdf;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Policy;

namespace RecursiveAI.OneCrypto.Pdf.Tests;

// A PDF signature that names a 16384-bit RSA key, which not every platform imports: verification reports it and does not accept it.
public class LargeRsaKeyPdfTests
{
    private const int Bits = 16384;

    private static readonly DateTimeOffset Now = PadesKit.Shared.Now;

    // Nobody holds the private key: what it "signs" is noise of the right size.
    private sealed class Claiming(PublicKeyInfo key) : ISigningKey
    {
        public PublicKeyInfo PublicKey => key;

        public KeyCapabilities Capabilities => KeyCapabilities.Sign;

        public SignatureSpec DefaultSpec => SignatureSpec.RsaPkcs1(HashAlgorithmName.SHA256);

        public bool Supports(SignatureSpec spec) => spec.Kind == SignatureKind.RsaPkcs1;

        public byte[] Sign(ReadOnlySpan<byte> data, SignatureSpec spec) => Noise();

        public byte[] SignDigest(ReadOnlySpan<byte> digest, SignatureSpec spec) => Noise();

        public void Dispose()
        {
        }

        private static byte[] Noise()
        {
            byte[] s = RandomNumberGenerator.GetBytes(Bits / 8);
            s[0] = 0;
            return s;
        }
    }

    [Fact]
    public void TheSignatureIsReportedAndNotAccepted()
    {
        var w = new RecursiveAI.OneCrypto.Asn1.Asn1Writer();
        byte[] n = RandomNumberGenerator.GetBytes(Bits / 8);
        n[0] |= 0x80;
        n[^1] |= 1;
        w.PushSequence();
        w.WriteUnsignedInteger(n);
        w.WriteUnsignedInteger([1, 0, 1]);
        w.Pop();
        var spki = new RecursiveAI.OneCrypto.Asn1.Asn1Writer();
        spki.PushSequence();
        spki.PushSequence();
        spki.WriteObjectIdentifier(KnownOids.RsaEncryption);
        spki.WriteNull();
        spki.Pop();
        spki.WriteBitString(w.Encode());
        spki.Pop();
        PublicKeyInfo key = PublicKeyInfo.Parse(spki.Encode());
        using var caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Certificate ca = CertificateBuilder.CreateSelfSigned(
            new CertificateOptions { Subject = DistinguishedName.FromString("CN=CA"), NotBefore = Now.AddYears(-1), NotAfter = Now.AddYears(1) }, X509Signer.FromECDsa(caKey));
        Certificate certificate = CertificateBuilder.Create(
            new CertificateOptions { Subject = DistinguishedName.FromString("CN=large"), PublicKey = key, NotBefore = Now.AddYears(-1), NotAfter = Now.AddYears(1) }, ca, X509Signer.FromECDsa(caKey));
        using var claiming = new Claiming(key);
        byte[] pdf = PadesRoundTripTests.Sign(new TestSigner(certificate, claiming, [ca]), new PadesSignOptions { ReferenceTime = Now });

        PadesReport report = PadesVerifier.Verify(pdf, new PadesVerifyOptions { TrustAnchors = [TrustAnchor.FromCertificate(ca)], ReferenceTime = Now });

        Assert.False(Assert.Single(report.Signatures).IsValid);
        Assert.True(PdfDocument.TryOpen(pdf, out PdfDocument? document, out _));
        _ = document!.ValidateEtsiAt([ca], Now);
    }
}
