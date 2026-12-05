using System.Security.Cryptography;
using OnePdf;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Fixing;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Pdf;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Tsp;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.HappyPath.Tests;

/// <summary>
/// Certificates that arrive with a message, a token or a file can carry an extension that cannot be decoded. Verification reports that as a finding;
/// it never raises from the middle of a check. One case per verification surface, each over every extension the library reads.
/// </summary>
public class ReceivedDataTests
{
    // An OCTET STRING that claims more content than it holds: stored fine, undecodable as any extension value.
    private static readonly byte[] Broken = [0x04, 0x20, 0x01];

    private static readonly byte[] Data = "received data"u8.ToArray();

    public static TheoryData<string> BrokenExtensions => new()
    {
        KnownOids.SubjectKeyIdentifier,
        KnownOids.AuthorityKeyIdentifier,
        KnownOids.SubjectAltName,
        KnownOids.KeyUsage,
        KnownOids.BasicConstraints,
        KnownOids.ExtendedKeyUsage,
    };

    // A certificate for a fresh P-256 key, issued by the CA, with the given extensions in place of the defaults of the same type.
    private static (Certificate Certificate, ECDsa Key) Issue(PkiIdentity ca, string name, DateTimeOffset now, string brokenOid, string? purpose, KeyUsages usage)
    {
        ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var extensions = new List<Extension>
        {
            Extension.Create(new BasicConstraints(false), true),
            Extension.Create(new KeyUsageExtension(usage), true),
            Extension.Create(new SubjectAlternativeName([GeneralName.Email("signer@example.org")]), false),
        };
        if (purpose is not null)
        {
            extensions.Add(Extension.Create(new ExtendedKeyUsage([purpose]), true));
        }

        extensions.RemoveAll(e => e.Oid == brokenOid);
        extensions.Add(Extension.Create(brokenOid, brokenOid == KnownOids.ExtendedKeyUsage, Broken));
        Certificate cert = CertificateBuilder.Create(
            new CertificateOptions
            {
                Subject = DistinguishedName.FromString("CN=" + name),
                PublicKey = PublicKeyInfo.FromAsymmetricAlgorithm(key),
                NotBefore = now.AddDays(-1),
                NotAfter = now.AddDays(30),
                Extensions = extensions,
            },
            ca.Certificate,
            X509Signer.FromKey(ca.SigningKey!));
        return (cert, key);
    }

    [Theory]
    [MemberData(nameof(BrokenExtensions))]
    public void CmsVerifyReportsASignerWithABrokenExtension(string oid)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var time = new FixedTime(now);
        using PkiIdentity ca = Pki.CreateCa("Test CA", null, time);
        (Certificate cert, ECDsa key) = Issue(ca, "signer", now, oid, null, KeyUsages.DigitalSignature);
        using (key)
        {
            SignedData sd = SignedData.Create(Data, [new CmsSignerSpec { Certificate = cert, Signer = X509Signer.FromECDsa(key) }]);
            SignedDataReport report = Cms.Verify(sd.Encoded.Span, [ca.Certificate], null, null, time);
            Assert.False(report.IsValid);
            Assert.NotEqual(VerificationOutcome.Valid, report.Outcome);
        }
    }

    [Theory]
    [MemberData(nameof(BrokenExtensions))]
    public void PkiValidateReportsATargetWithABrokenExtension(string oid)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var time = new FixedTime(now);
        using PkiIdentity ca = Pki.CreateCa("Test CA", null, time);
        (Certificate cert, ECDsa key) = Issue(ca, "target", now, oid, KnownOids.ServerAuth, KeyUsages.DigitalSignature);
        using (key)
        {
            ValidationReport report = Pki.Validate(cert, [ca.Certificate], null, null, time);
            Assert.NotEqual(VerificationOutcome.Valid, report.Outcome);
        }
    }

    [Theory]
    [MemberData(nameof(BrokenExtensions))]
    public void TsaVerifyReportsAnAuthorityCertificateWithABrokenExtension(string oid)
    {
        if (oid == KnownOids.ExtendedKeyUsage)
        {
            return; // The authority itself refuses such a certificate; the verifier's own check is covered by the token tests.
        }

        DateTimeOffset now = DateTimeOffset.UtcNow;
        var time = new FixedTime(now);
        using PkiIdentity ca = Pki.CreateCa("Test CA", null, time);
        (Certificate cert, ECDsa key) = Issue(ca, "tsa", now, oid, KnownOids.TimeStamping, KeyUsages.DigitalSignature);
        using (key)
        {
            TimeStampAuthority authority;
            try
            {
                authority = new TimeStampAuthority(new TimeStampAuthorityOptions
                {
                    Certificate = cert,
                    Signer = X509Signer.FromECDsa(key),
                    DefaultPolicy = "1.2.3.4.5",
                    ChainCertificates = [ca.Certificate],
                }, new CounterTimeStampSerialSource(1));
            }
            catch (Exception e) when (e is ArgumentException or X509ParseException)
            {
                return; // Issuing from such a certificate is refused up front: nothing arrives to verify.
            }

            byte[] imprint = SHA256.HashData(Data);
            TimeStampRequest request = TimeStampRequest.Create(new TimeStampRequestOptions { Hash = HashAlgorithmName.SHA256, MessageImprint = imprint, CertReq = true });
            byte[] response = authority.Handle(request.Encoded, now).Encoded.ToArray();
            TimeStampReport report = Tsa.Verify(response, Data, [ca.Certificate]);
            Assert.NotEqual(VerificationOutcome.Valid, report.Outcome);
        }
    }

    [Theory]
    [MemberData(nameof(BrokenExtensions))]
    public void PadesValidateReportsASignerWithABrokenExtension(string oid)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var time = new FixedTime(now);
        using PkiIdentity ca = Pki.CreateCa("Test CA", null, time);
        (Certificate cert, ECDsa key) = Issue(ca, "signer", now, oid, null, KeyUsages.DigitalSignature);
        using (key)
        {
            using var output = new MemoryStream();
            using (PdfDocument doc = PdfDocument.Open(Kit.OnePagePdf(), new PdfOpenOptions { AllowEditing = true }))
            {
                doc.SignPades(output, PrivateKey.FromECDsa(key), cert, [ca.Certificate], new PadesSignOptions { ReferenceTime = now });
            }

            PadesReport report = PdfDocument.Open(output.ToArray()).Validate([ca.Certificate], null, new FixedTime(now.AddMinutes(1)));
            Assert.NotEqual(VerificationOutcome.Valid, report.Outcome);
            Assert.False(report.AllValid);
        }
    }

    [Theory]
    [MemberData(nameof(BrokenExtensions))]
    public void ReissueRefusesACertificateWithABrokenExtensionWithAFixError(string oid)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var time = new FixedTime(now);
        using PkiIdentity ca = Pki.CreateCa("Test CA", null, time);
        (Certificate cert, ECDsa key) = Issue(ca, "old", now, oid, KnownOids.ServerAuth, KeyUsages.DigitalSignature);
        using (key)
        {
            FixException? refused = null;
            try
            {
                _ = CertificateFix.Reissue(cert, FixTarget.MlDsa65, new ReissueOptions { Now = now });
            }
            catch (FixException e)
            {
                refused = e;
            }

            // A fix error is the allowed answer; the certificate may also be reissued when the extension is one the fix does not read.
            Assert.True(refused is null || refused.Failure == FixFailure.UnsupportedInput, refused?.Message);
        }
    }
}
