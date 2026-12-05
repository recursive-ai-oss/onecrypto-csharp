using System.Security.Cryptography;
using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto.AdES.Cades;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Wire.Cms;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.Tests.Cades;

/// <summary>Our CAdES signatures checked by <c>openssl cms</c> and <c>openssl ts</c> as black boxes, and OpenSSL-made CMS raised by us.</summary>
public class CadesOpenSslTests
{
    private static readonly AdesKit Kit = AdesKit.Shared;
    private static readonly byte[] Content = "OpenSSL interop body, with a newline\n"u8.ToArray();

    private static string Dir(string name)
    {
        string d = Path.Combine(OpenSslTool.TempDir("cades"), name + "-" + Guid.NewGuid().ToString("N")[..6]);
        Directory.CreateDirectory(d);
        File.WriteAllText(Path.Combine(d, "root.pem"), Kit.Root.Certificate.ToPem());
        File.WriteAllText(Path.Combine(d, "chain.pem"), Kit.Intermediate.Certificate.ToPem());
        File.WriteAllBytes(Path.Combine(d, "data.bin"), Content);
        return d;
    }

    private static (int Code, string Output) Verify(string dir, string sig, string content = "data.bin") => OpenSslTool.RunIn(dir, "cms", "-verify", "-inform", "DER", "-in", sig, "-content", content, "-binary",
        "-CAfile", "root.pem", "-certfile", "chain.pem", "-purpose", "any", "-attime", Kit.Now.AddMinutes(5).ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture), "-out", "out.bin");

    [Theory]
    [InlineData(KeyKind.Rsa2048, CadesLevel.Basic)]
    [InlineData(KeyKind.Rsa2048, CadesLevel.Timestamped)]
    [InlineData(KeyKind.P256, CadesLevel.Basic)]
    [InlineData(KeyKind.P256, CadesLevel.Timestamped)]
    [InlineData(KeyKind.Ed25519, CadesLevel.Basic)]
    public void OpenSslVerifiesTheCmsLevelOfOurDetachedSignatures(KeyKind kind, CadesLevel level)
    {
        OpenSslTool.RequireOrSkip();
        if (kind == KeyKind.Ed25519)
        {
            OpenSslTool.RequireOrSkip(3, 5, "EdDSA in CMS with signed attributes");
        }

        CadesSignOptions o = new() { Level = level, SigningTime = Kit.Now, Detached = true, Certificates = Kit.Chain, Timestamp = level >= CadesLevel.Timestamped ? Kit.Tsa(Kit.Now) : null };
        SignedData cms = CadesSigner.Sign(Content, CadesRoundTripTests.Spec(kind), o);
        string dir = Dir($"{kind}-{level}");
        File.WriteAllBytes(Path.Combine(dir, "sig.der"), cms.Encoded.ToArray());
        (int code, string output) = Verify(dir, "sig.der");
        Assert.True(code == 0, "openssl cms -verify: " + output);

        // The same signature over different content is refused.
        File.WriteAllBytes(Path.Combine(dir, "other.bin"), [.. Content, (byte)'!']);
        Assert.NotEqual(0, Verify(dir, "sig.der", "other.bin").Code);

        if (level >= CadesLevel.Timestamped)
        {
            // EN 319 122-1 §5.3: the token's imprint is the hash of the signature value.
            byte[] token = cms.Signers[0].FindUnsigned(CmsOids.SignatureTimeStampToken)!.Values[0].ToArray();
            File.WriteAllBytes(Path.Combine(dir, "ts.der"), token);
            string digest = Convert.ToHexString(SHA256.HashData(cms.Signers[0].Signature.Span));
            (int tsCode, string tsOut) = OpenSslTool.RunIn(dir, "ts", "-verify", "-in", "ts.der", "-token_in", "-digest", digest, "-CAfile", "root.pem", "-untrusted", "chain.pem", "-attime", Kit.Now.AddMinutes(5).ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture));
            Assert.True(tsCode == 0, "openssl ts -verify: " + tsOut);
        }
    }

    [Fact]
    public void AnArchiveTimeStampTokenIsAValidRfc3161TokenOverTheImprintInput()
    {
        OpenSslTool.RequireOrSkip();
        CadesSignOptions o = new()
        {
            Level = CadesLevel.LongTermArchive, SigningTime = Kit.Now, Detached = true, Certificates = Kit.Chain, Timestamp = Kit.Tsa(Kit.Now),
            ValidationData = Kit.Validation(Kit.Now, CadesRoundTripTests.Revocation()),
        };
        SignedData cms = CadesSigner.Sign(Content, CadesRoundTripTests.Spec(KeyKind.P256), o);
        string dir = Dir("lta");
        File.WriteAllBytes(Path.Combine(dir, "sig.der"), cms.Encoded.ToArray());
        (int code, string output) = Verify(dir, "sig.der");
        Assert.True(code == 0, "openssl cms -verify of the B-LTA message: " + output);

        SignerInfo si = cms.Signers[0];
        CmsAttributeEntry ats = si.FindUnsigned(CadesOids.ArchiveTimeStampV3)!;
        SignedData token = SignedData.Parse(ats.Values[0]);
        byte[] index = token.Signers[0].FindUnsigned(CadesOids.AtsHashIndexV3)!.Values[0].ToArray();
        byte[] imprintInput = CadesArchiveProbe.ImprintInput(cms, si, SHA256.HashData(Content), index);
        File.WriteAllBytes(Path.Combine(dir, "ats.der"), ats.Values[0].ToArray());
        (int tsCode, string tsOut) = OpenSslTool.RunIn(dir, "ts", "-verify", "-in", "ats.der", "-token_in", "-digest", Convert.ToHexString(SHA256.HashData(imprintInput)), "-CAfile", "root.pem", "-untrusted", "chain.pem",
            "-attime", Kit.Now.AddMinutes(5).ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture));
        Assert.True(tsCode == 0, "openssl ts -verify of the archive time-stamp: " + tsOut);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ACmsMadeByOpenSslIsRaisedToLtaAndStillVerifiesInOpenSsl(bool cadesFlag)
    {
        OpenSslTool.RequireOrSkip();
        using var rsa = RSA.Create(2048);
        ISigningKey key = PrivateKey.FromRsa(rsa, ownsKey: false);
        Certificate cert = Kit.Intermediate.Issue(key.PublicKey, DistinguishedName.Create((KnownOids.CommonName, "OpenSSL made")), new CertificateIssueOptions
        {
            Profile = CertificateProfile.SMime, NotBefore = Kit.Now.AddDays(-30), Validity = TimeSpan.FromDays(300), SubjectAlternativeNames = [GeneralName.Email("o@example.test")],
        });
        string dir = Dir("ossl-" + cadesFlag);
        File.WriteAllText(Path.Combine(dir, "cert.pem"), cert.ToPem());
        File.WriteAllText(Path.Combine(dir, "key.pem"), rsa.ExportPkcs8PrivateKeyPem());
        var args = new List<string> { "cms", "-sign", "-binary", "-in", "data.bin", "-signer", "cert.pem", "-inkey", "key.pem", "-certfile", "chain.pem", "-outform", "DER", "-out", "made.der", "-md", "sha256" };
        if (cadesFlag)
        {
            args.Add("-cades");
        }

        (int sc, string so) = OpenSslTool.RunIn(dir, [.. args]);
        Assert.True(sc == 0, "openssl cms -sign: " + so);

        byte[] made = File.ReadAllBytes(Path.Combine(dir, "made.der"));
        SignedData parsed = SignedData.Parse(made);
        Assert.Equal(cadesFlag ? CadesLevel.Basic : CadesLevel.None, CadesReader.LevelOf(parsed, parsed.Signers[0]));

        SignedData lta = CadesAugmenter.Augment(parsed, new CadesAugmentOptions
        {
            Timestamp = Kit.Tsa(Kit.Now),
            ValidationData = Kit.Validation(Kit.Now, AdesKit.Merge(Kit.Crls(Kit.Now), Kit.Ocsp(Kit.Now, cert, Kit.TsaCertificate))),
        });
        Assert.NotNull(lta.Signers[0].FindUnsigned(CadesOids.ArchiveTimeStampV3));
        Assert.Equal(parsed.Signers[0].SignedAttributesEncoded.ToArray(), lta.Signers[0].SignedAttributesEncoded.ToArray());
        Assert.Equal(parsed.Signers[0].Signature.ToArray(), lta.Signers[0].Signature.ToArray());

        File.WriteAllBytes(Path.Combine(dir, "lta.der"), lta.Encoded.ToArray());
        (int code, string output) = OpenSslTool.RunIn(dir, "cms", "-verify", "-inform", "DER", "-in", "lta.der", "-content", "data.bin", "-binary", "-CAfile", "root.pem", "-certfile", "chain.pem", "-purpose", "any", "-attime",
            Kit.Now.AddMinutes(5).ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture), "-out", "out.bin");
        Assert.True(code == 0, "openssl cms -verify of the augmented message: " + output);
        Assert.Equal(Content, File.ReadAllBytes(Path.Combine(dir, "out.bin")));

        CadesReport report = CadesVerifier.Verify(lta, Kit.Verify(Kit.Now.AddDays(1), detached: Content));
        Assert.True(report.Verdict == CadesVerdict.Valid, Describe.Why(report));
    }
}

/// <summary>The archive time-stamp's imprint input rebuilt with the BCL's AsnReader, so the test does not lean on the library's own slicing.</summary>
internal static class CadesArchiveProbe
{
    public static byte[] ImprintInput(SignedData cms, SignerInfo si, byte[] contentHash, byte[] hashIndex)
    {
        byte[] type = RecursiveAI.OneCrypto.Asn1.DerWriter.Oid(cms.EncapsulatedContentType);
        var outer = new System.Formats.Asn1.AsnReader(si.Encoded, System.Formats.Asn1.AsnEncodingRules.BER);
        System.Formats.Asn1.AsnReader seq = outer.ReadSequence();
        var fields = new List<byte>();
        while (seq.HasData)
        {
            ReadOnlyMemory<byte> field = seq.ReadEncodedValue();

            // version, sid, digestAlgorithm, [0] signedAttrs, signatureAlgorithm, signature; the [1] unsignedAttrs is not covered (§5.5.3 step 3).
            if (field.Span[0] != 0xA1)
            {
                fields.AddRange(field.ToArray());
            }
        }

        return [.. type, .. contentHash, .. fields, .. hashIndex];
    }
}
