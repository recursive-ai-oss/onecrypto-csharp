using System.Security.Cryptography;
using RecursiveAI.OneCrypto.AdES.Validation;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Tsp;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.X509;
using static RecursiveAI.OneCrypto.AdES.Tests.Validation.ProcessKit;

namespace RecursiveAI.OneCrypto.AdES.Tests.Validation;

// Cases written against the text of EN 319 102-1 (V1.4.1): §5.3 basic signatures, §5.5 with time, §5.6 long-term, and the sub-indications of §5.1.3.
public class SignatureValidatorTests
{
    private static readonly byte[] Content = "the signed document"u8.ToArray();
    private static readonly ProcessKit Kit = Shared;

    private static ValidationPolicy Policy(CryptoPolicy? crypto = null) => new() { TrustSource = Kit.Trust, Crypto = crypto ?? CryptoPolicy.Standard };

    private static Certificate[] Chain => [Kit.Intermediate.Certificate];

    // SHA-1 acceptable until the start of 2025, so a 2024 signature is fine then and weak by the validation time.
    private static CryptoPolicy Sha1EndsIn2025() => CryptoPolicy.Standard with
    {
        HashRules = [new AlgorithmRule("SHA-1", At(2020, 1, 1), At(2025, 1, 1), true, "test rule")],
    };

    [Fact]
    public void AValidBasicSignaturePasses()
    {
        var (cert, key) = Kit.Signer(At(2024, 1, 1), TimeSpan.FromDays(700));
        DateTimeOffset now = At(2025, 6, 1);
        var input = Signature(cert, key, Content, Chain, revocation: Kit.Crls(now.AddDays(-1)));
        SignatureValidationResult r = SignatureValidator.Validate(input, Policy(), now);
        Assert.Equal(ValidationIndication.TotalPassed, r.Indication);
        Assert.Equal(ValidationProcess.Basic, r.Process);
        Assert.Equal(SignatureLevel.BaselineB, r.Level);
        Assert.Contains(r.BuildingBlocks, b => b.Name == "CryptographicVerification" && b.Indication == ValidationIndication.TotalPassed);
    }

    [Fact]
    public void MissingRevocationDataIsIndeterminateNeverPassed()
    {
        var (cert, key) = Kit.Signer(At(2024, 1, 1), TimeSpan.FromDays(700));
        var input = Signature(cert, key, Content, Chain);
        SignatureValidationResult r = SignatureValidator.Validate(input, Policy(), At(2025, 6, 1));
        Assert.Equal(ValidationIndication.Indeterminate, r.Indication);
        Assert.Equal(ValidationSubIndication.TryLater, r.SubIndication);
    }

    [Fact]
    public void AChangedSignedObjectIsAHashFailure()
    {
        var (cert, key) = Kit.Signer(At(2024, 1, 1), TimeSpan.FromDays(700));
        SignatureValidationInput good = Signature(cert, key, Content, Chain, revocation: Kit.Crls(At(2025, 5, 31)));
        byte[] other = System.Security.Cryptography.SHA256.HashData("another document"u8);
        var input = Copy(good, references: [new SignedDataReference { Name = "content", DigestAlgorithm = HashAlgorithmName.SHA256, DeclaredDigest = good.References[0].DeclaredDigest, ComputedDigest = other }]);
        SignatureValidationResult r = SignatureValidator.Validate(input, Policy(), At(2025, 6, 1));
        Assert.Equal(ValidationIndication.TotalFailed, r.Indication);
        Assert.Equal(ValidationSubIndication.HashFailure, r.SubIndication);
    }

    [Fact]
    public void ABadSignatureValueIsACryptoFailure()
    {
        var (cert, key) = Kit.Signer(At(2024, 1, 1), TimeSpan.FromDays(700));
        SignatureValidationInput good = Signature(cert, key, Content, Chain, revocation: Kit.Crls(At(2025, 5, 31)));
        byte[] value = good.Signature.Value.ToArray();
        value[10] ^= 1;
        var input = Copy(good, signature: new SignatureCrypto { SignedBytes = good.Signature.SignedBytes, Algorithm = good.Signature.Algorithm, Value = value });
        SignatureValidationResult r = SignatureValidator.Validate(input, Policy(), At(2025, 6, 1));
        Assert.Equal(ValidationSubIndication.SigCryptoFailure, r.SubIndication);
        Assert.Equal(ValidationIndication.TotalFailed, r.Indication);
    }

    [Fact]
    public void AnUnresolvedReferenceIsSignedDataNotFound()
    {
        var (cert, key) = Kit.Signer(At(2024, 1, 1), TimeSpan.FromDays(700));
        SignatureValidationInput good = Signature(cert, key, Content, Chain, revocation: Kit.Crls(At(2025, 5, 31)));
        var input = Copy(good, references: [new SignedDataReference { Name = "detached.bin", DigestAlgorithm = HashAlgorithmName.SHA256, DeclaredDigest = good.References[0].DeclaredDigest, UnresolvedReason = "not supplied" }]);
        SignatureValidationResult r = SignatureValidator.Validate(input, Policy(), At(2025, 6, 1));
        Assert.Equal(ValidationSubIndication.SignedDataNotFound, r.SubIndication);
        Assert.False(r.IsValid);
    }

    [Fact]
    public void ASignatureCoveringNothingOrOnlyItsPropertiesIsAFormatFailure()
    {
        var (cert, key) = Kit.Signer(At(2024, 1, 1), TimeSpan.FromDays(700));
        SignatureValidationInput good = Signature(cert, key, Content, Chain);
        var none = Copy(good, references: []);
        Assert.Equal(ValidationSubIndication.FormatFailure, SignatureValidator.Validate(none, Policy(), At(2025, 6, 1)).SubIndication);
        SignedDataReference r0 = good.References[0];
        var propsOnly = Copy(good, references: [new SignedDataReference { Name = "props", Kind = SignedDataReferenceKind.SignedProperties, DigestAlgorithm = r0.DigestAlgorithm, DeclaredDigest = r0.DeclaredDigest, ComputedDigest = r0.ComputedDigest }]);
        Assert.Equal(ValidationSubIndication.FormatFailure, SignatureValidator.Validate(propsOnly, Policy(), At(2025, 6, 1)).SubIndication);
        var fatal = Copy(good, findings: [new FormatFinding("xml.wrapping", "a signed element was moved", "test")]);
        Assert.Equal(ValidationSubIndication.FormatFailure, SignatureValidator.Validate(fatal, Policy(), At(2025, 6, 1)).SubIndication);
    }

    [Fact]
    public void AReferenceToAnotherCertificateMeansNoSigningCertificateFound()
    {
        var (cert, key) = Kit.Signer(At(2024, 1, 1), TimeSpan.FromDays(700));
        var (other, _) = Kit.Signer(At(2024, 1, 1), TimeSpan.FromDays(700), "Other");
        SignatureValidationInput good = Signature(cert, key, Content, Chain);
        var input = Copy(good, signingCertificate: new SigningCertificateReference { DigestAlgorithm = HashAlgorithmName.SHA256, CertificateDigest = other.ComputeFingerprint(HashAlgorithmName.SHA256) });
        Assert.Equal(ValidationSubIndication.NoSigningCertificateFound, SignatureValidator.Validate(input, Policy(), At(2025, 6, 1)).SubIndication);
    }

    [Fact]
    public void AnExpiredSigningCertificateIsOutOfBoundsWithoutATimeStampAndRescuedByOne()
    {
        // §5.2.6.4 step 7, then §5.5: a signature time-stamp from while the certificate was valid is a proof of existence.
        var (cert, key) = Kit.Signer(At(2024, 1, 1), TimeSpan.FromDays(366));
        DateTimeOffset now = At(2026, 6, 1);
        RevocationData crls = Kit.CrlsKeepingExpired(At(2026, 5, 30));
        SignatureValidationInput bare = Signature(cert, key, Content, Chain, revocation: crls);
        SignatureValidationResult none = SignatureValidator.Validate(bare, Policy(), now);
        Assert.Equal(ValidationIndication.Indeterminate, none.Indication);
        Assert.True(none.SubIndication is ValidationSubIndication.OutOfBoundsNoPoe or ValidationSubIndication.OutOfBoundsNotRevoked, none.ToString());

        SignatureValidationInput stamped = Signature(cert, key, Content, Chain, revocation: crls, stampsFor: v => [Kit.Stamp("sigts", TimeStampKind.Signature, v, At(2024, 6, 2))]);
        SignatureValidationResult r = SignatureValidator.Validate(stamped, Policy(), now);
        Assert.Equal(ValidationIndication.TotalPassed, r.Indication);
        Assert.Equal(ValidationProcess.WithTime, r.Process);
        Assert.Equal(At(2024, 6, 2), r.ControlTime);
        Assert.Equal(SignatureLevel.BaselineLT, r.Level);

        // The same time-stamp does nothing when the process is the basic one.
        Assert.Equal(ValidationIndication.Indeterminate, SignatureValidator.Validate(stamped, Policy(), now, ValidationProcess.Basic).Indication);
    }

    [Fact]
    public void RevocationDataSuppliedToTheValidationDoesNotRaiseTheLevel()
    {
        var (cert, key) = Kit.Signer(At(2024, 1, 1), TimeSpan.FromDays(825));
        SignatureValidationInput input = Signature(cert, key, Content, Chain, stampsFor: v => [Kit.Stamp("sigts", TimeStampKind.Signature, v, At(2024, 6, 2))]);
        var policy = new ValidationPolicy { TrustSource = Kit.Trust, ExtraRevocation = Kit.Crls(At(2024, 7, 1)) };
        SignatureValidationResult r = SignatureValidator.Validate(input, policy, At(2024, 7, 2));
        Assert.True(r.IsValid, r + " " + r.Reason);
        Assert.Equal(SignatureLevel.BaselineT, r.Level);
    }

    [Fact]
    public void ATimeStampAfterTheCertificateExpiredProvesTheSignatureIsExpired()
    {
        var (cert, key) = Kit.Signer(At(2024, 1, 1), TimeSpan.FromDays(366));
        SignatureValidationInput stamped = Signature(cert, key, Content, Chain, revocation: Kit.Crls(At(2026, 5, 30)), stampsFor: v => [Kit.Stamp("sigts", TimeStampKind.Signature, v, At(2025, 6, 2))]);
        SignatureValidationResult r = SignatureValidator.Validate(stamped, Policy(), At(2026, 6, 1));
        Assert.Equal(ValidationIndication.TotalFailed, r.Indication);
        Assert.Equal(ValidationSubIndication.Expired, r.SubIndication);
    }

    [Fact]
    public void ARevokedCertificateIsNoPoeWithoutATimeStampPassesBeforeTheRevocationAndFailsOnlyWithAContentTimeStampAfterIt()
    {
        var (cert, key) = Kit.Signer(At(2024, 5, 1), TimeSpan.FromDays(825));
        DateTimeOffset now = At(2026, 6, 1);
        RevocationData crls = Kit.Crls(At(2026, 5, 30), At(2025, 3, 1), RevocationReason.Superseded, cert);
        SignatureValidationInput bare = Signature(cert, key, Content, Chain, revocation: crls);
        SignatureValidationResult none = SignatureValidator.Validate(bare, Policy(), now);
        Assert.Equal(ValidationSubIndication.RevokedNoPoe, none.SubIndication);
        Assert.Equal(ValidationIndication.Indeterminate, none.Indication);

        SignatureValidationInput before = Signature(cert, key, Content, Chain, revocation: crls, stampsFor: v => [Kit.Stamp("sigts", TimeStampKind.Signature, v, At(2024, 6, 2))]);
        Assert.Equal(ValidationIndication.TotalPassed, SignatureValidator.Validate(before, Policy(), now).Indication);

        // A signature time-stamp only bounds the signing time from above, so one dated after the revocation does not prove the signature is later than it (EN 319 102-1 section 5.3.4 step 2).
        SignatureValidationInput after = Signature(cert, key, Content, Chain, revocation: crls, stampsFor: v => [Kit.Stamp("sigts", TimeStampKind.Signature, v, At(2025, 6, 2))]);
        SignatureValidationResult f = SignatureValidator.Validate(after, Policy(), now);
        Assert.Equal(ValidationIndication.Indeterminate, f.Indication);
        Assert.Equal(ValidationSubIndication.RevokedNoPoe, f.SubIndication);

        // A content time-stamp precedes the signing, so one dated after the revocation does prove it.
        SignatureValidationInput content = Signature(cert, key, Content, Chain, revocation: crls, stampsFor: v => [Kit.Stamp("contentts", TimeStampKind.Content, v, At(2025, 6, 2), coversSignature: false)]);
        SignatureValidationResult c = SignatureValidator.Validate(content, Policy(), now);
        Assert.Equal(ValidationIndication.TotalFailed, c.Indication);
        Assert.Equal(ValidationSubIndication.Revoked, c.SubIndication);
    }

    [Fact]
    public void AKeyCompromiseRevocationIsNotRescuedByAnEarlierTimeStamp()
    {
        var (cert, key) = Kit.Signer(At(2024, 5, 1), TimeSpan.FromDays(825));
        RevocationData crls = Kit.Crls(At(2026, 5, 30), At(2025, 3, 1), RevocationReason.KeyCompromise, cert);
        SignatureValidationInput s = Signature(cert, key, Content, Chain, revocation: crls, stampsFor: v => [Kit.Stamp("sigts", TimeStampKind.Signature, v, At(2024, 6, 2))]);
        Assert.False(SignatureValidator.Validate(s, Policy(), At(2026, 6, 1)).IsValid);
    }

    [Fact]
    public void AWeakAlgorithmAfterItsCutoffNeedsATimeStampFromBeforeIt()
    {
        var (cert, key) = Kit.Signer(At(2024, 5, 1), TimeSpan.FromDays(825));
        DateTimeOffset now = At(2026, 6, 1);
        RevocationData crls = Kit.Crls(At(2026, 5, 30));
        SignatureValidationInput bare = Signature(cert, key, Content, Chain, HashAlgorithmName.SHA1, revocation: crls);
        SignatureValidationResult none = SignatureValidator.Validate(bare, Policy(Sha1EndsIn2025()), now);
        Assert.Equal(ValidationSubIndication.CryptoConstraintsFailureNoPoe, none.SubIndication);

        SignatureValidationInput stamped = Signature(cert, key, Content, Chain, HashAlgorithmName.SHA1, revocation: crls, stampsFor: v => [Kit.Stamp("sigts", TimeStampKind.Signature, v, At(2024, 6, 2))]);
        Assert.Equal(ValidationIndication.TotalPassed, SignatureValidator.Validate(stamped, Policy(Sha1EndsIn2025()), now).Indication);

        SignatureValidationInput late = Signature(cert, key, Content, Chain, HashAlgorithmName.SHA1, revocation: crls, stampsFor: v => [Kit.Stamp("sigts", TimeStampKind.Signature, v, At(2025, 6, 2))]);
        Assert.False(SignatureValidator.Validate(late, Policy(Sha1EndsIn2025()), now).IsValid);
    }

    [Fact]
    public void AnArchiveTimeStampKeepsASignatureTimeStampWhoseOwnAlgorithmExpired()
    {
        // The signature time-stamp's token is signed with SHA-384, which the test policy rejects from 2025. Without more, its proof is gone;
        // an archive time-stamp from 2024-12 (SHA-256) covering it proves the token existed while SHA-384 was acceptable (§5.6.2.2).
        var (cert, key) = Kit.Signer(At(2024, 5, 1), TimeSpan.FromDays(366));
        DateTimeOffset now = At(2026, 6, 1);
        // What was collected before the signer expired, and what the archive authority's status is read from today.
        RevocationData atSigning = Kit.Crls(At(2024, 11, 20));
        RevocationData today = Kit.Crls(At(2026, 5, 30));
        var crls = new RevocationData { Crls = [.. atSigning.Crls, .. today.Crls] };
        TimeStampAuthority weak = Kit.NewAuthority(HashAlgorithmName.SHA384);
        CryptoPolicy policy = CryptoPolicy.Standard with { HashRules = [new AlgorithmRule("SHA-384", At(2020, 1, 1), At(2025, 1, 1), true, "test rule")] };

        // The token imprint hash is SHA-256, the authority signs with RSA/SHA-384.
        SignatureValidationInput onlySig = Signature(cert, key, Content, Chain, revocation: crls, stampsFor: v => [Kit.Stamp("sigts", TimeStampKind.Signature, v, At(2024, 6, 2), weak)]);
        SignatureValidationResult withoutArchive = SignatureValidator.Validate(onlySig, Policy(policy), now);
        Assert.False(withoutArchive.IsValid, withoutArchive + " " + string.Join("; ", withoutArchive.TimeStamps.Select(t => $"{t.Name}:{t.Indication}/{t.SubIndication} {t.Reason} {t.ControlTime}")) + " " + withoutArchive.ControlTime);
        Assert.False(withoutArchive.TimeStamps[0].IsValid);

        SignatureValidationInput withArchive = Signature(cert, key, Content, Chain, revocation: crls, stampsFor: v =>
        {
            TimeStampEvidence sig = Kit.Stamp("sigts", TimeStampKind.Signature, v, At(2024, 6, 2), weak);
            TimeStampEvidence arch = Kit.Stamp("archive", TimeStampKind.Archive, [.. v, .. sig.Token.ToArray()], At(2024, 12, 1), coversData: true, coversPrevious: true);
            return [sig, arch];
        });
        SignatureValidationResult r = SignatureValidator.Validate(withArchive, Policy(policy), now);
        Assert.Equal(ValidationIndication.TotalPassed, r.Indication);
        Assert.Equal(ValidationProcess.LongTerm, r.Process);
        Assert.True(At(2024, 6, 2) == r.SignatureProofOfExistence, string.Join("; ", r.TimeStamps.Select(t => $"{t.Name}:{t.Indication}/{t.SubIndication} {t.Reason}")));
        Assert.Equal(SignatureLevel.BaselineLTA, r.Level);
    }

    [Fact]
    public void AContentTimeStampAfterTheSignatureTimeStampIsAnOrderFailure()
    {
        var (cert, key) = Kit.Signer(At(2024, 5, 1), TimeSpan.FromDays(825));
        RevocationData crls = Kit.Crls(At(2025, 5, 30));
        SignatureValidationInput s = Signature(cert, key, Content, Chain, revocation: crls, stampsFor: v =>
        [
            Kit.Stamp("content", TimeStampKind.Content, Content, At(2024, 8, 1), coversSignature: false),
            Kit.Stamp("sigts", TimeStampKind.Signature, v, At(2024, 6, 1)),
        ]);
        SignatureValidationResult r = SignatureValidator.Validate(s, Policy(), At(2025, 6, 1));
        Assert.Equal(ValidationSubIndication.TimestampOrderFailure, r.SubIndication);
        Assert.False(r.IsValid);
    }

    [Fact]
    public void ATimeStampOverOtherDataIsNotAProofOfExistence()
    {
        var (cert, key) = Kit.Signer(At(2024, 1, 1), TimeSpan.FromDays(366));
        SignatureValidationInput s = Signature(cert, key, Content, Chain, revocation: Kit.Crls(At(2026, 5, 30)), stampsFor: v => [Kit.Stamp("sigts", TimeStampKind.Signature, v, At(2024, 6, 2), stampedInstead: "something else"u8.ToArray())]);
        SignatureValidationResult r = SignatureValidator.Validate(s, Policy(), At(2026, 6, 1));
        Assert.False(r.IsValid);
        Assert.Equal(ValidationSubIndication.HashFailure, r.TimeStamps[0].SubIndication);
    }

    [Fact]
    public void ASignatureFromAnUntrustedRootHasNoChain()
    {
        var (cert, key) = Kit.Signer(At(2024, 1, 1), TimeSpan.FromDays(700));
        SignatureValidationInput s = Signature(cert, key, Content, Chain, revocation: Kit.Crls(At(2025, 5, 31)));
        var empty = new ValidationPolicy { TrustSource = new StaticTrustSource("none", []) };
        SignatureValidationResult r = SignatureValidator.Validate(s, empty, At(2025, 6, 1));
        Assert.Equal(ValidationIndication.Indeterminate, r.Indication);
        Assert.Equal(ValidationSubIndication.NoCertificateChainFound, r.SubIndication);
    }

    private static SignatureValidationInput Copy(SignatureValidationInput s, IReadOnlyList<SignedDataReference>? references = null, SignatureCrypto? signature = null, SigningCertificateReference? signingCertificate = null, IReadOnlyList<FormatFinding>? findings = null) => new()
    {
        Format = s.Format,
        Id = s.Id,
        References = references ?? s.References,
        Signature = signature ?? s.Signature,
        CandidateCertificates = s.CandidateCertificates,
        SigningCertificate = signingCertificate ?? s.SigningCertificate,
        TimeStamps = s.TimeStamps,
        ValidationData = s.ValidationData,
        FormatFindings = findings ?? s.FormatFindings,
    };
}
