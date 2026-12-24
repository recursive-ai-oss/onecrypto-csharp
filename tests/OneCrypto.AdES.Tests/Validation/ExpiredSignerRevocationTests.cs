using System.Security.Cryptography;
using RecursiveAI.OneCrypto.AdES.Validation;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.X509;
using static RecursiveAI.OneCrypto.AdES.Tests.Validation.ProcessKit;

namespace RecursiveAI.OneCrypto.AdES.Tests.Validation;

// EN 319 102-1 §5.6.2.2.4: a signer that has expired is judged with revocation data issued after the signature was proven to exist and before the expiry.
public class ExpiredSignerRevocationTests
{
    private static readonly byte[] Content = "the signed document"u8.ToArray();
    private static readonly ProcessKit Kit = Shared;
    private static readonly DateTimeOffset Now = At(2026, 6, 1);

    private static (Certificate Cert, RSA Key) Expired() => Kit.Signer(At(2024, 5, 1), TimeSpan.FromDays(366));

    // The signer expired in May 2025. The signature is stamped on 2 June 2024; <paramref name="archivedAt"/> adds an archive time-stamp over the data.
    private static SignatureValidationResult Validate(Certificate cert, RSA key, RevocationData? embedded, DateTimeOffset? archivedAt = null, RevocationData? supplied = null)
    {
        SignatureValidationInput input = Signature(cert, key, Content, [Kit.Intermediate.Certificate], revocation: embedded, stampsFor: v =>
        {
            TimeStampEvidence sig = Kit.Stamp("sigts", TimeStampKind.Signature, v, At(2024, 6, 2));
            return archivedAt is { } at
                ? [sig, Kit.Stamp("archive", TimeStampKind.Archive, [.. v, .. sig.Token.ToArray()], at, coversData: true, coversPrevious: true)]
                : [sig];
        });
        var policy = new ValidationPolicy { TrustSource = Kit.Trust, ExtraRevocation = supplied };
        return SignatureValidator.Validate(input, policy, Now);
    }

    // The lists the CA publishes today: they no longer speak for the expired signer, and serve for the CA certificates and the time-stamp authority.
    private static RevocationData Today => Kit.Crls(Now.AddDays(-1));

    private static void AssertValid(SignatureValidationResult r) => Assert.True(r.IsValid, r.ToString());

    private static void AssertNotValid(SignatureValidationResult r) => Assert.False(r.IsValid, r.ToString());

    [Fact]
    public void EmbeddedDataFromWhileTheSignerWasValidKeepsTheSignatureValid()
    {
        var (cert, key) = Expired();
        AssertValid(Validate(cert, key, Kit.Crls(At(2024, 6, 3)), supplied: Today));
        AssertValid(Validate(cert, key, Kit.Crls(At(2024, 6, 3)), At(2024, 6, 4), Today));
    }

    [Fact]
    public void SuppliedDataFromWhileTheSignerWasValidServesAsWell()
    {
        var (cert, key) = Expired();
        RevocationData then = Kit.Crls(At(2024, 6, 3));
        AssertValid(Validate(cert, key, null, supplied: new RevocationData { Crls = [.. then.Crls, .. Today.Crls] }));
    }

    [Fact]
    public void DataIssuedBeforeTheSignatureWasProvenToExistIsNotEnough()
    {
        var (cert, key) = Expired();
        var embedded = new RevocationData { Crls = [Kit.Crls(At(2024, 6, 1)).Crls[0], Kit.Crls(At(2024, 6, 3)).Crls[1]] };
        AssertNotValid(Validate(cert, key, embedded, supplied: Today));
    }

    [Fact]
    public void DataIssuedAfterTheExpiryIsNotEnough()
    {
        var (cert, key) = Expired();
        AssertNotValid(Validate(cert, key, Today));
        AssertNotValid(Validate(cert, key, null, supplied: Today));
    }

    [Fact]
    public void ARevocationInTheDataIsNotPassedOver()
    {
        var (cert, key) = Expired();
        AssertNotValid(Validate(cert, key, Kit.Crls(At(2024, 6, 3), At(2024, 6, 1), RevocationReason.KeyCompromise, cert), supplied: Today));
    }

    [Fact]
    public void ARevocationInNewerSuppliedDataStillCounts()
    {
        var (cert, key) = Expired();
        RevocationData revoked = Kit.Crls(Now.AddDays(-1), At(2024, 6, 1), RevocationReason.KeyCompromise, cert);
        AssertNotValid(Validate(cert, key, Kit.Crls(At(2024, 6, 3)), supplied: revoked));
        RevocationData held = Kit.Crls(At(2024, 9, 1), At(2024, 6, 1), RevocationReason.CertificateHold, cert);
        AssertNotValid(Validate(cert, key, Kit.Crls(At(2024, 6, 3)), supplied: held));
    }
}
