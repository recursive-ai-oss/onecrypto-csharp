using System.Security.Cryptography;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Online.Enrollment;

namespace OneCrypto.Online.Tests.Enrollment;

/// <summary>The client sessions that run twice: against Pebble (recording them) and against the recording (replaying them offline). Both use the same generated test keys.</summary>
internal static class AcmeScenarios
{
    public static AcmeChallengeResponder NoOp() => AcmeChallengeResponder.Http01((_, _) => ValueTask.CompletedTask);

    public static async Task IssueRenewRevokeAsync(Uri directory, AcmeOptions options)
    {
        using ISigningKey account = TestKeys.Load("account");
        using ISigningKey certKey = TestKeys.Load("cert");
        using var client = new AcmeClient(directory, account, options);
        AcmeAccount acct = await client.NewAccountAsync(new AcmeAccountRequest { Contacts = ["mailto:test@example.org"], TermsOfServiceAgreed = true });
        Assert.Equal("valid", acct.Status);

        AcmeCertificateResult r = await client.ObtainCertificateAsync([AcmeIdentifier.Dns("one.example.test"), AcmeIdentifier.Dns("two.example.test")], certKey, NoOp());
        Certificate cert = r.Chain.EndEntity;
        Assert.True(cert.PublicKey.Equals(certKey.PublicKey));
        Assert.True(r.Chain.Certificates.Count >= 2);
        Assert.Contains(cert.SubjectAlternativeName!.Names, static n => n.ToString() == "DNS:one.example.test");

        // The chain is the CA's own: the end-entity certificate verifies under the intermediate it sent.
        Assert.True(cert.VerifySignature(r.Chain.Certificates[1]).IsValid);

        AcmeRenewalInfo? info = await client.GetRenewalInfoAsync(cert);
        Assert.NotNull(info);
        Assert.True(info.End >= info.Start);

        // A renewal order that names the old certificate (RFC 9773 §5).
        using ISigningKey newKey = TestKeys.Load("cert2");
        AcmeCertificateResult renewed = await client.ObtainCertificateAsync([AcmeIdentifier.Dns("one.example.test")], newKey, NoOp(), AcmeClient.CertificateId(cert));
        Assert.NotNull(renewed.Chain.EndEntity);

        await client.RevokeCertificateAsync(cert, AcmeRevocationReason.KeyCompromise);
        EnrollmentException again = await Assert.ThrowsAsync<EnrollmentException>(async () => await client.RevokeCertificateAsync(cert, AcmeRevocationReason.KeyCompromise));
        Assert.Equal("urn:ietf:params:acme:error:alreadyRevoked", again.ProblemType);

        // Revocation signed by the certificate's own key, no account (RFC 8555 §7.6).
        await client.RevokeCertificateAsync(renewed.Chain.EndEntity, AcmeRevocationReason.Superseded, newKey);
    }

    public static async Task ExternalAccountBindingAsync(Uri directory, AcmeOptions options, byte[] macKey)
    {
        using ISigningKey account = TestKeys.Load("account");
        using var client = new AcmeClient(directory, account, options);
        AcmeDirectory dir = await client.GetDirectoryAsync();
        Assert.True(dir.ExternalAccountRequired);
        EnrollmentException refused = await Assert.ThrowsAsync<EnrollmentException>(async () => await client.NewAccountAsync(new AcmeAccountRequest { TermsOfServiceAgreed = true }));
        Assert.Equal("urn:ietf:params:acme:error:externalAccountRequired", refused.ProblemType);
        AcmeAccount a = await client.NewAccountAsync(new AcmeAccountRequest { TermsOfServiceAgreed = true, ExternalAccountKeyId = PebbleHarness.EabKeyId, ExternalAccountMacKey = macKey });
        Assert.Equal("valid", a.Status);

        using ISigningKey other = TestKeys.Load("other");
        using var bad = new AcmeClient(directory, other, options);
        EnrollmentException wrong = await Assert.ThrowsAsync<EnrollmentException>(async () =>
            await bad.NewAccountAsync(new AcmeAccountRequest { TermsOfServiceAgreed = true, ExternalAccountKeyId = PebbleHarness.EabKeyId, ExternalAccountMacKey = RandomNumberGenerator.GetBytes(32) }));
        Assert.Equal(EnrollmentFailure.Rejected, wrong.Failure);
    }

    public static async Task RolloverAsync(Uri directory, AcmeOptions options)
    {
        using ISigningKey oldKey = TestKeys.Load("account");
        using ISigningKey newKey = TestKeys.Load("account2");
        using var client = new AcmeClient(directory, oldKey, options);
        AcmeAccount a = await client.NewAccountAsync(new AcmeAccountRequest { TermsOfServiceAgreed = true });
        await client.ChangeAccountKeyAsync(newKey);
        Assert.Equal("valid", (await client.GetAccountAsync()).Status);

        // Looking the account up with the new key finds the same account; with the old key there is none.
        using var viaNew = new AcmeClient(directory, newKey, options);
        Assert.Equal(a.Location, (await viaNew.NewAccountAsync(new AcmeAccountRequest { OnlyReturnExisting = true })).Location);
        using var viaOld = new AcmeClient(directory, oldKey, options);
        EnrollmentException none = await Assert.ThrowsAsync<EnrollmentException>(async () => await viaOld.NewAccountAsync(new AcmeAccountRequest { OnlyReturnExisting = true }));
        Assert.Equal("urn:ietf:params:acme:error:accountDoesNotExist", none.ProblemType);

        Assert.Equal("deactivated", (await client.DeactivateAccountAsync()).Status);
    }

    public static async Task SingleOrderAsync(Uri directory, AcmeOptions options, string name, AcmeChallengeResponder responder, Action<AcmeCertificateChain> check)
    {
        using ISigningKey account = TestKeys.Load("account");
        using ISigningKey certKey = TestKeys.Load("cert");
        using var client = new AcmeClient(directory, account, options);
        await client.NewAccountAsync(new AcmeAccountRequest { TermsOfServiceAgreed = true });
        AcmeCertificateResult r = await client.ObtainCertificateAsync([AcmeIdentifier.Dns(name), .. name.StartsWith('*') ? [AcmeIdentifier.Dns(name[2..])] : Array.Empty<AcmeIdentifier>()], certKey, responder);
        check(r.Chain);
    }
}
