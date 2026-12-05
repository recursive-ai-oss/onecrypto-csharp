using System.Security.Cryptography;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.AzureKeyVault;
using RecursiveAI.OneCrypto.Keys;

namespace OneCrypto.AzureKeyVault.Tests;

/// <summary>What the service can answer besides success, and how each answer reaches the caller.</summary>
public class ErrorTests
{
    private static readonly SignatureSpec Pkcs1 = SignatureSpec.RsaPkcs1(HashAlgorithmName.SHA256);

    private static async Task<(FakeVault Vault, AzureKeyVaultKey Key)> Opened()
    {
        var vault = new FakeVault();
        vault.AddRsa("rsa", 2048);
        return (vault, await Kit.Open(vault, "rsa"));
    }

    [Fact]
    public async Task AMissingKeyIsKeyNotFound()
    {
        var vault = new FakeVault();
        AzureKeyVaultException e = await Assert.ThrowsAsync<AzureKeyVaultException>(() => Kit.Open(vault, "nothing-here"));
        Assert.Equal(AzureKeyVaultOutcome.KeyNotFound, e.Outcome);
        Assert.Equal(404, e.StatusCode);
        Assert.Equal("KeyNotFound", e.ErrorCode);
        Assert.IsAssignableFrom<CryptographicException>(e);
    }

    [Fact]
    public async Task AMissingKeyVersionIsKeyNotFoundToo()
    {
        var vault = new FakeVault();
        vault.AddRsa("rsa", 2048);
        var id = new Uri(vault.KeyUri("rsa") + "/00000000000000000000000000000000");
        AzureKeyVaultException e = await Assert.ThrowsAsync<AzureKeyVaultException>(() => AzureKeyVaultKeys.OpenAsync(id, new StaticCredential(), Kit.Options(vault)));
        Assert.Equal(AzureKeyVaultOutcome.KeyNotFound, e.Outcome);
    }

    [Fact]
    public async Task ForbiddenIsForbiddenAndIsNotRetried()
    {
        (FakeVault vault, AzureKeyVaultKey key) = await Opened();
        vault.FailNext("sign", 403, "Forbidden");
        AzureKeyVaultException e = Assert.Throws<AzureKeyVaultException>(() => key.Sign(Kit.Data, Pkcs1));
        Assert.Equal(AzureKeyVaultOutcome.Forbidden, e.Outcome);
        Assert.Equal(403, e.StatusCode);
        Assert.Single(vault.Calls, static c => c.EndsWith("/sign", StringComparison.Ordinal));
    }

    [Fact]
    public async Task AKeyWhoseOperationsWereNarrowedAfterOpeningIsForbiddenByTheService()
    {
        // The key is read with signing allowed; the service then refuses (the operations were changed in the meantime): the service's word stands.
        var vault = new FakeVault();
        vault.AddRsa("rsa", 2048);
        AzureKeyVaultKey key = await Kit.Open(vault, "rsa");
        vault.FailNext("sign", 403, "Forbidden");
        Assert.Equal(AzureKeyVaultOutcome.Forbidden, Assert.Throws<AzureKeyVaultException>(() => key.Sign(Kit.Data, Pkcs1)).Outcome);
    }

    [Fact]
    public async Task AnExpiredOrRefusedTokenIsUnauthenticated()
    {
        (FakeVault vault, AzureKeyVaultKey key) = await Opened();
        vault.FailNext("sign", 401, "Unauthorized", times: 1);
        AzureKeyVaultException e = Assert.Throws<AzureKeyVaultException>(() => key.Sign(Kit.Data, Pkcs1));
        Assert.Equal(AzureKeyVaultOutcome.Unauthenticated, e.Outcome);
    }

    [Fact]
    public async Task ThrottlingIsRetriedBySdkAndSucceedsWhenTheServiceRecovers()
    {
        (FakeVault vault, AzureKeyVaultKey key) = await Opened();
        vault.FailNext("sign", 429, "Throttled", retryAfter: "0", times: 2);
        byte[] sig = await key.SignAsync(Kit.Data, Pkcs1);
        Assert.True(Pkcs1.Verify(key.PublicKey, Kit.Data, sig).IsValid);
        Assert.Equal(3, vault.Calls.Count(static c => c.EndsWith("/sign", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task ThrottlingThatDoesNotEndIsThrottledWithTheServicesAdvice()
    {
        (FakeVault vault, AzureKeyVaultKey key) = await Opened();
        vault.FailNext("sign", 429, "Throttled", retryAfter: "7", times: 50);
        // The SDK waits Retry-After between tries, so shorten the wait the same way a caller would: with its retry options.
        var options = Kit.Options(vault);
        var quick = new AzureKeyVaultOptions { ConfigureClient = o => { options.ConfigureClient!(o); o.Retry.MaxRetries = 1; o.Retry.MaxDelay = TimeSpan.Zero; } };
        AzureKeyVaultKey k2 = await Kit.Open(vault, "rsa", quick);
        AzureKeyVaultException e = await Assert.ThrowsAsync<AzureKeyVaultException>(async () => await k2.SignAsync(Kit.Data, Pkcs1));
        Assert.Equal(AzureKeyVaultOutcome.Throttled, e.Outcome);
        Assert.Equal(429, e.StatusCode);
        Assert.Equal(TimeSpan.FromSeconds(7), e.RetryAfter);
        _ = key;
    }

    [Fact]
    public async Task AServiceThatKeepsFailingIsUnavailable()
    {
        (FakeVault vault, AzureKeyVaultKey key) = await Opened();
        vault.FailNext("sign", 503, "ServiceUnavailable", times: 50);
        AzureKeyVaultException e = Assert.Throws<AzureKeyVaultException>(() => key.Sign(Kit.Data, Pkcs1));
        Assert.Equal(AzureKeyVaultOutcome.Unavailable, e.Outcome);
    }

    [Fact]
    public async Task ASignatureThatDoesNotVerifyIsNeverReleased()
    {
        (FakeVault vault, AzureKeyVaultKey key) = await Opened();
        vault.CorruptSignatures = true;
        AzureKeyVaultException e = Assert.Throws<AzureKeyVaultException>(() => key.Sign(Kit.Data, Pkcs1));
        Assert.Equal(AzureKeyVaultOutcome.BadSignature, e.Outcome);
        Assert.Equal(0, e.StatusCode);
    }

    [Fact]
    public async Task ASignatureFromAnotherKeyIsNeverReleased()
    {
        // The vault answers a read for "rsa" with the key it holds, but signs with whatever its (misbehaving) back end uses: simulate it by swapping the key behind the name.
        var vault = new FakeVault();
        vault.AddRsa("rsa", 2048);
        AzureKeyVaultKey key = await Kit.Open(vault, "rsa");
        vault.AddRsa("rsa-other", 2048);
        vault.Rename("rsa-other", "rsa", keepVersionOf: "rsa");
        Assert.Equal(AzureKeyVaultOutcome.BadSignature, Assert.Throws<AzureKeyVaultException>(() => key.Sign(Kit.Data, Pkcs1)).Outcome);
    }

    [Fact]
    public async Task LettingUncheckableSignaturesThroughDoesNotLetBadOnesThrough()
    {
        // AllowUncheckedSignatures only covers a platform that cannot check (a curve it lacks); a signature the platform can check and finds wrong is still refused.
        var vault = new FakeVault();
        vault.AddRsa("rsa", 2048);
        AzureKeyVaultKey key = await Kit.Open(vault, "rsa", Kit.Options(vault, allowUnchecked: true));
        Assert.True(Pkcs1.Verify(key.PublicKey, Kit.Data, key.Sign(Kit.Data, Pkcs1)).IsValid);
        vault.CorruptSignatures = true;
        Assert.Equal(AzureKeyVaultOutcome.BadSignature, Assert.Throws<AzureKeyVaultException>(() => key.Sign(Kit.Data, Pkcs1)).Outcome);
    }

    [Fact]
    public async Task ACancelledTokenStopsTheCall()
    {
        (_, AzureKeyVaultKey key) = await Opened();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await key.SignAsync(Kit.Data, Pkcs1, cts.Token));
    }
}
