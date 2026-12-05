using Azure.Core;

namespace RecursiveAI.OneCrypto.AzureKeyVault;

/// <summary>How a vault key is opened and used. Every property is optional.</summary>
public sealed class AzureKeyVaultOptions
{
    /// <summary>
    /// Applied to the SDK's client options before each client is created: set the transport, the retry policy (the SDK retries HTTP 429 and 5xx, honouring
    /// <c>Retry-After</c>, three times by default), the diagnostics and so on. Null keeps the SDK defaults.
    /// </summary>
    public Action<ClientOptions>? ConfigureClient { get; init; }

    /// <summary>
    /// The signature scheme used when none is named. Null picks <see cref="Keys.SignatureSpec.DefaultFor"/> for the key (RSA PKCS #1 v1.5 with SHA-256,
    /// ECDSA with the hash that matches the curve).
    /// </summary>
    public Keys.SignatureSpec? DefaultSpec { get; init; }

    /// <summary>
    /// A signature the vault returns is checked against the key's public key before it is released. When the platform cannot check it (a curve it lacks), the
    /// default is to refuse with <see cref="AlgorithmNotSupportedException"/>; true releases it unchecked.
    /// </summary>
    public bool AllowUncheckedSignatures { get; init; }
}
