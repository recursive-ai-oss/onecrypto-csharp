using System.Security.Cryptography;

namespace RecursiveAI.OneCrypto.AzureKeyVault;

/// <summary>Why a call to Azure Key Vault failed, as far as the service's answer says.</summary>
public enum AzureKeyVaultOutcome
{
    /// <summary>The service answered with something this adapter does not map (see <see cref="AzureKeyVaultException.StatusCode"/>).</summary>
    Failed = 0,

    /// <summary>HTTP 404: the vault has no such key or key version (or it is deleted).</summary>
    KeyNotFound = 1,

    /// <summary>HTTP 403: the caller is authenticated but not allowed this operation on this key (access policy or role, or the key's allowed operations).</summary>
    Forbidden = 2,

    /// <summary>HTTP 401: the credential's token was refused.</summary>
    Unauthenticated = 3,

    /// <summary>HTTP 429 after the SDK's retries were used up; <see cref="AzureKeyVaultException.RetryAfter"/> carries the service's advice when it gave one.</summary>
    Throttled = 4,

    /// <summary>HTTP 400: the service rejected the request (a digest of the wrong size, an algorithm the key cannot do, a ciphertext it cannot decrypt).</summary>
    BadRequest = 5,

    /// <summary>HTTP 5xx, or the connection failed, after the SDK's retries were used up.</summary>
    Unavailable = 6,

    /// <summary>The vault returned a signature that does not verify against the key's public key; nothing was released.</summary>
    BadSignature = 7,
}

/// <summary>
/// An Azure Key Vault call failed. It derives from <see cref="CryptographicException"/> so code that already handles failed key operations catches it;
/// <see cref="Outcome"/> says which kind. A request for an algorithm the key or service does not offer is not this exception but
/// <see cref="AlgorithmNotSupportedException"/>. Failures of the caller's <c>TokenCredential</c> are not wrapped: they surface as the credential threw them.
/// </summary>
public sealed class AzureKeyVaultException : CryptographicException
{
    /// <summary>Creates the exception.</summary>
    public AzureKeyVaultException(AzureKeyVaultOutcome outcome, string message, int statusCode = 0, string? errorCode = null, TimeSpan? retryAfter = null, Exception? inner = null)
        : base(message, inner)
    {
        Outcome = outcome;
        StatusCode = statusCode;
        ErrorCode = errorCode;
        RetryAfter = retryAfter;
    }

    /// <summary>The kind of failure.</summary>
    public AzureKeyVaultOutcome Outcome { get; }

    /// <summary>The HTTP status of the answer, or 0 when there was none.</summary>
    public int StatusCode { get; }

    /// <summary>The service's error code (for example <c>Forbidden</c>, <c>KeyNotFound</c>), or null.</summary>
    public string? ErrorCode { get; }

    /// <summary>How long the service asked the caller to wait (HTTP <c>Retry-After</c>), when it did.</summary>
    public TimeSpan? RetryAfter { get; }
}
