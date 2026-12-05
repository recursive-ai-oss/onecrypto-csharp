namespace RecursiveAI.OneCrypto.AdES.Validation;

/// <summary>The main status indication of a signature validation (EN 319 102-1 §5.1.3 Table 5).</summary>
public enum ValidationIndication
{
    /// <summary>The signature is valid under the validation policy.</summary>
    TotalPassed,

    /// <summary>The signature is not valid: the format, the cryptography, or proof that the signing certificate was invalid when it was used.</summary>
    TotalFailed,

    /// <summary>The available information does not allow either answer. <see cref="SignatureValidationResult.SubIndication"/> says what is missing.</summary>
    Indeterminate,
}

/// <summary>The sub-indications of EN 319 102-1 §5.1.3 Table 6, with the building-block specific ones of §5.2 and §5.6. <see cref="Indications.Name(ValidationSubIndication)"/> gives the standard's spelling.</summary>
public enum ValidationSubIndication
{
    /// <summary>No sub-indication (TOTAL-PASSED).</summary>
    None,
    /// <summary>FORMAT_FAILURE: the signature is not conformant to its base standard.</summary>
    FormatFailure,
    /// <summary>HASH_FAILURE: a signed data object's digest does not match.</summary>
    HashFailure,
    /// <summary>SIG_CRYPTO_FAILURE: the signature value does not verify with the signing certificate's key.</summary>
    SigCryptoFailure,
    /// <summary>REVOKED: the signing certificate was revoked before the signature was proven to exist.</summary>
    Revoked,
    /// <summary>SIG_CONSTRAINTS_FAILURE: an attribute of the signature does not meet the validation constraints.</summary>
    SigConstraintsFailure,
    /// <summary>CHAIN_CONSTRAINTS_FAILURE: the chain does not meet the X.509 validation constraints.</summary>
    ChainConstraintsFailure,
    /// <summary>CERTIFICATE_CHAIN_GENERAL_FAILURE: the chain failed validation for a reason with no more specific sub-indication.</summary>
    CertificateChainGeneralFailure,
    /// <summary>CRYPTO_CONSTRAINTS_FAILURE: an algorithm was no longer reliable at the time it was proven to be in use.</summary>
    CryptoConstraintsFailure,
    /// <summary>EXPIRED: the signature was proven to exist after the signing certificate expired.</summary>
    Expired,
    /// <summary>NOT_YET_VALID: the signature was proven to exist before the signing certificate's validity began.</summary>
    NotYetValid,
    /// <summary>POLICY_PROCESSING_ERROR: the signature policy could not be processed.</summary>
    PolicyProcessingError,
    /// <summary>SIGNATURE_POLICY_NOT_AVAILABLE: the signature names a policy the validator does not have.</summary>
    SignaturePolicyNotAvailable,
    /// <summary>TIMESTAMP_ORDER_FAILURE: the time-stamps are not in the order the format requires.</summary>
    TimestampOrderFailure,
    /// <summary>NO_SIGNING_CERTIFICATE_FOUND: the signing certificate could not be identified.</summary>
    NoSigningCertificateFound,
    /// <summary>NO_CERTIFICATE_CHAIN_FOUND: no chain to a trust anchor could be built.</summary>
    NoCertificateChainFound,
    /// <summary>REVOKED_NO_POE: the signing certificate is revoked and nothing proves the signature existed before the revocation.</summary>
    RevokedNoPoe,
    /// <summary>REVOKED_CA_NO_POE: a CA certificate of the chain is revoked and nothing proves the signature existed before the revocation.</summary>
    RevokedCaNoPoe,
    /// <summary>OUT_OF_BOUNDS_NO_POE: the signing certificate is outside its validity and its revocation status is unknown.</summary>
    OutOfBoundsNoPoe,
    /// <summary>OUT_OF_BOUNDS_NOT_REVOKED: the signing certificate is outside its validity but known not to have been revoked.</summary>
    OutOfBoundsNotRevoked,
    /// <summary>CRYPTO_CONSTRAINTS_FAILURE_NO_POE: an algorithm is no longer reliable and nothing proves when it was used.</summary>
    CryptoConstraintsFailureNoPoe,
    /// <summary>NO_POE: a needed proof of existence is missing.</summary>
    NoPoe,
    /// <summary>TRY_LATER: revocation data is missing or not fresh enough; validating again with newer data may succeed.</summary>
    TryLater,
    /// <summary>SIGNED_DATA_NOT_FOUND: a signed data object could not be obtained.</summary>
    SignedDataNotFound,
    /// <summary>REVOCATION_OUT_OF_BOUNDS_NO_POE: a revocation issuer's certificate was outside its validity when the data was issued, and nothing proves it was not revoked.</summary>
    RevocationOutOfBoundsNoPoe,
    /// <summary>GENERIC: an indeterminate result with no specific sub-indication.</summary>
    Generic,
}

/// <summary>Names of indications as the standards write them.</summary>
public static class Indications
{
    /// <summary>The standard's spelling of a main indication: <c>TOTAL-PASSED</c>, <c>TOTAL-FAILED</c>, <c>INDETERMINATE</c>.</summary>
    public static string Name(ValidationIndication indication) => indication switch
    {
        ValidationIndication.TotalPassed => "TOTAL-PASSED",
        ValidationIndication.TotalFailed => "TOTAL-FAILED",
        _ => "INDETERMINATE",
    };

    /// <summary>The standard's spelling of a sub-indication, for example <c>OUT_OF_BOUNDS_NO_POE</c>; empty for <see cref="ValidationSubIndication.None"/>.</summary>
    public static string Name(ValidationSubIndication sub) => sub switch
    {
        ValidationSubIndication.None => string.Empty,
        ValidationSubIndication.FormatFailure => "FORMAT_FAILURE",
        ValidationSubIndication.HashFailure => "HASH_FAILURE",
        ValidationSubIndication.SigCryptoFailure => "SIG_CRYPTO_FAILURE",
        ValidationSubIndication.Revoked => "REVOKED",
        ValidationSubIndication.SigConstraintsFailure => "SIG_CONSTRAINTS_FAILURE",
        ValidationSubIndication.ChainConstraintsFailure => "CHAIN_CONSTRAINTS_FAILURE",
        ValidationSubIndication.CertificateChainGeneralFailure => "CERTIFICATE_CHAIN_GENERAL_FAILURE",
        ValidationSubIndication.CryptoConstraintsFailure => "CRYPTO_CONSTRAINTS_FAILURE",
        ValidationSubIndication.Expired => "EXPIRED",
        ValidationSubIndication.NotYetValid => "NOT_YET_VALID",
        ValidationSubIndication.PolicyProcessingError => "POLICY_PROCESSING_ERROR",
        ValidationSubIndication.SignaturePolicyNotAvailable => "SIGNATURE_POLICY_NOT_AVAILABLE",
        ValidationSubIndication.TimestampOrderFailure => "TIMESTAMP_ORDER_FAILURE",
        ValidationSubIndication.NoSigningCertificateFound => "NO_SIGNING_CERTIFICATE_FOUND",
        ValidationSubIndication.NoCertificateChainFound => "NO_CERTIFICATE_CHAIN_FOUND",
        ValidationSubIndication.RevokedNoPoe => "REVOKED_NO_POE",
        ValidationSubIndication.RevokedCaNoPoe => "REVOKED_CA_NO_POE",
        ValidationSubIndication.OutOfBoundsNoPoe => "OUT_OF_BOUNDS_NO_POE",
        ValidationSubIndication.OutOfBoundsNotRevoked => "OUT_OF_BOUNDS_NOT_REVOKED",
        ValidationSubIndication.CryptoConstraintsFailureNoPoe => "CRYPTO_CONSTRAINTS_FAILURE_NO_POE",
        ValidationSubIndication.NoPoe => "NO_POE",
        ValidationSubIndication.TryLater => "TRY_LATER",
        ValidationSubIndication.SignedDataNotFound => "SIGNED_DATA_NOT_FOUND",
        ValidationSubIndication.RevocationOutOfBoundsNoPoe => "REVOCATION_OUT_OF_BOUNDS_NO_POE",
        _ => "GENERIC",
    };

    /// <summary>Parses the standard's spelling (also DSS's, which matches it); null when unknown.</summary>
    public static ValidationSubIndication? ParseSub(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        foreach (ValidationSubIndication s in Enum.GetValues<ValidationSubIndication>())
        {
            if (Name(s) == name)
            {
                return s;
            }
        }

        return name.Length == 0 ? ValidationSubIndication.None : null;
    }
}
