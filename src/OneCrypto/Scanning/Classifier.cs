using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Policy;

namespace RecursiveAI.OneCrypto.Scanning;

/// <summary>
/// Decides how an algorithm stands against a quantum computer and against today's attackers, and which transition date applies to it.
/// The scanner asks this interface for every algorithm it meets, so a different table (a stricter profile, a CNSA 2.0 preset)
/// can replace <see cref="BuiltInClassifier"/> without touching the detectors.
/// </summary>
public interface IReadinessClassifier
{
    /// <summary>Classifies one algorithm as used in an asset.</summary>
    /// <param name="name">The algorithm's name as the format spells it or as <see cref="AlgorithmCatalog"/> normalises it (<c>RSA</c>, <c>ECDSA</c>, <c>SHA-1</c>, <c>AES-128-CBC</c>, <c>ML-KEM-768</c>).</param>
    /// <param name="role">What it is used for.</param>
    /// <param name="oid">The object identifier, when there is one.</param>
    /// <param name="keySizeBits">The key size in bits, when it has one.</param>
    /// <param name="curve">The named curve, when it has one.</param>
    /// <param name="at">The reference time, for rules that depend on the date (SHA-1 is judged by when it was deprecated).</param>
    AlgorithmUse Classify(string name, AlgorithmRole role, string? oid, int? keySizeBits, string? curve, DateTimeOffset at);

    /// <summary>
    /// The transition date that applies when the algorithm is used for <paramref name="context"/>, as text with its source,
    /// or an empty string when the algorithm needs no change.
    /// </summary>
    string DeadlineFor(AlgorithmUse use, UseContext context);
}

/// <summary>
/// The classification table the scan ships with. Classical hash and RSA-size questions go through <see cref="CryptoPolicy"/>;
/// the post-quantum verdicts come from the table below, which follows the NIST post-quantum standards (FIPS 203, 204, 205),
/// SP 800-208 and RFC 9708/9802 for hash-based signatures, and the CNSA 2.0 algorithm list.
/// </summary>
public sealed class BuiltInClassifier : IReadinessClassifier
{
    private readonly CryptoPolicy _policy;

    /// <summary>Creates the classifier over a policy (default <see cref="CryptoPolicy.Standard"/>).</summary>
    public BuiltInClassifier(CryptoPolicy? policy = null) => _policy = policy ?? CryptoPolicy.Standard;

    /// <inheritdoc/>
    public AlgorithmUse Classify(string name, AlgorithmRole role, string? oid, int? keySizeBits, string? curve, DateTimeOffset at)
    {
        string n = name.Trim();
        string u = n.ToUpperInvariant().Replace("_", "-", StringComparison.Ordinal);
        (PqVerdict v, string? note) = Decide(u, role, keySizeBits, curve, at);
        string? set = u.StartsWith("ML-", StringComparison.Ordinal) || u.StartsWith("SLH-", StringComparison.Ordinal) ? n : null;
        return new AlgorithmUse(n, role, v, oid, keySizeBits, curve, set, note);
    }

    private (PqVerdict, string?) Decide(string u, AlgorithmRole role, int? bits, string? curve, DateTimeOffset at)
    {
        const string shor = "Broken by Shor's algorithm on a large quantum computer.";

        // Post-quantum and hybrid first: names such as "ML-DSA-65 with Ed25519" must not fall into the Ed25519 rule.
        bool mlkemGroup = u.Contains("MLKEM", StringComparison.Ordinal) && (u.Contains("X25519", StringComparison.Ordinal) || u.Contains("X448", StringComparison.Ordinal) || u.Contains("SECP", StringComparison.Ordinal));
        bool plusForm = (u.StartsWith("ML-", StringComparison.Ordinal) || u.StartsWith("KYBER", StringComparison.Ordinal)) && u.Contains('+', StringComparison.Ordinal);
        if (mlkemGroup || plusForm || u.Contains("COMPOSITE", StringComparison.Ordinal) || u.Contains("HYBRID", StringComparison.Ordinal) || u.StartsWith("MLDSA", StringComparison.Ordinal))
        {
            return (PqVerdict.Hybrid, "A post-quantum algorithm combined with a classical one.");
        }

        if (u.StartsWith("MLKEM", StringComparison.Ordinal))
        {
            return (PqVerdict.PostQuantum, "ML-KEM used alone as a TLS key-exchange group (draft-ietf-tls-mlkem).");
        }

        if (u.StartsWith("ML-KEM", StringComparison.Ordinal))
        {
            return (PqVerdict.PostQuantum, u.EndsWith("1024", StringComparison.Ordinal) ? "FIPS 203 ML-KEM-1024, the level CNSA 2.0 requires." : "FIPS 203 ML-KEM below the 1024 parameter set CNSA 2.0 requires.");
        }

        if (u.StartsWith("ML-DSA", StringComparison.Ordinal))
        {
            return (PqVerdict.PostQuantum, u.EndsWith("87", StringComparison.Ordinal) ? "FIPS 204 ML-DSA-87, the level CNSA 2.0 requires." : "FIPS 204 ML-DSA below the -87 parameter set CNSA 2.0 requires.");
        }

        if (u.StartsWith("SLH-DSA", StringComparison.Ordinal))
        {
            return (PqVerdict.PostQuantum, "FIPS 205 stateless hash-based signature.");
        }

        if (u.StartsWith("LMS", StringComparison.Ordinal) || u.StartsWith("HSS", StringComparison.Ordinal) || u.StartsWith("XMSS", StringComparison.Ordinal))
        {
            return (PqVerdict.PostQuantum, "Stateful hash-based signature (SP 800-208, RFC 9708, RFC 9802).");
        }

        if (u.StartsWith("KYBER", StringComparison.Ordinal))
        {
            return (PqVerdict.PostQuantum, "Pre-standard Kyber; not interoperable with ML-KEM.");
        }

        // Public-key algorithms.
        if (u.StartsWith("RSA", StringComparison.Ordinal))
        {
            if (bits is int b && b < _policy.MinRsaBitsNew)
            {
                return (PqVerdict.Weak, $"RSA under {_policy.MinRsaBitsNew} bits is below today's minimum (SP 800-131A); also {shor}");
            }

            return (PqVerdict.QuantumVulnerable, shor);
        }

        if (u == "DSA")
        {
            return (PqVerdict.Weak, "DSA is no longer approved for new signatures (FIPS 186-5); also " + shor);
        }

        if (u is "DH" or "DIFFIE-HELLMAN" or "ELGAMAL" or "FFDH")
        {
            return bits is int b && b < 2048
                ? (PqVerdict.Weak, "Finite-field Diffie-Hellman under 2048 bits is below today's minimum; also " + shor)
                : (PqVerdict.QuantumVulnerable, shor);
        }

        if (u is "ECDSA" or "ECDH" or "EC" or "ECDH-ES" or "ECIES" || u.StartsWith("EC-", StringComparison.Ordinal))
        {
            return bits is int b && b < 224 ? (PqVerdict.Weak, "An elliptic curve under 224 bits is below today's minimum; also " + shor) : (PqVerdict.QuantumVulnerable, shor);
        }

        if (u is "ED25519" or "ED448" or "EDDSA" or "X25519" or "X448" or "ECDH-X25519" || u.StartsWith("SECP", StringComparison.Ordinal) || u.StartsWith("P-", StringComparison.Ordinal) || u.StartsWith("BRAINPOOL", StringComparison.Ordinal))
        {
            return (PqVerdict.QuantumVulnerable, shor);
        }

        // Hashes: SHA-1 and MD5 are judged by the policy so that the cut-off dates stay in one place.
        if (u is "MD2" or "MD4" or "MD5" || u.StartsWith("MD5", StringComparison.Ordinal))
        {
            return (PqVerdict.Weak, "MD5 is broken for signatures (RFC 6151).");
        }

        if (u is "SHA-1" or "SHA1" || u.StartsWith("SHA-1 ", StringComparison.Ordinal))
        {
            if (role == AlgorithmRole.Mac)
            {
                return (PqVerdict.SymmetricOk, "HMAC-SHA-1 does not depend on collision resistance (RFC 6194 §3).");
            }

            PolicyDecision d = _policy.CheckHash(HashAlgorithmName.SHA1, CryptoUse.SignatureHash, at);
            return (PqVerdict.Weak, d.Verdict == PolicyVerdict.Accepted ? "SHA-1 collisions are practical (RFC 6194)." : d.Reason);
        }

        if (u.StartsWith("SHA-", StringComparison.Ordinal) || u.StartsWith("SHA2", StringComparison.Ordinal) || u.StartsWith("SHA3", StringComparison.Ordinal) || u.StartsWith("SHAKE", StringComparison.Ordinal) || u.StartsWith("RIPEMD", StringComparison.Ordinal) || u.StartsWith("BLAKE", StringComparison.Ordinal))
        {
            return (PqVerdict.SymmetricOk, "Hash functions keep at least half their security against Grover's algorithm.");
        }

        // Symmetric ciphers.
        if (u.StartsWith("DES", StringComparison.Ordinal) || u.StartsWith("3DES", StringComparison.Ordinal) || u.StartsWith("TRIPLE", StringComparison.Ordinal) || u.StartsWith("RC2", StringComparison.Ordinal) || u.StartsWith("RC4", StringComparison.Ordinal) ||
            u.StartsWith("IDEA", StringComparison.Ordinal) || u.StartsWith("CAST5", StringComparison.Ordinal) || u.StartsWith("BLOWFISH", StringComparison.Ordinal) || u.StartsWith("ZIPCRYPTO", StringComparison.Ordinal))
        {
            return (PqVerdict.Weak, u.StartsWith("RC", StringComparison.Ordinal) || u.StartsWith("ZIP", StringComparison.Ordinal)
                ? "A broken or deprecated cipher."
                : "A cipher with a 64-bit block or a short key; deprecated (SP 800-131A, SWEET32).");
        }

        if (u.StartsWith("AES", StringComparison.Ordinal))
        {
            return (PqVerdict.SymmetricOk, u.Contains("256", StringComparison.Ordinal) ? "AES-256, the size CNSA 2.0 requires." : "AES-128 and -192 stay safe against known quantum attacks; CNSA 2.0 asks for AES-256.");
        }

        if (u.StartsWith("CAMELLIA", StringComparison.Ordinal) || u.StartsWith("CHACHA", StringComparison.Ordinal) || u.StartsWith("TWOFISH", StringComparison.Ordinal) || u.StartsWith("ARIA", StringComparison.Ordinal))
        {
            return (PqVerdict.SymmetricOk, "A 128-bit block or stream cipher.");
        }

        if (u.StartsWith("PBKDF2", StringComparison.Ordinal) || u.StartsWith("SCRYPT", StringComparison.Ordinal) || u.StartsWith("ARGON2", StringComparison.Ordinal) || u.StartsWith("HKDF", StringComparison.Ordinal) || u.StartsWith("HMAC", StringComparison.Ordinal) || u.StartsWith("BCRYPT", StringComparison.Ordinal) || u.StartsWith("ITERATED", StringComparison.Ordinal))
        {
            return (PqVerdict.SymmetricOk, null);
        }

        if (u.StartsWith("PKCS12-PBE", StringComparison.Ordinal) || u.StartsWith("PBE-SHA1", StringComparison.Ordinal) || u.StartsWith("PBES1", StringComparison.Ordinal) || u.StartsWith("SIMPLE-S2K", StringComparison.Ordinal) || u.StartsWith("EVP-BYTESTOKEY", StringComparison.Ordinal))
        {
            return (PqVerdict.Weak, "A legacy password-based scheme built on SHA-1 or MD5 with a weak cipher.");
        }

        return (PqVerdict.Unknown, "The inventory has no verdict for this algorithm.");
    }

    /// <inheritdoc/>
    public string DeadlineFor(AlgorithmUse use, UseContext context)
    {
        if (use.Verdict is PqVerdict.QuantumVulnerable)
        {
            return Cnsa20.Deadline(context);
        }

        if (use.Verdict is PqVerdict.Weak)
        {
            return "Already deprecated (NIST SP 800-131A Rev. 2)";
        }

        return string.Empty;
    }
}

/// <summary>The CNSA 2.0 and NIST transition dates the fix list quotes.</summary>
/// <remarks>
/// NSA, "Announcing the Commercial National Security Algorithm Suite 2.0" (Cybersecurity Advisory, September 2022, Ver. 1.0), section
/// "Other requirements for NSS", and the same list in "The Commercial National Security Algorithm Suite 2.0 and Quantum Computing FAQ"
/// (Cybersecurity Information Sheet, April 2024, Ver. 2.0), section "Timeframe":
/// software and firmware signing: support and prefer CNSA 2.0 by 2025, exclusively by 2030; web browsers, servers and cloud services:
/// 2025 and 2033; traditional networking equipment (virtual private networks, routers): 2026 and 2030; operating systems: 2027 and 2033;
/// niche equipment: 2030 and 2033; custom applications and legacy equipment: update or replace by 2033; all NSS quantum-resistant by 2035.
/// NIST IR 8547, "Transition to Post-Quantum Cryptography Standards" (final, October 2026), section 4 and Tables 2 and 4: quantum-vulnerable
/// signature (ECDSA, EdDSA, RSA) and key-establishment (finite-field and elliptic-curve DH and MQV, RSA) schemes are deprecated after 2030 and
/// disallowed after 2035.
/// </remarks>
public static class Cnsa20
{
    /// <summary>The date text for a quantum-vulnerable algorithm in the given use.</summary>
    public static string Deadline(UseContext context) => context switch
    {
        UseContext.Signing => "CNSA 2.0: prefer by 2025, exclusive by 2030 (software and firmware signing)",
        UseContext.Web => "CNSA 2.0: prefer by 2025, exclusive by 2033 (web servers, browsers, cloud)",
        UseContext.Network => "CNSA 2.0: prefer by 2026, exclusive by 2030 (network equipment and VPNs)",
        UseContext.Encryption => "NIST IR 8547: deprecated after 2030, disallowed after 2035; CNSA 2.0: custom applications and legacy equipment updated or replaced by 2033",
        _ => "NIST IR 8547: deprecated after 2030, disallowed after 2035; CNSA 2.0: all national security systems quantum-resistant by 2035",
    };

    /// <summary>The last day a quantum-vulnerable certificate should still be valid on: the start of the CNSA 2.0 exclusive window.</summary>
    public static DateTimeOffset ExclusiveFrom(UseContext context) => context switch
    {
        UseContext.Signing or UseContext.Network => new DateTimeOffset(2030, 12, 31, 0, 0, 0, TimeSpan.Zero),
        _ => new DateTimeOffset(2033, 12, 31, 0, 0, 0, TimeSpan.Zero),
    };
}
