using RecursiveAI.OneCrypto.Scanning;

namespace RecursiveAI.OneCrypto.Policy;

/// <summary>How a policy treats quantum-vulnerable public-key algorithms (RSA, DSA, finite-field and elliptic-curve Diffie-Hellman, ECDSA, EdDSA, X25519/X448).</summary>
public enum PostQuantumMode
{
    /// <summary>Classical algorithms are used and accepted without comment. Nothing is flagged for quantum risk.</summary>
    Off = 0,

    /// <summary>
    /// The library's own choices pair a classical algorithm with a post-quantum one (a composite signature, X25519 with ML-KEM-768).
    /// Classical-only data is still verified and decrypted, and every report flags it as quantum-vulnerable.
    /// </summary>
    Hybrid = 1,

    /// <summary>
    /// Post-quantum algorithms alone, as the CNSA 2.0 suite requires: classical and composite algorithms are rejected for new data
    /// and flagged when verifying existing data.
    /// </summary>
    PostQuantumOnly = 2,
}

/// <summary>The signature algorithm the library picks for new keys and certificates when the caller names none.</summary>
public enum PostQuantumSignatureSuite
{
    /// <summary>The classical choice (ECDSA P-256 or RSA, as before).</summary>
    Classical = 0,

    /// <summary>Composite ML-DSA-65 with Ed25519 (draft-ietf-lamps-pq-composite-sigs).</summary>
    CompositeMlDsa65Ed25519 = 1,

    /// <summary>ML-DSA-87 alone (FIPS 204; the CNSA 2.0 level).</summary>
    MlDsa87 = 2,
}

/// <summary>The key-establishment the library picks for new keys and recipients when the caller names none.</summary>
public enum PostQuantumKemSuite
{
    /// <summary>The classical choice (ECDH P-256, X25519 or RSA, as before).</summary>
    Classical = 0,

    /// <summary>X25519 combined with ML-KEM-768 (draft-ietf-lamps-pq-composite-kem).</summary>
    X25519MlKem768 = 1,

    /// <summary>ML-KEM-1024 alone (FIPS 203; the CNSA 2.0 level).</summary>
    MlKem1024 = 2,
}

public sealed partial record CryptoPolicy
{
    private static CryptoPolicy? s_cnsa2;
    private static readonly DateTimeOffset s_pqRecommendedFrom = new(2030, 1, 1, 0, 0, 0, TimeSpan.Zero);

    /// <summary>
    /// The CNSA 2.0 preset: ML-KEM-1024 and ML-DSA-87 only for new data, no composites and no classical public-key algorithms, SHA-384 or SHA-512
    /// for signatures, AES-256, and LMS/XMSS accepted for software and firmware signing. Classical data is rejected when new and flagged when
    /// verified or decrypted, with the CNSA 2.0 transition dates. Everything else (SHA-1, small RSA, legacy ciphers) follows <see cref="Strict"/>.
    /// </summary>
    public static CryptoPolicy Cnsa2 => s_cnsa2 ??= Strict with
    {
        Name = "Cnsa2",
        PostQuantum = PostQuantumMode.PostQuantumOnly,
        FlagQuantumVulnerable = true,
        NewSignatureSuite = PostQuantumSignatureSuite.MlDsa87,
        NewKemSuite = PostQuantumKemSuite.MlKem1024,
    };

    /// <summary>
    /// How quantum-vulnerable algorithms are treated. Default <see cref="PostQuantumMode.Hybrid"/> under <see cref="Standard"/> and <see cref="Strict"/>,
    /// <see cref="PostQuantumMode.PostQuantumOnly"/> under <see cref="Cnsa2"/>, <see cref="PostQuantumMode.Off"/> under <see cref="Permissive"/>.
    /// </summary>
    public PostQuantumMode PostQuantum { get; init; } = PostQuantumMode.Hybrid;

    /// <summary>
    /// When true, a quantum-vulnerable public key carries an advisory (<see cref="PolicyDecision.Advisory"/>, collected in <see cref="PolicyReport.Advisories"/>)
    /// every time it is verified with or decrypted to, naming the NIST IR 8547 and CNSA 2.0 transition dates. Under <see cref="Standard"/> and <see cref="Strict"/>
    /// the verdict does not change. Under <see cref="PostQuantumMode.PostQuantumOnly"/> it becomes a Flagged finding (rule <c>key.quantum-vulnerable</c>) when
    /// reading and a rejection for new data. Default true, except under <see cref="Permissive"/>.
    /// </summary>
    public bool FlagQuantumVulnerable { get; init; } = true;

    /// <summary>
    /// FIPS mode. When true every post-quantum operation (ML-KEM, ML-DSA, SLH-DSA) goes to the platform's validated-module implementation instead of the
    /// library's own, and an <see cref="AlgorithmNotSupportedException"/> naming the algorithm and platform is raised where the platform has none: it never falls back
    /// to the library's own code. Keys held by the operating system, a TPM or an HSM always use their own backend, whatever this says. Default false.
    /// </summary>
    public bool FipsMode { get; init; }

    /// <summary>
    /// The signature algorithm chosen for new keys and certificates when the caller names none: composite ML-DSA-65 with Ed25519 under
    /// <see cref="Standard"/> and <see cref="Strict"/>, ML-DSA-87 under <see cref="Cnsa2"/>, the classical choice under <see cref="Permissive"/>.
    /// </summary>
    public PostQuantumSignatureSuite NewSignatureSuite { get; init; } = PostQuantumSignatureSuite.CompositeMlDsa65Ed25519;

    /// <summary>
    /// The key establishment chosen for new keys and recipients when the caller names none: X25519 with ML-KEM-768 under <see cref="Standard"/> and
    /// <see cref="Strict"/>, ML-KEM-1024 under <see cref="Cnsa2"/>, the classical choice under <see cref="Permissive"/>.
    /// </summary>
    public PostQuantumKemSuite NewKemSuite { get; init; } = PostQuantumKemSuite.X25519MlKem768;

    /// <summary>
    /// Generates a signing key of the algorithm <see cref="NewSignatureSuite"/> names: ECDSA P-256 for <see cref="PostQuantumSignatureSuite.Classical"/>,
    /// composite ML-DSA-65 with Ed25519 for the <c>Standard</c> default, ML-DSA-87 for <c>Cnsa2</c>. The caller disposes the key.
    /// </summary>
    public Keys.ISigningKey GenerateSigningKey() => NewSignatureSuite switch
    {
        PostQuantumSignatureSuite.CompositeMlDsa65Ed25519 => FipsMode
            ? throw Internal.Platform.NotSupported("composite ML-DSA", "FIPS mode sends post-quantum operations to the platform, which has no composite ML-DSA")
            : Keys.PrivateKey.FromCompositeMlDsa(Primitives.CompositeMlDsaPrivateKey.Generate(Primitives.CompositeMlDsaSet.MlDsa65Ed25519), ownsKey: true),
        PostQuantumSignatureSuite.MlDsa87 => Keys.PrivateKey.GenerateMlDsa(Primitives.MlDsaParameterSet.MlDsa87, this),
        _ => Keys.PrivateKey.FromECDsa(System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256), ownsKey: true),
    };

    /// <summary>
    /// Generates a decryption key of the algorithm <see cref="NewKemSuite"/> names: RSA-3072 for <see cref="PostQuantumKemSuite.Classical"/>, composite
    /// ML-KEM-768 with X25519 for the <c>Standard</c> default, ML-KEM-1024 for <c>Cnsa2</c>. The caller disposes the key.
    /// </summary>
    public Keys.IDecryptionKey GenerateDecryptionKey() => NewKemSuite switch
    {
        PostQuantumKemSuite.X25519MlKem768 => FipsMode
            ? throw Internal.Platform.NotSupported("composite ML-KEM", "FIPS mode sends post-quantum operations to the platform, which has no composite ML-KEM")
            : Keys.PrivateKey.FromCompositeMlKem(Primitives.CompositeMlKemPrivateKey.Generate(Primitives.CompositeMlKemSet.MlKem768X25519), ownsKey: true),
        PostQuantumKemSuite.MlKem1024 => Keys.PrivateKey.GenerateMlKem(Primitives.MlKemSet.MlKem1024, this),
        _ => Keys.PrivateKey.FromRsa(System.Security.Cryptography.RSA.Create(3072), ownsKey: true),
    };

    /// <summary>
    /// Classifies an algorithm against a quantum computer and today's attackers: quantum-vulnerable, hybrid, post-quantum, symmetric-ok or weak.
    /// Under <see cref="Cnsa2"/> the note also says when a parameter set is below the CNSA 2.0 level.
    /// </summary>
    /// <param name="name">The algorithm's name as the format spells it (<c>RSA</c>, <c>ECDSA</c>, <c>ML-KEM-768</c>, <c>SHA-1</c>).</param>
    /// <param name="role">What it is used for.</param>
    /// <param name="oid">The object identifier, when there is one.</param>
    /// <param name="keySizeBits">The key size in bits, when it has one.</param>
    /// <param name="curve">The named curve, when it has one.</param>
    /// <param name="at">The reference time (SHA-1 is judged by when it was deprecated).</param>
    public AlgorithmUse Classify(string name, AlgorithmRole role, string? oid, int? keySizeBits, string? curve, DateTimeOffset at)
    {
        ArgumentNullException.ThrowIfNull(name);
        return new BuiltInClassifier(this).Classify(name, role, oid, keySizeBits, curve, at);
    }

    /// <summary>A classifier for <see cref="Scanning.ScanOptions.Classifier"/> that answers from this policy.</summary>
    public IReadinessClassifier AsClassifier() => new BuiltInClassifier(this);

    private static bool IsClassicalPublicKey(KeyAlgorithm a) =>
        a is KeyAlgorithm.Rsa or KeyAlgorithm.RsaPss or KeyAlgorithm.RsaOaep or KeyAlgorithm.EllipticCurve
            or KeyAlgorithm.Ed25519 or KeyAlgorithm.Ed448 or KeyAlgorithm.X25519 or KeyAlgorithm.X448;

    private PolicyDecision? CheckQuantumKey(PublicKeyInfo key, string name, CryptoUse use)
    {
        bool isNew = use is CryptoUse.Sign or CryptoUse.Encrypt;
        string upper = key.Algorithm.Name.ToUpperInvariant();
        if (IsClassicalPublicKey(key.KeyAlgorithm))
        {
            if (PostQuantum == PostQuantumMode.PostQuantumOnly && isNew)
            {
                return new(PolicyVerdict.Rejected, use, name, "key.quantum-vulnerable.new",
                    "Classical public-key algorithms are not used for new data under CNSA 2.0; use ML-DSA-87 or ML-KEM-1024.",
                    "NSA CNSA 2.0 algorithm requirements; NIST IR 8547 §4");
            }

            if (FlagQuantumVulnerable && PostQuantum != PostQuantumMode.Off && !isNew)
            {
                const string Why = "A large quantum computer breaks this algorithm (Shor); NIST IR 8547 deprecates it after 2030 and disallows it after 2035, CNSA 2.0 requires post-quantum algorithms alone by 2030 to 2035.";
                const string Ref = "NIST IR 8547 §4; NSA CNSA 2.0 algorithm requirements";

                // Under CNSA 2.0 reading classical data is a warning; elsewhere it is a note only, so classical signatures keep verifying as before.
                return PostQuantum == PostQuantumMode.PostQuantumOnly
                    ? new(PolicyVerdict.Flagged, use, name, "key.quantum-vulnerable", Why, Ref) { Advisory = Why }
                    : new(PolicyVerdict.Accepted, use, name, string.Empty, string.Empty, Ref) { Advisory = "key.quantum-vulnerable: " + Why };
            }

            return null;
        }

        if (PostQuantum != PostQuantumMode.PostQuantumOnly)
        {
            return null;
        }

        switch (key.KeyAlgorithm)
        {
            case KeyAlgorithm.CompositeMlDsa or KeyAlgorithm.CompositeMlKem:
                return new(isNew ? PolicyVerdict.Rejected : PolicyVerdict.Flagged, use, name, "key.composite.cnsa2",
                    "CNSA 2.0 uses post-quantum algorithms alone; a composite pairs one with a classical algorithm.", "NSA CNSA 2.0 algorithm requirements");
            case KeyAlgorithm.MlDsa when !upper.EndsWith("87", StringComparison.Ordinal):
                return new(isNew ? PolicyVerdict.Rejected : PolicyVerdict.Flagged, use, name, "key.mldsa.cnsa2",
                    "CNSA 2.0 requires ML-DSA-87.", "NSA CNSA 2.0 algorithm requirements; FIPS 204");
            case KeyAlgorithm.MlKem when !upper.EndsWith("1024", StringComparison.Ordinal):
                return new(isNew ? PolicyVerdict.Rejected : PolicyVerdict.Flagged, use, name, "key.mlkem.cnsa2",
                    "CNSA 2.0 requires ML-KEM-1024.", "NSA CNSA 2.0 algorithm requirements; FIPS 203");
            case KeyAlgorithm.SlhDsa:
                return new(isNew ? PolicyVerdict.Rejected : PolicyVerdict.Flagged, use, name, "key.slhdsa.cnsa2",
                    "CNSA 2.0 does not include SLH-DSA; software and firmware signing uses LMS or XMSS.", "NSA CNSA 2.0 algorithm requirements");
            default:
                return null;
        }
    }

    private PolicyDecision? CheckCnsaHash(string name, CryptoUse use)
    {
        if (PostQuantum != PostQuantumMode.PostQuantumOnly || name is not ("SHA-224" or "SHA-256"))
        {
            return null;
        }

        // CNSA 2.0 signs with SHA-384 or SHA-512; SHA-256 stays available to MACs, KDFs and LMS/XMSS internals, which do not go through here as signature hashes.
        return use switch
        {
            CryptoUse.Sign or CryptoUse.SignatureHash => new PolicyDecision(PolicyVerdict.Rejected, use, name, "hash.cnsa2.signature",
                $"{name} is not used for new signatures under CNSA 2.0; use SHA-384 or SHA-512.", "NSA CNSA 2.0 algorithm requirements"),
            CryptoUse.Verify or CryptoUse.VerifyPki => new PolicyDecision(PolicyVerdict.Flagged, use, name, "hash.cnsa2.signature.verify",
                $"{name} is below the CNSA 2.0 signature hash level (SHA-384 or SHA-512).", "NSA CNSA 2.0 algorithm requirements"),
            _ => null,
        };
    }

    /// <summary>The date after which NIST IR 8547 recommends moving off quantum-vulnerable algorithms (2030-01-01), for reports that want a single instant.</summary>
    public static DateTimeOffset QuantumDeprecatedFrom => s_pqRecommendedFrom;
}
