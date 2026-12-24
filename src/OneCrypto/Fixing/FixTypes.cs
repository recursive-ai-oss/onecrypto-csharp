using System.Linq;
using System.Diagnostics.CodeAnalysis;

using RecursiveAI.OneCrypto.Policy;

namespace RecursiveAI.OneCrypto.Fixing;

/// <summary>The algorithm a fix moves an asset to.</summary>
public enum FixTargetKind
{
    /// <summary>ML-DSA-44 (FIPS 204), signature, security category 2.</summary>
    MlDsa44,
    /// <summary>ML-DSA-65 (FIPS 204), signature, security category 3.</summary>
    MlDsa65,
    /// <summary>ML-DSA-87 (FIPS 204), signature, security category 5.</summary>
    MlDsa87,
    /// <summary>ML-DSA-65 together with Ed25519 as one composite signature (a composite key in X.509 and CMS): the signature default of the standard policy.</summary>
    CompositeMlDsa65Ed25519,
    /// <summary>ML-KEM-512 (FIPS 203), key encapsulation.</summary>
    MlKem512,
    /// <summary>ML-KEM-768 (FIPS 203), key encapsulation.</summary>
    MlKem768,
    /// <summary>ML-KEM-1024 (FIPS 203), key encapsulation.</summary>
    MlKem1024,
    /// <summary>ML-KEM-768 together with X25519: a hybrid recipient (a composite key in X.509 and CMS, a two-algorithm subkey in OpenPGP).</summary>
    X25519MlKem768,
    /// <summary>ML-KEM-1024 together with X448 (hybrid recipient, highest category).</summary>
    X448MlKem1024,
    /// <summary>Ed25519 (RFC 8032): the classical replacement for SSH keys that the post-quantum step cannot reach, and a stand-in for tests.</summary>
    Ed25519,
    /// <summary>"Same": keep the algorithm and only renew (expiry findings).</summary>
    Same,
}

/// <summary>
/// A named fix target such as <c>ml-dsa-65</c> or <c>x25519-ml-kem-768</c>: the names <c>onecrypto scan</c> prints in its fix commands.
/// </summary>
public sealed class FixTarget : IEquatable<FixTarget>
{
    private FixTarget(FixTargetKind kind, string name)
    {
        Kind = kind;
        Name = name;
    }

    /// <summary>Which algorithm.</summary>
    public FixTargetKind Kind { get; }

    /// <summary>The canonical name, as accepted by <see cref="Parse"/>.</summary>
    public string Name { get; }

    /// <summary>True for a signature algorithm (ML-DSA, Ed25519): the target can sign and be certified for signing.</summary>
    public bool IsSignature => Kind is FixTargetKind.MlDsa44 or FixTargetKind.MlDsa65 or FixTargetKind.MlDsa87 or FixTargetKind.CompositeMlDsa65Ed25519 or FixTargetKind.Ed25519;

    /// <summary>True for a key-establishment algorithm (ML-KEM and the hybrids): the target can receive encrypted data.</summary>
    public bool IsEncryption => !IsSignature && Kind != FixTargetKind.Same;

    /// <summary>True when the target pairs ML-KEM with a classical algorithm.</summary>
    public bool IsHybrid => Kind is FixTargetKind.X25519MlKem768 or FixTargetKind.X448MlKem1024;

    /// <summary>ML-DSA-44.</summary>
    public static FixTarget MlDsa44 { get; } = new(FixTargetKind.MlDsa44, "ml-dsa-44");
    /// <summary>ML-DSA-65.</summary>
    public static FixTarget MlDsa65 { get; } = new(FixTargetKind.MlDsa65, "ml-dsa-65");
    /// <summary>ML-DSA-87.</summary>
    public static FixTarget MlDsa87 { get; } = new(FixTargetKind.MlDsa87, "ml-dsa-87");
    /// <summary>ML-DSA-65 with Ed25519, composite.</summary>
    public static FixTarget CompositeMlDsa65Ed25519 { get; } = new(FixTargetKind.CompositeMlDsa65Ed25519, "ml-dsa-65-ed25519");
    /// <summary>ML-KEM-512.</summary>
    public static FixTarget MlKem512 { get; } = new(FixTargetKind.MlKem512, "ml-kem-512");
    /// <summary>ML-KEM-768.</summary>
    public static FixTarget MlKem768 { get; } = new(FixTargetKind.MlKem768, "ml-kem-768");
    /// <summary>ML-KEM-1024.</summary>
    public static FixTarget MlKem1024 { get; } = new(FixTargetKind.MlKem1024, "ml-kem-1024");
    /// <summary>ML-KEM-768 with X25519.</summary>
    public static FixTarget X25519MlKem768 { get; } = new(FixTargetKind.X25519MlKem768, "x25519-ml-kem-768");
    /// <summary>ML-KEM-1024 with X448.</summary>
    public static FixTarget X448MlKem1024 { get; } = new(FixTargetKind.X448MlKem1024, "x448-ml-kem-1024");
    /// <summary>Ed25519.</summary>
    public static FixTarget Ed25519 { get; } = new(FixTargetKind.Ed25519, "ed25519");
    /// <summary>Keep the algorithm.</summary>
    public static FixTarget Same { get; } = new(FixTargetKind.Same, "same");

    /// <summary>
    /// The signature algorithm the policy asks new signatures to use when a fix names none: composite ML-DSA-65 with Ed25519 under <see cref="CryptoPolicy.Standard"/>,
    /// ML-DSA-87 under <see cref="CryptoPolicy.Cnsa2"/>.
    /// </summary>
    /// <exception cref="FixException">The policy asks for a classical signature, so there is nothing to move to (<see cref="FixFailure.UnsupportedTarget"/>).</exception>
    public static FixTarget DefaultSignature(CryptoPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        return policy.NewSignatureSuite switch
        {
            PostQuantumSignatureSuite.CompositeMlDsa65Ed25519 => CompositeMlDsa65Ed25519,
            PostQuantumSignatureSuite.MlDsa87 => MlDsa87,
            _ => throw new FixException(FixFailure.UnsupportedTarget, $"The policy '{policy.Name}' asks for classical signatures, so there is no post-quantum signature algorithm to move to. Name one with --to."),
        };
    }

    /// <summary>The key-establishment algorithm the policy asks for when a fix names none: ML-KEM-768 with X25519 under <see cref="CryptoPolicy.Standard"/>, ML-KEM-1024 under <see cref="CryptoPolicy.Cnsa2"/>.</summary>
    /// <exception cref="FixException">The policy asks for classical key establishment (<see cref="FixFailure.UnsupportedTarget"/>).</exception>
    public static FixTarget DefaultEncryption(CryptoPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        return policy.NewKemSuite switch
        {
            PostQuantumKemSuite.X25519MlKem768 => X25519MlKem768,
            PostQuantumKemSuite.MlKem1024 => MlKem1024,
            _ => throw new FixException(FixFailure.UnsupportedTarget, $"The policy '{policy.Name}' asks for classical key establishment, so there is no post-quantum algorithm to move to. Name one with --to."),
        };
    }

    /// <summary>Reads a target name (case-insensitive; <c>-</c> and <c>_</c> are alike).</summary>
    /// <exception cref="FormatException">The name is not one of the targets.</exception>
    public static FixTarget Parse(string name) =>
        TryParse(name, out FixTarget? t) ? t : throw new FormatException($"'{name}' is not a fix target. Use one of ml-dsa-44, ml-dsa-65, ml-dsa-87, ml-dsa-65-ed25519, ml-kem-512, ml-kem-768, ml-kem-1024, x25519-ml-kem-768, x448-ml-kem-1024, ed25519, same.");

    /// <summary>Reads a target name; false when it is not one of the targets.</summary>
    public static bool TryParse(string? name, [NotNullWhen(true)] out FixTarget? target)
    {
        target = (name ?? string.Empty).Trim().ToLowerInvariant().Replace('_', '-') switch
        {
            "ml-dsa-44" => MlDsa44,
            "ml-dsa-65" => MlDsa65,
            "ml-dsa-87" => MlDsa87,
            "ml-dsa-65-ed25519" => CompositeMlDsa65Ed25519,
            "ml-kem-512" => MlKem512,
            "ml-kem-768" => MlKem768,
            "ml-kem-1024" => MlKem1024,
            "x25519-ml-kem-768" => X25519MlKem768,
            "x448-ml-kem-1024" => X448MlKem1024,
            "ed25519" => Ed25519,
            "same" => Same,
            _ => null,
        };
        return target is not null;
    }

    /// <inheritdoc/>
    public bool Equals(FixTarget? other) => other is not null && other.Kind == Kind;

    /// <inheritdoc/>
    public override bool Equals(object? obj) => Equals(obj as FixTarget);

    /// <inheritdoc/>
    public override int GetHashCode() => (int)Kind;

    /// <inheritdoc/>
    public override string ToString() => Name;
}

/// <summary>What a fix did with one thing.</summary>
public enum FixAction
{
    /// <summary>A new artefact was produced.</summary>
    Written,
    /// <summary>The original was left in place and stays valid beside the new artefact (an extra signer, the old key).</summary>
    Kept,
    /// <summary>Something was not done, and the item says why.</summary>
    Skipped,
}

/// <summary>One line of a fix report: what happened to which artefact, and why.</summary>
/// <param name="Action">Written, kept or skipped.</param>
/// <param name="Artefact">A short role name such as <c>certificate</c>, <c>private-key</c>, <c>request</c>, <c>signature</c>, <c>message</c>.</param>
/// <param name="Description">A sentence a person can read.</param>
public sealed record FixItem(FixAction Action, string Artefact, string Description);

/// <summary>Why a fix refused.</summary>
public enum FixFailure
{
    /// <summary>The input is not something this fix handles.</summary>
    UnsupportedInput,
    /// <summary>The target does not suit the asset (a signature algorithm for an encryption certificate, for example).</summary>
    UnsupportedTarget,
    /// <summary>The original signature did not verify; nothing is re-signed unless forced.</summary>
    InvalidOriginal,
    /// <summary>The supplied key does not open the message.</summary>
    WrongKey,
    /// <summary>The message failed its integrity check; nothing was released.</summary>
    IntegrityFailure,
    /// <summary>A key, certificate or option the fix needs was not supplied.</summary>
    MissingInput,
}

/// <summary>A fix refused to run; <see cref="Failure"/> says why and the message names the cause.</summary>
public sealed class FixException : InvalidOperationException
{
    /// <summary>Creates the exception.</summary>
    public FixException(FixFailure failure, string message)
        : base(message) => Failure = failure;

    /// <summary>Creates the exception with an inner cause.</summary>
    public FixException(FixFailure failure, string message, Exception innerException)
        : base(message, innerException) => Failure = failure;

    /// <summary>Creates the exception from a message alone (<see cref="FixFailure.UnsupportedInput"/>).</summary>
    public FixException(string message)
        : this(FixFailure.UnsupportedInput, message)
    {
    }

    /// <summary>Creates an empty exception (<see cref="FixFailure.UnsupportedInput"/>).</summary>
    public FixException()
        : this(FixFailure.UnsupportedInput, "The fix could not be applied.")
    {
    }

    /// <summary>Why the fix refused.</summary>
    public FixFailure Failure { get; }
}

/// <summary>The outcome of a fix on one artefact: the new files' bytes under their suggested names, and the report lines.</summary>
public sealed class FixResult
{
    private readonly List<FixItem> _items = [];
    private readonly Dictionary<string, byte[]> _files = new(StringComparer.Ordinal);

    /// <summary>Creates an empty result for a verb.</summary>
    public FixResult(string verb)
    {
        Verb = verb;
    }

    /// <summary>The verb: <c>reissue</c>, <c>re-sign</c>, <c>re-encrypt</c> or <c>rotate</c>.</summary>
    public string Verb { get; }

    /// <summary>What was written, kept and skipped.</summary>
    public IReadOnlyList<FixItem> Items => _items;

    /// <summary>The artefacts produced, by role (<c>certificate</c>, <c>private-key</c>, <c>request</c>, <c>message</c>, ...), each as the bytes a caller writes beside the original.</summary>
    public IReadOnlyDictionary<string, byte[]> Files => _files;

    internal NameStyle Style { get; set; }

    internal List<string> StreamedPaths { get; } = [];

    /// <summary>True when something was written.</summary>
    public bool Changed => _items.Any(static i => i.Action == FixAction.Written);

    /// <summary>Records a line of the report.</summary>
    public FixResult Add(FixAction action, string artefact, string description)
    {
        _items.Add(new FixItem(action, artefact, description));
        return this;
    }

    internal void Redescribe(string artefact, string was, string now)
    {
        for (int i = 0; i < _items.Count; i++)
        {
            if (_items[i].Artefact == artefact)
            {
                _items[i] = _items[i] with { Description = _items[i].Description.Replace(was, now, StringComparison.Ordinal) };
            }
        }
    }

    internal void AddFile2(string role, byte[] bytes) => _files[role] = bytes;

    internal void ReplaceFile(string role, byte[] bytes) => _files[role] = bytes;

    /// <summary>Adds a produced artefact under its role and records it as written.</summary>
    public FixResult AddFile(string role, byte[] bytes, string description)
    {
        _files[role] = bytes;
        return Add(FixAction.Written, role, description);
    }
}
