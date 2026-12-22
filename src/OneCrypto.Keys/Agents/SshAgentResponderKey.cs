using System.Text;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace RecursiveAI.OneCrypto.Keys.Agents;

/// <summary>A host key named by a destination constraint (OpenSSH PROTOCOL.agent, §2).</summary>
/// <param name="KeyBlob">The host's public key blob, or a certificate authority's.</param>
/// <param name="IsCertificateAuthority">
/// True when the key is an authority whose host certificates are accepted: the certificate must be a host certificate, signed by this key, inside its validity period,
/// without critical options, and one of its principals (where <c>*</c> and <c>?</c> are wildcards) must match the constraint's host name.
/// False means the host must present exactly this key blob, not a certificate of it.
/// </param>
public sealed record SshAgentHostKey(ReadOnlyMemory<byte> KeyBlob, bool IsCertificateAuthority = false);

/// <summary>
/// One permitted hop of a destination-constrained key (<c>restrict-destination-v00@openssh.com</c>, OpenSSH PROTOCOL.agent §2): the key may be used from one host to another.
/// A forwarded connection is checked hop by hop, and each hop needs its own entry.
/// </summary>
/// <remarks>
/// The host key lists and their blobs are copied when set. The from-hop takes a name and keys, or neither (the host where the keys are held); the to-hop needs a name and at least one key.
/// A key with a constraint that breaks these rules, or holds a null, is unusable (<see cref="SshAgentResponderKey.UnusableReason"/>).
/// </remarks>
public sealed class SshAgentDestinationConstraint
{
    /// <summary>The host the hop starts at; empty, with no <see cref="FromHostKeys"/>, for the host where the keys are held. Compared only with certificate principals.</summary>
    public string FromHostName { get; init; } = string.Empty;

    /// <summary>The host keys of the host the hop starts at.</summary>
    public IReadOnlyList<SshAgentHostKey> FromHostKeys
    {
        get => _fromHostKeys;
        init => _fromHostKeys = Copy(value)!;
    }

    /// <summary>The user name the signature may authenticate as when this is the last hop, with <c>*</c> and <c>?</c> as wildcards; empty for any user.</summary>
    public string ToUserName { get; init; } = string.Empty;

    /// <summary>The host the hop goes to. Compared only with certificate principals.</summary>
    public required string ToHostName { get; init; }

    /// <summary>The host keys of the host the hop goes to.</summary>
    public required IReadOnlyList<SshAgentHostKey> ToHostKeys
    {
        get => _toHostKeys;
        init => _toHostKeys = Copy(value)!;
    }

    private readonly IReadOnlyList<SshAgentHostKey> _fromHostKeys = [];
    private readonly IReadOnlyList<SshAgentHostKey> _toHostKeys = [];

    // Nulls are kept, for Defect to report: an exception here would be one more way to lose a restriction by catching it.
    private static System.Collections.ObjectModel.ReadOnlyCollection<SshAgentHostKey>? Copy(IReadOnlyList<SshAgentHostKey>? keys) =>
        keys is null ? null : Array.AsReadOnly(keys.Select(k => k is null ? null! : new SshAgentHostKey(k.KeyBlob.ToArray(), k.IsCertificateAuthority)).ToArray());

    /// <summary>Why the hop is not a complete restriction, or null. The same rules apply to a parsed hop and one built from properties.</summary>
    internal string? Defect()
    {
        if (FromHostName is null || FromHostKeys is null || ToUserName is null || ToHostName is null || ToHostKeys is null
            || FromHostKeys.Concat(ToHostKeys).Any(k => k is null || k.KeyBlob.IsEmpty))
        {
            return "a destination constraint holds a null or an empty host key";
        }

        // Without this a from-name whose keys were never loaded would read as the local host.
        if ((FromHostName.Length == 0) != (FromHostKeys.Count == 0))
        {
            return "a destination constraint names its from-host without keys, or gives keys without a name";
        }

        return ToHostName.Length == 0 || ToHostKeys.Count == 0 ? "a destination constraint lacks its destination name or keys" : null;
    }

    /// <summary>
    /// Reads the data of a <c>restrict-destination-v00@openssh.com</c> constraint extension (what follows the extension name): a string holding one string per hop, each with the
    /// from-hop, the to-hop and a reserved string.
    /// </summary>
    /// <exception cref="SshParseException">The data is malformed, names a from-user, lacks a destination, or has a non-empty reserved field.</exception>
    public static IReadOnlyList<SshAgentDestinationConstraint> Parse(ReadOnlySpan<byte> data)
    {
        var outer = new SshReader(data, What);
        var hops = new SshReader(outer.ReadString(), What);
        outer.ThrowIfNotEmpty();
        var list = new List<SshAgentDestinationConstraint>();
        while (hops.HasData)
        {
            var hop = new SshReader(hops.ReadString(), What);
            (string fromUser, string fromHost, List<SshAgentHostKey> fromKeys) = ReadEnd(hop.ReadString());
            (string toUser, string toHost, List<SshAgentHostKey> toKeys) = ReadEnd(hop.ReadString());
            bool reserved = !hop.ReadString().IsEmpty;
            hop.ThrowIfNotEmpty();
            if (reserved || fromUser.Length != 0)
            {
                throw new SshParseException(What, SshError.InvalidValue, "the hop uses a field this library does not know");
            }

            var constraint = new SshAgentDestinationConstraint { FromHostName = fromHost, FromHostKeys = fromKeys, ToUserName = toUser, ToHostName = toHost, ToHostKeys = toKeys };
            list.Add(constraint.Defect() is { } defect ? throw new SshParseException(What, SshError.InvalidValue, defect) : constraint);
        }

        return list;
    }

    private const string What = "ssh-agent destination constraint";

    private static (string User, string Host, List<SshAgentHostKey> Keys) ReadEnd(ReadOnlySpan<byte> data)
    {
        var r = new SshReader(data, What);
        string user = Encoding.UTF8.GetString(r.ReadString());
        string host = Encoding.UTF8.GetString(r.ReadString());
        if (!r.ReadString().IsEmpty)
        {
            throw new SshParseException(What, SshError.InvalidValue, "a reserved field is not empty");
        }

        var keys = new List<SshAgentHostKey>();
        while (r.HasData)
        {
            byte[] blob = r.ReadString().ToArray();
            keys.Add(new SshAgentHostKey(blob, r.ReadByte() != 0));
        }

        return (user, host, keys);
    }
}

/// <summary>
/// A key an <see cref="SshAgentResponder"/> offers, with the restrictions on its use. The private key stays with the application: the responder neither stores nor disposes it.
/// </summary>
public sealed class SshAgentResponderKey
{
    private KeyRules? _rules;
    private readonly IReadOnlyList<SshAgentDestinationConstraint>? _destinations;
    private readonly ReadOnlyMemory<byte> _encodedConstraints;

    /// <summary>Offers an RSA, ECDSA (P-256, P-384, P-521) or Ed25519 signing key, in memory, in hardware or remote.</summary>
    /// <param name="key">The key. The responder calls <see cref="ISigningKey.SignAsync"/> one request at a time.</param>
    /// <param name="comment">The comment peers see in the key list.</param>
    /// <exception cref="ArgumentException">The key cannot sign.</exception>
    /// <exception cref="NotSupportedException">The key's algorithm has no OpenSSH key type.</exception>
    public SshAgentResponderKey(ISigningKey key, string comment = "")
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(comment);
        if (!key.Capabilities.HasFlag(KeyCapabilities.Sign))
        {
            throw new ArgumentException("The key cannot sign.", nameof(key));
        }

        SigningKey = key;
        PublicKey = SshPublicKey.FromPublicKeyInfo(key.PublicKey);
        KeyBlob = PublicKey.Blob;
        Comment = comment;
    }

    /// <summary>Offers a signing key under its OpenSSH certificate: peers see and name the certificate.</summary>
    /// <param name="key">The certified private key.</param>
    /// <param name="certificate">The certificate. Neither its signature nor its validity period is checked here; the server that receives it does that.</param>
    /// <param name="comment">The comment peers see in the key list.</param>
    /// <exception cref="ArgumentException">The certificate certifies another key, or the key cannot sign.</exception>
    public SshAgentResponderKey(ISigningKey key, SshCertificate certificate, string comment = "")
        : this(key, comment)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        if (!certificate.PublicKey.Equals(PublicKey))
        {
            throw new ArgumentException("The certificate certifies a different key.", nameof(certificate));
        }

        Certificate = certificate;
        KeyBlob = certificate.Blob;
    }

    private SshAgentResponderKey(ReadOnlyMemory<byte> keyBlob, SshPublicKey publicKey, SshCertificate? certificate, Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask<byte[]>> sign, string comment)
    {
        KeyBlob = keyBlob;
        PublicKey = publicKey;
        Certificate = certificate;
        SecuritySign = sign;
        Comment = comment;
    }

    /// <summary>
    /// Offers a FIDO security key (<c>sk-ssh-ed25519@openssh.com</c>, <c>sk-ecdsa-sha2-nistp256@openssh.com</c>, or a certificate of one). Its signatures carry flags and a counter that
    /// <see cref="ISigningKey"/> cannot express, so the application supplies the whole SSH signature (OpenSSH PROTOCOL.u2f), for example from another agent through
    /// <see cref="SshAgentClient.SignRawAsync"/>.
    /// </summary>
    /// <param name="keyBlob">The public key blob or certificate.</param>
    /// <param name="sign">Returns the SSH signature blob over the data. Its layout and algorithm name are checked; the signature itself is not verified.</param>
    /// <param name="comment">The comment peers see in the key list.</param>
    /// <exception cref="ArgumentException">The blob is not a security key.</exception>
    /// <exception cref="SshParseException">The blob is not a public key or certificate this library reads.</exception>
    public static SshAgentResponderKey ForSecurityKey(ReadOnlyMemory<byte> keyBlob, Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask<byte[]>> sign, string comment = "")
    {
        ArgumentNullException.ThrowIfNull(sign);
        ArgumentNullException.ThrowIfNull(comment);
        byte[] blob = keyBlob.ToArray();
        SshCertificate? certificate = null;
        if (!SshPublicKey.TryParse(blob, out SshPublicKey? key))
        {
            certificate = SshCertificate.Parse(blob);
            key = certificate.PublicKey;
        }

        return key!.Type is SshKeyType.SkEd25519 or SshKeyType.SkEcdsaP256
            ? new SshAgentResponderKey(blob, key, certificate, sign, comment)
            : throw new ArgumentException("Only security keys sign through a callback; offer other keys as an ISigningKey.", nameof(keyBlob));
    }

    /// <summary>What peers list and name in a signing request: the public key blob (RFC 4253 §6.6) or the certificate.</summary>
    public ReadOnlyMemory<byte> KeyBlob { get; }

    /// <summary>The public key (the certified one for a certificate).</summary>
    public SshPublicKey PublicKey { get; }

    /// <summary>The certificate offered, if any.</summary>
    public SshCertificate? Certificate { get; }

    /// <summary>The comment peers see.</summary>
    public string Comment { get; }

    /// <summary>
    /// Every use needs the approval of <see cref="SshAgentResponderOptions.AuthorizeSignature"/>; without that callback the key is listed but refused. Default false.
    /// </summary>
    public bool Confirm { get; init; }

    /// <summary>How long after being added the key stays; null (default) for no limit. Measured by the responder's <see cref="SshAgentResponderOptions.TimeProvider"/>.</summary>
    public TimeSpan? Lifetime { get; init; }

    /// <summary>
    /// Where the key may be used (<c>ssh-add -h</c>); leave unset (default) for anywhere. The list is copied when set; setting it to an empty or null list makes the key unusable. A restricted key signs only SSH user authentication, on a connection bound to the destination by
    /// <c>session-bind@openssh.com</c>, and is listed on a forwarded connection only where a permitted hop leads on.
    /// </summary>
    public IReadOnlyList<SshAgentDestinationConstraint> Destinations
    {
        get => _destinations ?? [];
        init
        {
            _destinations = value is null ? [] : Array.AsReadOnly(value.ToArray());
        }
    }

    /// <summary>
    /// Further constraints in the agent protocol's encoding (RFC 9987 §5.2.7), as they follow the comment in an add request: lifetime, confirm and
    /// <c>restrict-destination-v00@openssh.com</c>, applied together with the properties above (destinations may be given one way, not both).
    /// Anything else makes the key unusable (see <see cref="UnusableReason"/>).
    /// </summary>
    public ReadOnlyMemory<byte> EncodedConstraints
    {
        get => _encodedConstraints;
        init => _encodedConstraints = value.ToArray();
    }

    /// <summary>Why the key is neither listed nor signs: a constraint that is unknown or malformed. Null for a usable key.</summary>
    public string? UnusableReason => Rules.Unusable;

    internal ISigningKey? SigningKey { get; }

    internal Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask<byte[]>>? SecuritySign { get; }

    internal KeyRules Rules => _rules ??= KeyRules.Read(this);

    /// <summary>Null when <see cref="Destinations"/> was never set, which is not the same as set and empty.</summary>
    internal IReadOnlyList<SshAgentDestinationConstraint>? SetDestinations => _destinations;

    /// <summary>The key type and fingerprint, with the comment.</summary>
    public override string ToString() => $"{PublicKey} {Comment}";
}

/// <summary>A key's constraints, merged from its properties and encoded constraints.</summary>
internal sealed record KeyRules(bool Confirm, TimeSpan? Lifetime, IReadOnlyList<SshAgentDestinationConstraint>? Destinations, string? Unusable)
{
    // RFC 9987 §8.2.
    private const byte ConstrainLifetime = 1, ConstrainConfirm = 2, ConstrainExtension = 255;

    public static KeyRules Read(SshAgentResponderKey key)
    {
        bool confirm = key.Confirm;
        TimeSpan? lifetime = key.Lifetime;
        IReadOnlyList<SshAgentDestinationConstraint>? destinations = key.SetDestinations;
        // An application that loaded no destinations meant to restrict the key, so this is not read as unrestricted.
        string? unusable = destinations is { Count: 0 } ? "the destination list is empty; leave Destinations unset for no restriction"
            : destinations?.Select(c => c is null ? "a destination constraint is null" : c.Defect()).FirstOrDefault(d => d is not null);
        try
        {
            var r = new SshReader(key.EncodedConstraints.Span, "ssh-agent key constraints");
            while (r.HasData && unusable is null)
            {
                byte type = r.ReadByte();
                switch (type)
                {
                    case ConstrainLifetime:
                        var t = TimeSpan.FromSeconds(r.ReadUInt32());
                        lifetime = lifetime is { } l && l < t ? l : t;
                        break;
                    case ConstrainConfirm:
                        confirm = true;
                        break;
                    case ConstrainExtension:
                        string name = Encoding.UTF8.GetString(r.ReadString());
                        if (name != SshAgentProtocol.RestrictDestination)
                        {
                            unusable = $"unknown constraint extension {name}";
                        }
                        else if (destinations is not null)
                        {
                            unusable = "destination constraints were given twice";
                        }
                        else
                        {
                            ReadOnlySpan<byte> rest = r.Remaining;
                            r.ReadString();
                            destinations = SshAgentDestinationConstraint.Parse(rest[..(rest.Length - r.Remaining.Length)]);
                        }

                        break;
                    default:
                        unusable = $"unknown constraint type {type}";
                        break;
                }
            }
        }
        catch (SshParseException e)
        {
            unusable = "malformed constraints: " + e.Message;
        }

        return new KeyRules(confirm, lifetime, destinations, unusable);
    }
}
