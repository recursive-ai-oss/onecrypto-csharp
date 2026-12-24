using System.Linq;
using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Policy;

namespace RecursiveAI.OneCrypto.Wire.Ssh;

/// <summary>
/// Issues an OpenSSH user or host certificate (PROTOCOL.certkeys). The CA key is any <see cref="ISigningKey"/> (in memory, an agent, a token or
/// a remote service): Ed25519, ECDSA P-256/384/521, or RSA signing with SHA-2.
/// </summary>
/// <remarks>
/// Nothing is granted that is not asked for: there are no extensions until you add them (see
/// <see cref="SshCertificateOption.StandardUserExtensions"/>). A certificate without principals is valid for <b>every</b> user or host name,
/// and one without an end of validity is valid <b>for ever</b>, so both must be asked for by name.
/// </remarks>
public sealed class SshCertificateBuilder
{
    private readonly SshPublicKey _subject;
    private readonly SshCertificateType _type;

    /// <summary>Starts a certificate for <paramref name="subject"/>.</summary>
    public SshCertificateBuilder(SshPublicKey subject, SshCertificateType type)
    {
        ArgumentNullException.ThrowIfNull(subject);
        if (type is not (SshCertificateType.User or SshCertificateType.Host))
        {
            throw new ArgumentOutOfRangeException(nameof(type));
        }

        _subject = subject;
        _type = type;
    }

    /// <summary>The serial number, by which a revocation list names the certificate. Default 0: not numbered, and not revocable by serial.</summary>
    public ulong Serial { get; set; }

    /// <summary>The identifier sshd logs, and by which a revocation list can name the certificate. Default empty.</summary>
    public string KeyId { get; set; } = string.Empty;

    /// <summary>The user or host names the certificate is for, at most 256.</summary>
    public IList<string> Principals { get; } = [];

    /// <summary>Set to issue a certificate with no principals, which is valid for any user or host name. Default false.</summary>
    public bool ValidForAnyPrincipal { get; set; }

    /// <summary>The start of validity, to the second (rounded down). Null, the default, is the Unix epoch.</summary>
    public DateTimeOffset? ValidAfter { get; set; }

    /// <summary>The end of validity (exclusive), to the second (rounded down). Required unless <see cref="NeverExpires"/> is set.</summary>
    public DateTimeOffset? ValidBefore { get; set; }

    /// <summary>Set to issue a certificate with no end of validity. Default false.</summary>
    public bool NeverExpires { get; set; }

    /// <summary>Restrictions a verifier must understand or refuse the certificate. Written in lexical order.</summary>
    public IList<SshCertificateOption> CriticalOptions { get; } = [];

    /// <summary>Permissions and notes a verifier may ignore. Written in lexical order.</summary>
    public IList<SshCertificateOption> Extensions { get; } = [];

    /// <summary>The hash of an RSA CA's signature, SHA-256 or SHA-512 (the default). Unused for other CA keys.</summary>
    public HashAlgorithmName RsaSignatureHash { get; set; } = HashAlgorithmName.SHA512;

    /// <summary>Signs the certificate with the CA key.</summary>
    /// <param name="ca">The CA key.</param>
    /// <param name="policy">Judges the CA signature and the certified key; null is <see cref="CryptoPolicy.Standard"/>.</param>
    /// <exception cref="InvalidOperationException">
    /// The request is incomplete or contradictory: no principals without <see cref="ValidForAnyPrincipal"/>, no end of validity without
    /// <see cref="NeverExpires"/>, repeated options, user options on a host certificate, or a
    /// <c>force-command</c> whose data is not one UTF-8 string without a NUL.
    /// </exception>
    /// <exception cref="PolicyViolationException">The policy refuses the CA key or the certified key.</exception>
    /// <exception cref="NotSupportedException">The CA key type cannot sign OpenSSH certificates.</exception>
    /// <exception cref="CryptographicException">The signer returned a signature that does not verify.</exception>
    public SshCertificate Sign(ISigningKey ca, CryptoPolicy? policy = null)
    {
        Prepared p = Prepare(ca, policy);
        return Finish(p, ca.Sign(p.ToSign, p.Spec));
    }

    /// <summary>The async form of <see cref="Sign"/>, for keys held by a remote service.</summary>
    public async ValueTask<SshCertificate> SignAsync(ISigningKey ca, CryptoPolicy? policy = null, CancellationToken cancellationToken = default)
    {
        Prepared p = Prepare(ca, policy);
        return Finish(p, await ca.SignAsync(p.ToSign, p.Spec, cancellationToken).ConfigureAwait(false));
    }

    private sealed record Prepared(SshPublicKey Ca, string Algorithm, SignatureSpec Spec, byte[] ToSign);

    private static byte[] Name(string value, string what)
    {
        ArgumentNullException.ThrowIfNull(value, what);
        if (value.Contains('\0', StringComparison.Ordinal))
        {
            throw new InvalidOperationException($"The {what} holds a NUL.");
        }

        return new UTF8Encoding(false, throwOnInvalidBytes: true).GetBytes(value);
    }

    private byte[] Options(IList<SshCertificateOption> options, string what)
    {
        SshCertificateOption[] sorted = [.. options];
        Array.Sort(sorted, (a, b) => string.CompareOrdinal(a.Name, b.Name));
        using var w = new SshWriter();
        for (int i = 0; i < sorted.Length; i++)
        {
            string name = sorted[i].Name;
            if (string.IsNullOrEmpty(name) || name.Any(c => c is < '!' or > '~'))
            {
                throw new InvalidOperationException($"A name in the {what} is empty or not printable ASCII.");
            }

            if (i > 0 && name == sorted[i - 1].Name)
            {
                throw new InvalidOperationException($"{name} appears twice in the {what}.");
            }

            // PROTOCOL.certkeys defines no options for hosts; the user ones would mean nothing there and suggest a mistake.
            if (_type == SshCertificateType.Host && (name is "force-command" or "source-address" or "verify-required" or "no-touch-required" || name.StartsWith("permit-", StringComparison.Ordinal) && !name.Contains('@', StringComparison.Ordinal)))
            {
                throw new InvalidOperationException($"{name} is an option for user certificates.");
            }

            if (name == "force-command" && !sorted[i].TryReadText(out _))
            {
                throw new InvalidOperationException("The force-command is not one UTF-8 string without a NUL.");
            }

            if (name == "source-address" && !sorted[i].TryReadText(out _))
            {
                string? bad = sorted[i].TryReadUtf8(out string? list) ? SshSourceAddress.FindInvalid(list) : null;
                throw new InvalidOperationException(bad is null
                    ? "The source-address is not one UTF-8 string without a NUL."
                    : $"The source-address entry \"{bad}\" is not an address or an address range.");
            }

            w.WriteString(name);
            w.WriteString(sorted[i].Data.Span);
        }

        return w.ToArray();
    }

    private Prepared Prepare(ISigningKey ca, CryptoPolicy? policy)
    {
        ArgumentNullException.ThrowIfNull(ca);
        policy ??= CryptoPolicy.Standard;
        if ((Principals.Count == 0) != ValidForAnyPrincipal)
        {
            throw new InvalidOperationException("Name the principals, or set ValidForAnyPrincipal for a certificate that is valid for any of them; not both.");
        }

        if (Principals.Count > SshCertificate.MaxPrincipals)
        {
            throw new InvalidOperationException("A certificate has at most 256 principals.");
        }

        if (ValidBefore.HasValue == NeverExpires)
        {
            throw new InvalidOperationException("Set ValidBefore, or set NeverExpires for a certificate with no end; not both.");
        }

        long after = ValidAfter?.ToUnixTimeSeconds() ?? 0;
        ulong before = ValidBefore is { } end ? (ulong)Math.Max(0, end.ToUnixTimeSeconds()) : ulong.MaxValue;
        if (after < 0 || (ulong)after >= before)
        {
            throw new InvalidOperationException("The validity window starts before 1970 or is empty.");
        }

        if (_subject.Type == SshKeyType.Dsa)
        {
            SshDsa.Require(policy, CryptoUse.Sign);
        }
        else if (_subject.Type == SshKeyType.Rsa)
        {
            Require(policy.CheckKey(_subject.ToPublicKeyInfo(), CryptoUse.Sign, DateTimeOffset.UtcNow));
        }

        SshPublicKey caKey = SshPublicKey.FromPublicKeyInfo(ca.PublicKey);
        (string algorithm, SignatureSpec spec) = caKey.Type switch
        {
            SshKeyType.Ed25519 => ("ssh-ed25519", SignatureSpec.Ed25519()),
            SshKeyType.Rsa when RsaSignatureHash == HashAlgorithmName.SHA512 => ("rsa-sha2-512", SignatureSpec.RsaPkcs1(HashAlgorithmName.SHA512)),
            SshKeyType.Rsa when RsaSignatureHash == HashAlgorithmName.SHA256 => ("rsa-sha2-256", SignatureSpec.RsaPkcs1(HashAlgorithmName.SHA256)),
            SshKeyType.Rsa => throw new NotSupportedException("An RSA CA signs with SHA-256 or SHA-512."),
            SshKeyType.EcdsaP256 => (caKey.TypeName, SignatureSpec.Ecdsa(HashAlgorithmName.SHA256, EcdsaSignatureFormat.Rfc4754)),
            SshKeyType.EcdsaP384 => (caKey.TypeName, SignatureSpec.Ecdsa(HashAlgorithmName.SHA384, EcdsaSignatureFormat.Rfc4754)),
            SshKeyType.EcdsaP521 => (caKey.TypeName, SignatureSpec.Ecdsa(HashAlgorithmName.SHA512, EcdsaSignatureFormat.Rfc4754)),
            _ => throw new NotSupportedException($"A {caKey.TypeName} key does not sign OpenSSH certificates here."),
        };
        PolicyReport report = policy.CheckSignature(spec, ca.PublicKey, CryptoUse.Sign, DateTimeOffset.UtcNow);
        if (!report.IsAllowed)
        {
            throw new PolicyViolationException(report);
        }

        using var principals = new SshWriter();
        foreach (string principal in Principals)
        {
            byte[] bytes = Name(principal, "principal");
            if (bytes.Length == 0)
            {
                throw new InvalidOperationException("A principal is empty.");
            }

            principals.WriteString(bytes);
        }

        // sk-ssh-ed25519@openssh.com becomes sk-ssh-ed25519-cert-v01@openssh.com (PROTOCOL.u2f).
        string name = _subject.TypeName.EndsWith("@openssh.com", StringComparison.Ordinal) ? _subject.TypeName[..^"@openssh.com".Length] : _subject.TypeName;
        var fields = new SshReader(_subject.Blob.Span, "SSH public key");
        fields.ReadString();

        using var w = new SshWriter();
        w.WriteString(name + "-cert-v01@openssh.com");
        w.WriteString(RandomNumberGenerator.GetBytes(32));
        w.WriteRaw(fields.Remaining);
        w.WriteUInt64(Serial);
        w.WriteUInt32((uint)_type);
        w.WriteString(Name(KeyId, "key id"));
        w.WriteString(principals.Written);
        w.WriteUInt64((ulong)after);
        w.WriteUInt64(before);
        w.WriteString(Options(CriticalOptions, "critical options"));
        w.WriteString(Options(Extensions, "extensions"));
        w.WriteString(ReadOnlySpan<byte>.Empty); // reserved
        w.WriteString(caKey.Blob.Span);
        return new Prepared(caKey, algorithm, spec, w.ToArray());
    }

    private static void Require(PolicyDecision decision)
    {
        if (!decision.IsAllowed)
        {
            throw new PolicyViolationException(new PolicyReport([decision]));
        }
    }

    private static SshCertificate Finish(Prepared p, byte[] raw)
    {
        using var signature = new SshWriter();
        signature.WriteString(p.Algorithm);
        if (p.Spec.Kind == SignatureKind.Ecdsa)
        {
            using var rs = new SshWriter();
            rs.WriteMpint(raw.AsSpan(0, raw.Length / 2));
            rs.WriteMpint(raw.AsSpan(raw.Length / 2));
            signature.WriteString(rs.Written);
        }
        else
        {
            signature.WriteString(raw);
        }

        // A remote signer is not trusted to have signed what it was given, with the key it claimed.
        if (p.Ca.Verify(p.ToSign, signature.Written, CryptoPolicy.Permissive) != SshSignatureStatus.Valid)
        {
            throw new CryptographicException("The CA signature does not verify with the CA's public key.");
        }

        using var w = new SshWriter();
        w.WriteRaw(p.ToSign);
        w.WriteString(signature.Written);
        return SshCertificate.Parse(w.Written);
    }
}
