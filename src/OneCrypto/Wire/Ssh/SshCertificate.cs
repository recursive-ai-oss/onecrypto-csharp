using System.Linq;
using System.Text;

namespace RecursiveAI.OneCrypto.Wire.Ssh;

/// <summary>Whether an OpenSSH certificate authenticates a user or a host (PROTOCOL.certkeys).</summary>
public enum SshCertificateType
{
    /// <summary>A user certificate (type 1).</summary>
    User = 1,

    /// <summary>A host certificate (type 2).</summary>
    Host = 2,
}

/// <summary>A named option or extension of an OpenSSH certificate: its name and the raw data string that follows it.</summary>
public sealed record SshCertificateOption(string Name, ReadOnlyMemory<byte> Data)
{
    /// <summary>The five <c>permit-*</c> extensions that <c>ssh-keygen</c> puts in a user certificate by default, for a CA that wants the same.</summary>
    public static IReadOnlyList<SshCertificateOption> StandardUserExtensions { get; } = Array.AsReadOnly(
    [
        Flag("permit-X11-forwarding"), Flag("permit-agent-forwarding"), Flag("permit-port-forwarding"), Flag("permit-pty"), Flag("permit-user-rc"),
    ]);

    /// <summary>An option or extension with no data.</summary>
    public static SshCertificateOption Flag(string name) => new(name, ReadOnlyMemory<byte>.Empty);

    /// <summary>An option whose data is one <c>string</c> holding <paramref name="value"/> (UTF-8).</summary>
    public static SshCertificateOption WithText(string name, string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        using var w = new SshWriter();
        w.WriteString(System.Text.Encoding.UTF8.GetBytes(value));
        return new SshCertificateOption(name, w.ToArray());
    }

    /// <summary>The <c>force-command</c> critical option: the command that replaces whatever the user asks for.</summary>
    /// <exception cref="ArgumentException">The command is empty, holds a NUL or is not valid UTF-16.</exception>
    public static SshCertificateOption ForceCommand(string command)
    {
        ArgumentException.ThrowIfNullOrEmpty(command);
        if (command.Contains('\0', StringComparison.Ordinal))
        {
            throw new ArgumentException("The command holds a NUL.", nameof(command));
        }

        _ = new System.Text.UTF8Encoding(false, throwOnInvalidBytes: true).GetByteCount(command);
        return WithText("force-command", command);
    }

    /// <summary>The <c>source-address</c> critical option: the CIDR ranges the certificate is accepted from. The server checks them.
    /// Each is an IPv4 or IPv6 address with an optional prefix length, and no bit of the address may be set after the prefix.</summary>
    /// <exception cref="ArgumentException">There is no range, or one is not of that form (a pattern, <c>*</c>, a bad prefix length or host bits);
    /// the message names it.</exception>
    public static SshCertificateOption SourceAddress(params string[] cidrs)
    {
        ArgumentNullException.ThrowIfNull(cidrs);
        if (cidrs.Length == 0 || cidrs.Any(c => string.IsNullOrEmpty(c) || c.Contains(',', StringComparison.Ordinal)))
        {
            throw new ArgumentException("Give one or more address ranges, each on its own.", nameof(cidrs));
        }

        string list = string.Join(',', cidrs);
        return SshSourceAddress.FindInvalid(list) is { } bad
            ? throw new ArgumentException($"\"{bad}\" is not an address or an address range.", nameof(cidrs))
            : WithText("source-address", list);
    }

    /// <summary>The <c>verify-required</c> critical option: FIDO signatures must show user verification.</summary>
    public static SshCertificateOption VerifyRequired { get; } = Flag("verify-required");

    /// <summary>The <c>no-touch-required</c> extension: FIDO signatures need not show user presence.</summary>
    public static SshCertificateOption NoTouchRequired { get; } = Flag("no-touch-required");

    /// <summary>Reads data that is exactly one UTF-8 <c>string</c>, as <c>force-command</c> and <c>source-address</c> carry.
    /// For <c>source-address</c> it also returns false when an entry of the list is not an address or a range as
    /// <see cref="SourceAddress"/> describes, so that such a certificate matches no address.</summary>
    public bool TryReadText([System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out string? value)
    {
        if (TryReadUtf8(out value) && (Name != "source-address" || SshSourceAddress.FindInvalid(value) is null))
        {
            return true;
        }

        value = null;
        return false;
    }

    // The string as it is, whatever the option.
    internal bool TryReadUtf8([System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out string? value)
    {
        value = null;
        try
        {
            var r = new SshReader(Data.Span, "certificate option");
            ReadOnlySpan<byte> s = r.ReadString();
            r.ThrowIfNotEmpty();
            if (s.Contains((byte)0))
            {
                return false;
            }

            value = new System.Text.UTF8Encoding(false, throwOnInvalidBytes: true).GetString(s);
            return true;
        }
        catch (Exception e) when (e is SshParseException or System.Text.DecoderFallbackException)
        {
            return false;
        }
    }
}

/// <summary>
/// An OpenSSH certificate (<c>*-cert-v01@openssh.com</c>, format in PROTOCOL.certkeys): a public key signed by a CA key, with an
/// identity, principals, a validity window, critical options and extensions. Reading does not check the signature; call
/// <see cref="VerifySignature"/>. The blob is kept as received. A blob over 256 KiB, more than 256 principals, a principal
/// that is not UTF-8, a key id or principal that holds a NUL, and options that are repeated or out of order are refused.
/// </summary>
public sealed class SshCertificate
{
    private const string Suffix = "-cert-v01@openssh.com";

    // ssh-keygen refuses to certify more principals than this (observed against OpenSSH 10.6); the size bound is ours.
    internal const int MaxPrincipals = 256;
    internal const int MaxSize = 256 * 1024;
    private static readonly UTF8Encoding s_utf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
    private readonly byte[] _blob;
    private readonly int _signedLength;

    private SshCertificate(byte[] blob, string name, byte[] nonce, SshPublicKey key, ulong serial, SshCertificateType type, string keyId, string[] principals, ulong after, ulong before, SshCertificateOption[] critical, SshCertificateOption[] extensions, byte[] reserved, SshPublicKey ca, byte[] signature, int signedLength)
    {
        _blob = blob;
        TypeName = name;
        Nonce = nonce;
        PublicKey = key;
        Serial = serial;
        CertificateType = type;
        KeyId = keyId;
        Principals = principals;
        ValidAfterSeconds = after;
        ValidBeforeSeconds = before;
        CriticalOptions = critical;
        Extensions = extensions;
        Reserved = reserved;
        SignatureKey = ca;
        Signature = signature;
        _signedLength = signedLength;
    }

    /// <summary>The wire name, for example <c>ssh-ed25519-cert-v01@openssh.com</c>.</summary>
    public string TypeName { get; }

    /// <summary>The whole certificate blob as received.</summary>
    public ReadOnlyMemory<byte> Blob => _blob;

    /// <summary>The CA-chosen random nonce.</summary>
    public ReadOnlyMemory<byte> Nonce { get; }

    /// <summary>The certified public key.</summary>
    public SshPublicKey PublicKey { get; }

    /// <summary>The serial number (0 when the CA does not use serials).</summary>
    public ulong Serial { get; }

    /// <summary>User or host certificate.</summary>
    public SshCertificateType CertificateType { get; }

    /// <summary>The free-text key identifier that sshd logs. It need not be UTF-8 (some are Latin-1): each byte <c>b</c> that is not
    /// reads as the lone surrogate U+DC00 + <c>b</c>, so such an id equals no id written in UTF-8 and its bytes can be had back.
    /// The original bytes are also in <see cref="Blob"/>.</summary>
    public string KeyId { get; }

    /// <summary>The principals (user or host names) the certificate is valid for; empty means any.</summary>
    public IReadOnlyList<string> Principals { get; }

    /// <summary>The start of validity in seconds since the Unix epoch.</summary>
    public ulong ValidAfterSeconds { get; }

    /// <summary>The end of validity in seconds since the Unix epoch; <see cref="ulong.MaxValue"/> means no end.</summary>
    public ulong ValidBeforeSeconds { get; }

    /// <summary>The critical options, which a verifier must understand.</summary>
    public IReadOnlyList<SshCertificateOption> CriticalOptions { get; }

    /// <summary>The extensions, which a verifier may ignore.</summary>
    public IReadOnlyList<SshCertificateOption> Extensions { get; }

    /// <summary>The reserved field.</summary>
    public ReadOnlyMemory<byte> Reserved { get; }

    /// <summary>The CA's public key.</summary>
    public SshPublicKey SignatureKey { get; }

    /// <summary>The signature blob: a string with the algorithm name and a string with the signature.</summary>
    public ReadOnlyMemory<byte> Signature { get; }

    /// <summary>The bytes the CA signed: the certificate up to the signature.</summary>
    public ReadOnlyMemory<byte> SignedData => _blob.AsMemory(0, _signedLength);

    /// <summary>The start of validity.</summary>
    public DateTimeOffset ValidAfter => ToTime(ValidAfterSeconds);

    /// <summary>The end of validity, or <see cref="DateTimeOffset.MaxValue"/> when there is none.</summary>
    public DateTimeOffset ValidBefore => ToTime(ValidBeforeSeconds);

    private static DateTimeOffset ToTime(ulong s) => s > (ulong)DateTimeOffset.MaxValue.ToUnixTimeSeconds() ? DateTimeOffset.MaxValue : DateTimeOffset.FromUnixTimeSeconds((long)s);

    /// <summary>True when <paramref name="at"/> is within the validity window (inclusive of the start, exclusive of the end).</summary>
    public bool IsValidAt(DateTimeOffset at) => at >= ValidAfter && at < ValidBefore;

    /// <summary>
    /// Checks the CA's signature over <see cref="SignedData"/>, by the rules of <see cref="SshPublicKey.VerifySignature"/> under
    /// <see cref="Policy.CryptoPolicy.Standard"/>: <c>ssh-rsa</c> (SHA-1), <c>ssh-dss</c> and RSA keys under 1024 or over 16384 bits
    /// are <see cref="SshSignatureStatus.UnsupportedAlgorithm"/>.
    /// </summary>
    /// <remarks>
    /// <b><see cref="SshSignatureStatus.Valid"/> alone does not make the certificate acceptable.</b> There is no one call that does,
    /// and a step left out accepts what it should not. Before accepting a certificate, check all of these:
    /// <list type="number">
    /// <item><description><see cref="SignatureKey"/> is a CA you trust for this use.</description></item>
    /// <item><description>This method returns <see cref="SshSignatureStatus.Valid"/>.</description></item>
    /// <item><description><see cref="CertificateType"/> is the one expected: user or host.</description></item>
    /// <item><description>The time is at or after <see cref="ValidAfter"/> and before <see cref="ValidBefore"/>.</description></item>
    /// <item><description><see cref="Principals"/> holds the user or host name asked for. An empty list is valid for <i>any</i> name;
    /// decide whether you accept that.</description></item>
    /// <item><description>Every one of <see cref="CriticalOptions"/> is one you know and enforce; refuse the certificate otherwise.
    /// Check the data too: <c>force-command</c> and <c>source-address</c> must pass <see cref="SshCertificateOption.TryReadText"/>
    /// (do not use the raw bytes), and <c>verify-required</c> carries none.</description></item>
    /// <item><description>Neither the certificate nor the CA is revoked (<see cref="SshKrl.Check(SshCertificate)"/>).</description></item>
    /// <item><description>For a security-key CA, this method does not require that a person touched the key, verified who it was, or
    /// used a given web origin. If that matters, call <see cref="SshPublicKey.VerifySignature"/> on <see cref="SignatureKey"/> with
    /// <see cref="SignedData"/> and <see cref="Signature"/> and check what it reports.</description></item>
    /// <item><description>The peer proves it holds the private key of <see cref="PublicKey"/>, by the protocol's own signature.</description></item>
    /// </list>
    /// </remarks>
    /// <exception cref="AlgorithmNotSupportedException">The platform lacks the algorithm.</exception>
    public SshSignatureStatus VerifySignature() => SignatureKey.Verify(SignedData.Span, Signature.Span);

    /// <summary>The certificate as a <c>-cert.pub</c> line without a line end.</summary>
    public string ToLine(string? comment = null) => $"{TypeName} {Convert.ToBase64String(_blob)}{(string.IsNullOrEmpty(comment) ? string.Empty : " " + comment)}";

    /// <summary>The SHA-256 fingerprint of the certificate blob.</summary>
    public string Fingerprint => "SHA256:" + Convert.ToBase64String(System.Security.Cryptography.SHA256.HashData(_blob)).TrimEnd('=');

    /// <summary>Reads a certificate blob.</summary>
    /// <exception cref="SshParseException">The blob is malformed or of an unsupported type.</exception>
    public static SshCertificate Parse(ReadOnlySpan<byte> blob)
    {
        const string what = "SSH certificate";
        if (blob.Length > MaxSize)
        {
            throw new SshParseException(what, SshError.LimitExceeded, "the certificate is larger than 256 KiB");
        }

        var r = new SshReader(blob, what);
        string name = r.ReadAscii();
        if (!name.EndsWith(Suffix, StringComparison.Ordinal))
        {
            throw new SshParseException(what, SshError.InvalidValue, "not a certificate type name");
        }

        string baseName = name[..^Suffix.Length];
        if (baseName.StartsWith("sk-", StringComparison.Ordinal))
        {
            baseName += "@openssh.com"; // PROTOCOL.u2f: sk-ssh-ed25519-cert-v01@openssh.com certifies sk-ssh-ed25519@openssh.com
        }
        byte[] nonce = r.ReadString().ToArray();

        // Read the subject key's fields, then rebuild its plain public-key blob from the bytes they used.
        int before = r.Remaining.Length;
        ReadOnlySpan<byte> start = r.Remaining;
        _ = SshPublicKey.ReadFields(ref r, baseName, []);
        int used = before - r.Remaining.Length;
        using var w = new SshWriter();
        w.WriteString(baseName);
        w.WriteRaw(start[..used]);
        SshPublicKey key = SshPublicKey.Parse(w.Written);

        ulong serial = r.ReadUInt64();
        uint type = r.ReadUInt32();
        if (type is not (1 or 2))
        {
            throw new SshParseException(what, SshError.InvalidValue, "the certificate type must be 1 (user) or 2 (host)");
        }

        string keyId = KeyIdName(r.ReadString(), what);
        var principals = new List<string>();
        var pr = new SshReader(r.ReadString(), what);
        while (pr.HasData)
        {
            if (principals.Count == MaxPrincipals)
            {
                throw new SshParseException(what, SshError.LimitExceeded, "more than 256 principals");
            }

            principals.Add(Text(pr.ReadString(), what));
        }

        ulong after = r.ReadUInt64();
        ulong until = r.ReadUInt64();
        SshCertificateOption[] critical = Options(r.ReadString(), what);
        SshCertificateOption[] extensions = Options(r.ReadString(), what);
        byte[] reserved = r.ReadString().ToArray();
        byte[] caBlob = r.ReadString().ToArray();
        int signedLength = blob.Length - r.Remaining.Length;
        byte[] signature = r.ReadString().ToArray();
        r.ThrowIfNotEmpty();
        SshPublicKey ca = SshPublicKey.Parse(caBlob);
        return new SshCertificate(blob.ToArray(), name, nonce, key, serial, (SshCertificateType)type, keyId, [.. principals], after, until, critical, extensions, reserved, ca, signature, signedLength);
    }

    private static string KeyIdName(ReadOnlySpan<byte> bytes, string what) => bytes.Contains((byte)0)
        ? throw new SshParseException(what, SshError.InvalidValue, "a name holds a NUL")
        : SshKeyId.Decode(bytes);

    private static string Text(ReadOnlySpan<byte> bytes, string what)
    {
        // A NUL or a replaced byte would make two different names compare equal somewhere downstream.
        if (bytes.Contains((byte)0))
        {
            throw new SshParseException(what, SshError.InvalidValue, "a name holds a NUL");
        }

        try
        {
            return s_utf8.GetString(bytes);
        }
        catch (DecoderFallbackException)
        {
            throw new SshParseException(what, SshError.InvalidValue, "a name is not valid UTF-8");
        }
    }

    private static SshCertificateOption[] Options(ReadOnlySpan<byte> data, string what)
    {
        var list = new List<SshCertificateOption>();
        var r = new SshReader(data, what);
        while (r.HasData)
        {
            string n = r.ReadAscii();

            // PROTOCOL.certkeys: options are in lexical order and each name appears once. Two force-command values must not be possible.
            if (list.Count > 0 && string.CompareOrdinal(list[^1].Name, n) >= 0)
            {
                throw new SshParseException(what, SshError.InvalidValue, "an option is repeated or out of order");
            }

            list.Add(new SshCertificateOption(n, r.ReadString().ToArray()));
        }

        return [.. list];
    }

    /// <summary>Reads a certificate blob, returning false instead of throwing.</summary>
    public static bool TryParse(ReadOnlySpan<byte> blob, out SshCertificate? certificate)
    {
        try
        {
            certificate = Parse(blob);
            return true;
        }
        catch (SshParseException)
        {
            certificate = null;
            return false;
        }
    }

    /// <summary>Reads a <c>-cert.pub</c> line: <c>type-cert-v01@openssh.com base64 [comment]</c>.</summary>
    /// <exception cref="SshParseException">The line is not a certificate.</exception>
    public static SshCertificate ParseLine(string line)
    {
        ArgumentNullException.ThrowIfNull(line);
        string[] parts = line.Trim().Split([' ', '\t'], 3, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2)
        {
            throw new SshParseException("SSH certificate line", SshError.InvalidValue, "expected a type and a base64 certificate");
        }

        byte[] blob;
        try
        {
            blob = Convert.FromBase64String(parts[1]);
        }
        catch (FormatException)
        {
            throw new SshParseException("SSH certificate line", SshError.InvalidValue, "the certificate is not valid base64");
        }

        SshCertificate c = Parse(blob);
        return c.TypeName == parts[0] ? c : throw new SshParseException("SSH certificate line", SshError.InvalidValue, "the type in the line differs from the one inside the certificate");
    }
}
