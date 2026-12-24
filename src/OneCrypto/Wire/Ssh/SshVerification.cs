using System.Buffers.Binary;
using System.Buffers.Text;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Primitives;

namespace RecursiveAI.OneCrypto.Wire.Ssh;

/// <summary>
/// What checking an SSH signature found. For FIDO signatures it carries what the authenticator (and, for WebAuthn, the browser) asserted;
/// those values mean something only when <see cref="Status"/> is <see cref="SshSignatureStatus.Valid"/>.
/// </summary>
/// <param name="Status">The verdict.</param>
/// <param name="Algorithm">The signature algorithm named in the blob; empty when the blob could not be read.</param>
public sealed record SshSignatureCheck(SshSignatureStatus Status, string Algorithm)
{
    /// <summary>For FIDO signatures, the authenticator's flags octet; otherwise null.</summary>
    public byte? Flags { get; init; }

    /// <summary>For FIDO signatures, the authenticator's signature counter; otherwise null.</summary>
    public uint? Counter { get; init; }

    /// <summary>
    /// The authenticator saw a person touch it. The check does <b>not</b> require it: a server demands it unless the key or certificate says
    /// <c>no-touch-required</c>.
    /// </summary>
    public bool UserPresent => (Flags.GetValueOrDefault() & 0x01) != 0;

    /// <summary>The authenticator verified who the person is (PIN or biometric). Required by <c>verify-required</c>; not checked here.</summary>
    public bool UserVerified => (Flags.GetValueOrDefault() & 0x04) != 0;

    /// <summary>
    /// For WebAuthn signatures, the web origin that asked for the signature; otherwise null. It is bound by the signature, and <b>the caller
    /// decides</b> which origins it accepts: any web page the user's authenticator will answer can produce a valid signature.
    /// </summary>
    public string? Origin { get; init; }

    /// <summary>For WebAuthn signatures, the client data the browser signed (JSON); otherwise empty.</summary>
    public ReadOnlyMemory<byte> ClientData { get; init; }

    /// <summary>For WebAuthn signatures, the authenticator extension data; otherwise empty.</summary>
    public ReadOnlyMemory<byte> Extensions { get; init; }
}

public sealed partial class SshPublicKey
{
    private const string WebAuthnP256 = "webauthn-sk-ecdsa-sha2-nistp256@openssh.com";
    private const int MaxWebAuthnField = 64 * 1024;

    // Bounds the cost of checking a signature from someone not yet authenticated.
    private const int MaxRsaBits = 16384;

    /// <summary>
    /// Checks an SSH signature blob (the algorithm name and the signature) over <paramref name="data"/> with this key: <c>ssh-ed25519</c>,
    /// <c>rsa-sha2-256</c>/<c>512</c>, <c>ssh-rsa</c> (SHA-1), <c>ecdsa-sha2-nistp*</c>, <c>ssh-dss</c>, the two <c>sk-</c> algorithms and
    /// <c>webauthn-sk-ecdsa-sha2-nistp256@openssh.com</c> (PROTOCOL.u2f). The name inside the blob must be one the caller allows and one
    /// this key can make. For security keys, touch and user verification are reported, not required.
    /// </summary>
    /// <param name="data">The signed data.</param>
    /// <param name="signatureBlob">The signature blob.</param>
    /// <param name="allowedAlgorithms">
    /// The signature algorithm names to accept, compared exactly. These are the names written in signature blobs, not certificate type
    /// names. Name <c>ssh-rsa</c> only for a peer that cannot do SHA-2.
    /// </param>
    /// <param name="policy">
    /// Decides whether <c>ssh-dss</c> is accepted and the smallest RSA key; null is <see cref="CryptoPolicy.Standard"/>, which refuses
    /// <c>ssh-dss</c> even when it is named. A refusal is <see cref="SshSignatureStatus.UnsupportedAlgorithm"/>.
    /// </param>
    /// <exception cref="AlgorithmNotSupportedException">The platform lacks the algorithm.</exception>
    public SshSignatureCheck VerifySignature(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signatureBlob, IReadOnlyCollection<string> allowedAlgorithms, CryptoPolicy? policy = null)
    {
        ArgumentNullException.ThrowIfNull(allowedAlgorithms);
        policy ??= CryptoPolicy.Standard;
        string algorithm = string.Empty;
        try
        {
            var r = new SshReader(signatureBlob, "SSH signature");
            algorithm = r.ReadAscii();
            var refused = new SshSignatureCheck(SshSignatureStatus.UnsupportedAlgorithm, algorithm);
            if (!allowedAlgorithms.Contains(algorithm, StringComparer.Ordinal))
            {
                return refused;
            }

            switch (Type)
            {
                case SshKeyType.Dsa when algorithm == "ssh-dss":
                {
                    ReadOnlySpan<byte> signature = r.ReadString();
                    r.ThrowIfNotEmpty();
                    return SshDsa.Decide(policy, CryptoUse.Verify).IsAllowed ? new SshSignatureCheck(VerifyDsa(data, signature), algorithm) : refused;
                }

                case SshKeyType.SkEd25519 when algorithm == TypeName:
                case SshKeyType.SkEcdsaP256 when algorithm == TypeName || algorithm == WebAuthnP256:
                    return VerifyFido(ref r, algorithm, data);
                case SshKeyType.Rsa when KeySizeBits > MaxRsaBits || !policy.CheckKey(ToPublicKeyInfo(), CryptoUse.Verify, DateTimeOffset.UtcNow).IsAllowed:
                    return refused;
                case SshKeyType.Rsa when algorithm is "ssh-rsa" or "rsa-sha2-256" or "rsa-sha2-512":
                {
                    ReadOnlySpan<byte> signature = r.ReadString();
                    r.ThrowIfNotEmpty();
                    return new SshSignatureCheck(VerifyRsa(algorithm, data, signature), algorithm);
                }

                case SshKeyType.Ed25519 or SshKeyType.EcdsaP256 or SshKeyType.EcdsaP384 or SshKeyType.EcdsaP521 when algorithm == TypeName:
                    return new SshSignatureCheck(VerifyEdwardsOrEcdsa(data, ref r), algorithm);
                default:
                    return refused; // not a name this key can make
            }
        }
        catch (Exception e) when (e is SshParseException or CryptographicException)
        {
            return new SshSignatureCheck(SshSignatureStatus.Invalid, algorithm);
        }
    }

    private SshSignatureStatus VerifyRsa(string algorithm, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        int length = _b.AsSpan().TrimStart((byte)0).Length;
        if (signature.IsEmpty || signature.Length > length)
        {
            return SshSignatureStatus.Invalid;
        }

        // Some senders drop the leading zero bytes of the integer; RFC 8017 §8.2.2 wants the modulus length.
        byte[] padded = new byte[length];
        signature.CopyTo(padded.AsSpan(length - signature.Length));
        HashAlgorithmName hash = algorithm switch
        {
            "rsa-sha2-256" => HashAlgorithmName.SHA256,
            "rsa-sha2-512" => HashAlgorithmName.SHA512,
            _ => HashAlgorithmName.SHA1, // ssh-rsa (RFC 4253 §6.6): reached only when the caller names it
        };
        return SignatureSpec.RsaPkcs1(hash).Verify(ToPublicKeyInfo(), data, padded).Status == SignatureStatus.Valid ? SshSignatureStatus.Valid : SshSignatureStatus.Invalid;
    }

    private SshSignatureCheck VerifyFido(ref SshReader r, string algorithm, ReadOnlySpan<byte> data)
    {
        ReadOnlySpan<byte> signature = r.ReadString();
        byte flags = r.ReadByte();
        uint counter = r.ReadUInt32();
        bool webauthn = algorithm == WebAuthnP256;
        ReadOnlySpan<byte> origin = default, clientData = default, extensions = default;
        if (webauthn)
        {
            origin = r.ReadString();
            clientData = r.ReadString();
            extensions = r.ReadString();
        }

        r.ThrowIfNotEmpty();
        var invalid = new SshSignatureCheck(SshSignatureStatus.Invalid, algorithm);
        string? originText = null;
        if (webauthn)
        {
            // WebAuthn §6.1: an assertion carries no attested credential data (AT), and the ED flag and the extension data go
            // together. OpenSSH refuses both departures.
            if ((flags & 0x40) != 0 || ((flags & 0x80) != 0) != !extensions.IsEmpty || !ClientDataMatches(clientData, data, origin, out originText))
            {
                return invalid;
            }
        }

        // PROTOCOL.u2f: SHA256(application) || flags || counter || extensions || SHA256(message or clientData).
        byte[] signed = new byte[32 + 1 + 4 + extensions.Length + 32];
        SHA256.HashData(ApplicationBytes(), signed);
        signed[32] = flags;
        BinaryPrimitives.WriteUInt32BigEndian(signed.AsSpan(33), counter);
        extensions.CopyTo(signed.AsSpan(37));
        SHA256.HashData(webauthn ? clientData : data, signed.AsSpan(37 + extensions.Length));

        bool ok;
        if (Type == SshKeyType.SkEd25519)
        {
            ok = signature.Length == 64 && Ed25519.Verify(_a, signed, signature);
        }
        else
        {
            ok = VerifyEcdsa(signed, signature, 32, HashAlgorithmName.SHA256);
        }

        return new SshSignatureCheck(ok ? SshSignatureStatus.Valid : SshSignatureStatus.Invalid, algorithm)
        {
            Flags = flags,
            Counter = counter,
            Origin = originText,
            ClientData = clientData.ToArray(),
            Extensions = extensions.ToArray(),
        };
    }

    // The application string as it is on the wire: the last field of an sk key blob.
    private ReadOnlySpan<byte> ApplicationBytes()
    {
        var r = new SshReader(_blob, "SSH public key");
        ReadOnlySpan<byte> last = default;
        while (r.HasData)
        {
            last = r.ReadString();
        }

        return last;
    }

    private bool VerifyEcdsa(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, int n, HashAlgorithmName hash)
    {
        var sr = new SshReader(signature, "SSH ECDSA signature");
        ReadOnlySpan<byte> rr = sr.ReadMpint();
        ReadOnlySpan<byte> ss = sr.ReadMpint();
        sr.ThrowIfNotEmpty();
        if (rr.Length > n || ss.Length > n)
        {
            return false;
        }

        byte[] p1363 = new byte[2 * n];
        rr.CopyTo(p1363.AsSpan(n - rr.Length));
        ss.CopyTo(p1363.AsSpan((2 * n) - ss.Length));
        try
        {
            using ECDsa ec = ToECDsa();
            return ec.VerifyData(data, p1363, hash);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    // The signature is only about `data` if the browser's client data says so: WebAuthn §5.8.1.2 fixes the order type, challenge, origin.
    // OpenSSH 10.6 compares that prefix; we also require the whole to be one JSON object with no repeated member.
    private static bool ClientDataMatches(ReadOnlySpan<byte> clientData, ReadOnlySpan<byte> data, ReadOnlySpan<byte> origin, out string? originText)
    {
        originText = null;
        if (clientData.Length > MaxWebAuthnField || origin.Length > MaxWebAuthnField || data.Length > MaxWebAuthnField)
        {
            return false;
        }

        foreach (byte b in origin)
        {
            if (b < 0x20 || b is (byte)'"' or (byte)'\\')
            {
                return false;
            }
        }

        byte[] prefix = [.. "{\"type\":\"webauthn.get\",\"challenge\":\""u8, .. Encoding.ASCII.GetBytes(Base64Url.EncodeToString(data)), .. "\",\"origin\":\""u8, .. origin, (byte)'"'];
        if (clientData.Length <= prefix.Length || !clientData.StartsWith(prefix) || clientData[prefix.Length] is not ((byte)',' or (byte)'}'))
        {
            return false;
        }

        try
        {
            using JsonDocument json = JsonDocument.Parse(clientData.ToArray(), new JsonDocumentOptions { AllowDuplicateProperties = false });
            if (json.RootElement.ValueKind != JsonValueKind.Object)
            {
                return false;
            }

            originText = new UTF8Encoding(false, throwOnInvalidBytes: true).GetString(origin);
            return true;
        }
        catch (Exception e) when (e is JsonException or DecoderFallbackException or InvalidOperationException)
        {
            return false;
        }
    }
}
