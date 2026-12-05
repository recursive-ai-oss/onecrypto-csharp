using System.Linq;
using Azure;
using Azure.Core;
using Azure.Security.KeyVault.Keys;
using Azure.Security.KeyVault.Keys.Cryptography;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Keys;

namespace RecursiveAI.OneCrypto.AzureKeyVault;

/// <summary>Opens keys held in Azure Key Vault or Managed HSM.</summary>
/// <remarks>
/// Opening reads the key's public part (one <c>GET /keys/{name}</c>); nothing secret is read, because the service never returns it. The caller supplies the
/// <see cref="TokenCredential"/> (this package does not reference Azure.Identity) and so decides how the process authenticates. The credential needs the
/// vault's <c>get</c> permission on keys to open one, and <c>sign</c> and/or <c>decrypt</c> to use it (roles <i>Key Vault Reader</i> or <i>Crypto User</i>,
/// or the matching access policy). Key Vault offers RSA and EC keys; it has no post-quantum key types and no key agreement today.
/// </remarks>
public static class AzureKeyVaultKeys
{
    /// <summary>Opens the key named by a key identifier (<c>https://&lt;vault&gt;/keys/&lt;name&gt;</c>, with or without <c>/&lt;version&gt;</c>; without one the newest enabled version).</summary>
    /// <exception cref="AzureKeyVaultException">The vault refused or could not be reached (see <see cref="AzureKeyVaultException.Outcome"/>).</exception>
    /// <exception cref="AlgorithmNotSupportedException">The key is not an RSA or EC key (an AES key, say) or its curve is not one Key Vault signs with.</exception>
    public static async Task<AzureKeyVaultKey> OpenAsync(Uri keyIdentifier, TokenCredential credential, AzureKeyVaultOptions? options = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(keyIdentifier);
        ArgumentNullException.ThrowIfNull(credential);
        options ??= new AzureKeyVaultOptions();
        var id = new KeyVaultKeyIdentifier(keyIdentifier);
        KeyVaultKey key;
        try
        {
            key = (await new KeyClient(id.VaultUri, credential, KeyClientOptionsFor(options)).GetKeyAsync(id.Name, id.Version, cancellationToken).ConfigureAwait(false)).Value;
        }
        catch (RequestFailedException e)
        {
            throw AzureKeyVaultKey.Map(e, "reading the key");
        }

        return From(key, credential, options);
    }

    /// <summary>Opens a key by vault address, name and optional version.</summary>
    public static Task<AzureKeyVaultKey> OpenAsync(Uri vaultUri, string keyName, TokenCredential credential, string? version = null, AzureKeyVaultOptions? options = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(vaultUri);
        ArgumentException.ThrowIfNullOrEmpty(keyName);
        return OpenAsync(Identifier(vaultUri, keyName, version), credential, options, cancellationToken);
    }

    /// <summary>Synchronous twin of <see cref="OpenAsync(Uri, TokenCredential, AzureKeyVaultOptions?, CancellationToken)"/>.</summary>
    public static AzureKeyVaultKey Open(Uri keyIdentifier, TokenCredential credential, AzureKeyVaultOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(keyIdentifier);
        ArgumentNullException.ThrowIfNull(credential);
        options ??= new AzureKeyVaultOptions();
        var id = new KeyVaultKeyIdentifier(keyIdentifier);
        KeyVaultKey key;
        try
        {
            key = new KeyClient(id.VaultUri, credential, KeyClientOptionsFor(options)).GetKey(id.Name, id.Version).Value;
        }
        catch (RequestFailedException e)
        {
            throw AzureKeyVaultKey.Map(e, "reading the key");
        }

        return From(key, credential, options);
    }

    /// <summary>
    /// Wraps a key the caller already read with the SDK (for example from a listing). The key must carry its public part (<see cref="KeyVaultKey.Key"/>).
    /// </summary>
    public static AzureKeyVaultKey From(KeyVaultKey key, TokenCredential credential, AzureKeyVaultOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(credential);
        options ??= new AzureKeyVaultOptions();
        JsonWebKey jwk = key.Key ?? throw new ArgumentException("The key has no public part.", nameof(key));
        bool hsm = key.KeyType == KeyType.RsaHsm || key.KeyType == KeyType.EcHsm;
        string platform = AzureKeyVaultKey.PlatformName;

        KeyCapabilities caps = KeyCapabilities.None;
        IReadOnlyCollection<KeyOperation> ops = key.KeyOperations;
        bool all = ops.Count == 0;
        if (all || Enumerable.Contains(ops, KeyOperation.Sign))
        {
            caps |= KeyCapabilities.Sign;
        }

        PublicKeyInfo pub;
        bool rsa = key.KeyType == KeyType.Rsa || key.KeyType == KeyType.RsaHsm;
        if (rsa)
        {
            if (all || Enumerable.Contains(ops, KeyOperation.Decrypt))
            {
                caps |= KeyCapabilities.Decrypt;
            }

            if (jwk.N is not { Length: > 0 } n || jwk.E is not { Length: > 0 } e)
            {
                throw new ArgumentException("The RSA key has no modulus or exponent.", nameof(key));
            }

            // RFC 8017 Appendix A.1.1: RSAPublicKey inside the SubjectPublicKeyInfo, with the NULL parameters of rsaEncryption.
            byte[] rsaKey = DerWriter.Sequence(DerWriter.UnsignedInteger(n), DerWriter.UnsignedInteger(e));
            pub = PublicKeyInfo.Parse(DerWriter.Sequence(
                DerWriter.Sequence(DerWriter.Oid(KnownOids.RsaEncryption), DerWriter.Null()),
                BitString(rsaKey)));
        }
        else if (key.KeyType == KeyType.Ec || key.KeyType == KeyType.EcHsm)
        {
            string? curve = jwk.CurveName?.ToString() switch
            {
                "P-256" => KnownOids.P256,
                "P-384" => KnownOids.P384,
                "P-521" => KnownOids.P521,
                "P-256K" or "SECP256K1" => "1.3.132.0.10",
                _ => null,
            };
            if (curve is null)
            {
                throw new AlgorithmNotSupportedException($"EC curve {jwk.CurveName}", platform, "Key Vault signs with P-256, P-384, P-521 and secp256k1 keys");
            }

            if (jwk.X is not { Length: > 0 } x || jwk.Y is not { Length: > 0 } y)
            {
                throw new ArgumentException("The EC key has no coordinates.", nameof(key));
            }

            int size = curve == KnownOids.P521 ? 66 : curve == KnownOids.P384 ? 48 : 32;
            if (x.Length > size || y.Length > size)
            {
                throw new ArgumentException("An EC coordinate is longer than the curve allows.", nameof(key));
            }

            // SEC 1 §2.3.3: the uncompressed point, 0x04 || X || Y, each coordinate padded on the left to the field size (the service may drop leading zeros).
            var point = new byte[1 + (2 * size)];
            point[0] = 4;
            x.CopyTo(point, 1 + size - x.Length);
            y.CopyTo(point, 1 + (2 * size) - y.Length);
            pub = PublicKeyInfo.Parse(DerWriter.Sequence(
                DerWriter.Sequence(DerWriter.Oid(KnownOids.EcPublicKey), DerWriter.Oid(curve)),
                BitString(point)));
        }
        else
        {
            throw new AlgorithmNotSupportedException($"Key Vault key type {key.KeyType}", platform, "only RSA and EC keys sign or decrypt through this adapter");
        }

        var cryptoOptions = new CryptographyClientOptions();
        options.ConfigureClient?.Invoke(cryptoOptions);
        var client = new CryptographyClient(key.Id, credential, cryptoOptions);
        string? version = key.Properties?.Version;
        return rsa
            ? new AzureKeyVaultRsaKey(key.Id, key.Name, version, pub, hsm, caps, client, options)
            : new AzureKeyVaultEcKey(key.Id, key.Name, version, pub, hsm, caps, client, options);
    }

    private static KeyClientOptions KeyClientOptionsFor(AzureKeyVaultOptions options)
    {
        var o = new KeyClientOptions();
        options.ConfigureClient?.Invoke(o);
        return o;
    }

    private static Uri Identifier(Uri vaultUri, string name, string? version)
    {
        string baseUri = vaultUri.GetLeftPart(UriPartial.Authority);
        return new Uri($"{baseUri}/keys/{Uri.EscapeDataString(name)}{(string.IsNullOrEmpty(version) ? string.Empty : "/" + Uri.EscapeDataString(version))}");
    }

    private static byte[] BitString(byte[] contents) => DerWriter.Tlv(0x03, [0], contents);
}
