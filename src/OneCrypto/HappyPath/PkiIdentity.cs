using System.Linq;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Pem;
using RecursiveAI.OneCrypto.Pkcs;

namespace RecursiveAI.OneCrypto;

/// <summary>
/// A certificate together with the private key it certifies and the certificates above it: what a PFX file holds, and what <see cref="Pki"/>
/// creates and issues. It is a plain holder: <see cref="Cms"/> and <see cref="Pki"/> take it so that signing, issuing and encrypting need no
/// wiring, and the layers below take its parts.
/// </summary>
/// <remarks>
/// The private key is held until <see cref="Dispose"/>, which zeroes the library's own copy (a managed runtime cannot promise that no other
/// copy remains). Keys that live in an operating-system store, a token or an agent are used through <see cref="ISigningKey"/> directly with
/// the <see cref="Certificate"/>; this type is for keys the library can hold.
/// </remarks>
public sealed class PkiIdentity : IDisposable
{
    private readonly PrivateKeyInfo? _info;
    private readonly IKey _key;
    private readonly LoadedItems? _loaded;
    private bool _disposed;

    internal PkiIdentity(Certificate certificate, IReadOnlyList<Certificate> chain, IKey key, PrivateKeyInfo? info, LoadedItems? loaded = null)
    {
        Certificate = certificate;
        Chain = chain;
        _key = key;
        _info = info;
        _loaded = loaded;
    }

    /// <summary>The certificate that names the key.</summary>
    public Certificate Certificate { get; }

    /// <summary>
    /// The certificates above <see cref="Certificate"/> that came with it, nearest issuer first when this identity was issued by <see cref="Pki"/>; in the
    /// file's order when loaded from a PFX. The self-signed root is included, because a dev CA's root is what a peer has to be given to trust the chain.
    /// </summary>
    public IReadOnlyList<Certificate> Chain { get; }

    /// <summary>The key as a signing key, or null when the key cannot sign (a key-establishment key).</summary>
    public ISigningKey? SigningKey => _key as ISigningKey;

    /// <summary>The key as a decryption key, or null when the key cannot decrypt (a signature key).</summary>
    public IDecryptionKey? DecryptionKey => _key as IDecryptionKey;

    /// <summary>The key as an agreement key (ECDH, X25519, X448), or null.</summary>
    public IAgreementKey? AgreementKey => _key as IAgreementKey;

    /// <summary>The key, whatever it can do.</summary>
    public IKey Key => _key;

    /// <summary>The private key in PKCS #8 form, or null when the key is held elsewhere.</summary>
    public PrivateKeyInfo? PrivateKey => _info;

    /// <summary>The certificate and the chain, as PEM text, leaf first.</summary>
    public string CertificatesToPem() => string.Concat(new[] { Certificate }.Concat(Chain).Select(static c => PemCodec.Write("CERTIFICATE", c.Encoded.Span)));

    /// <summary>
    /// The private key as unencrypted PKCS #8 PEM (<c>PRIVATE KEY</c>). Write it to a file only with restricted permissions.
    /// </summary>
    /// <exception cref="InvalidOperationException">The key is not held by the library.</exception>
    public string PrivateKeyToPem() => (_info ?? throw new InvalidOperationException("The private key is not held by the library.")).ToPem();

    /// <summary>
    /// Writes a PKCS #12 file with the key, the certificate and the chain, protected by <paramref name="password"/> with the library's default
    /// protection (PBES2 with AES-256, PBKDF2 with SHA-256, and a SHA-256 MAC). Use <see cref="Pkcs12File"/> to choose another protection.
    /// </summary>
    /// <param name="password">The password. It must not be empty.</param>
    /// <returns>The DER file.</returns>
    /// <exception cref="InvalidOperationException">The key is not held by the library.</exception>
    public byte[] ToPkcs12(string password)
    {
        ArgumentException.ThrowIfNullOrEmpty(password);
        PrivateKeyInfo info = _info ?? throw new InvalidOperationException("The private key is not held by the library.");
        return Pkcs12File.Create(info, Certificate, Chain, password).Encoded.ToArray();
    }

    /// <summary>Opens a PKCS #12 file (PFX, P12) that holds a private key with its certificate. Equivalent to <see cref="Crypto.Load(ReadOnlySpan{byte}, Func{string, string?}?)"/>.</summary>
    /// <param name="pfx">The file's bytes.</param>
    /// <param name="password">The password; null for a file without one.</param>
    /// <returns>The first private key in the file, with its certificate and the other certificates as the chain.</returns>
    /// <exception cref="CryptoLoadException">The file cannot be read, the password is wrong, or it holds no private key with a certificate.</exception>
    public static PkiIdentity FromPkcs12(ReadOnlySpan<byte> pfx, string? password) => FromItems(Crypto.Load(pfx, _ => password));

    /// <summary>Opens a PKCS #12 file from disk. See <see cref="FromPkcs12(ReadOnlySpan{byte}, string?)"/>.</summary>
    /// <param name="path">The file.</param>
    /// <param name="password">The password; null for a file without one.</param>
    /// <returns>The identity.</returns>
    /// <exception cref="CryptoLoadException">As for the span overload.</exception>
    public static PkiIdentity Load(string path, string? password) => FromItems(Crypto.Load(path, _ => password));

    private static PkiIdentity FromItems(LoadedItems items)
    {
        try
        {
            LoadedPrivateKey? key = items.PrivateKeys.FirstOrDefault(static k => k.Certificate is not null);
            if (key is null || key.Certificate is null)
            {
                throw new CryptoLoadException("The file holds no private key with its certificate.");
            }

            IKey? usable = (IKey?)key.Signing ?? (IKey?)key.Decryption ?? key.Agreement;
            if (usable is null)
            {
                throw new CryptoLoadException("The private key's algorithm has no signing, decryption or agreement use here.");
            }

            Certificate leaf = key.Certificate;
            Certificate[] chain = [.. items.Certificates.Where(c => !c.Equals(leaf))];
            return new PkiIdentity(leaf, chain, usable, key.Info, items);
        }
        catch
        {
            items.Dispose();
            throw;
        }
    }

    /// <summary>Zeroes and releases the key.</summary>
    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        if (_loaded is not null)
        {
            _loaded.Dispose();
        }
        else
        {
            _key.Dispose();
            _info?.Dispose();
        }
    }
}
