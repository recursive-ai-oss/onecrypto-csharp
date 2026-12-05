using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Primitives;

namespace RecursiveAI.OneCrypto.Fixing;

/// <summary>A key a fix generated: its PKCS #8 form for the user to keep, and the operating objects the fix itself needs.</summary>
public sealed class FixKey : IDisposable
{
    internal FixKey(FixTarget target, PrivateKeyInfo info, PublicKeyInfo publicKey, ISigningKey? signing, IDecryptionKey? decryption)
    {
        Target = target;
        Info = info;
        PublicKey = publicKey;
        Signing = signing;
        Decryption = decryption;
    }

    /// <summary>The algorithm this key was generated for.</summary>
    public FixTarget Target { get; }

    /// <summary>The private key as PKCS #8 (RFC 5958); post-quantum keys use the seed form of RFC 9881 and RFC 9935.</summary>
    public PrivateKeyInfo Info { get; }

    /// <summary>The matching public key.</summary>
    public PublicKeyInfo PublicKey { get; }

    /// <summary>The signing object, for a signature target; otherwise null.</summary>
    public ISigningKey? Signing { get; }

    /// <summary>The decryption object, for an encryption target; otherwise null.</summary>
    public IDecryptionKey? Decryption { get; }

    /// <summary>The private key as an unencrypted PKCS #8 PEM block. Handle it as the secret it is.</summary>
    public string ToPem() => Info.ToPem();

    /// <inheritdoc/>
    public void Dispose()
    {
        Signing?.Dispose();
        Decryption?.Dispose();
        Info.Dispose();
    }
}

/// <summary>Generates the new key for a fix, always on OneCrypto's own implementations.</summary>
internal static partial class FixKeys
{
    /// <summary>A fresh key for <paramref name="target"/> from the system random source.</summary>
    /// <exception cref="FixException">The target is not a key algorithm (<see cref="FixTargetKind.Same"/>) or has no certificate or CMS form yet.</exception>
    public static FixKey Generate(FixTarget target)
    {
        if (target.Kind == FixTargetKind.Ed25519)
        {
            Ed25519PrivateKey k = Ed25519PrivateKey.Generate();
            PrivateKeyInfo info = PrivateKeyInfo.FromEd25519(k, includePublicKey: true);
            return new FixKey(target, info, info.GetPublicKey(), PrivateKey.FromEd25519(k, ownsKey: true), null);
        }

        return GeneratePostQuantum(target)
            ?? throw new FixException(FixFailure.UnsupportedTarget, $"A new {target.Name} key cannot be generated here.");
    }

    // The post-quantum algorithms are in FixKeysPostQuantum.cs.
    private static partial FixKey? GeneratePostQuantum(FixTarget target);
}
