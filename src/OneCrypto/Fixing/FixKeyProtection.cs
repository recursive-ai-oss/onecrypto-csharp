using System.Linq;
using System.Text;
using RecursiveAI.OneCrypto.Pkcs;

namespace RecursiveAI.OneCrypto.Fixing;

/// <summary>How the private key a fix writes is protected.</summary>
internal static class FixKeyProtection
{
    private const string ClearHeader = "-----BEGIN PRIVATE KEY-----";
    private const int MaxSmallFile = 64 << 20;

    private const string Clear = "The new private key is written unprotected: the file being fixed held no protected key. --new-passphrase-file (NewPassphrase) protects it.";

    /// <summary>The passphrase for a new private key: the new one when given, else the one that opened the old key. Null writes it in the clear.</summary>
    /// <exception cref="FixException"><see cref="FixFailure.MissingInput"/>: the old key was protected, and there is neither a passphrase nor a request for a clear key.</exception>
    public static string? Choose(FixRequest r, (bool Protected, string? Passphrase) old) =>
        r.NewPassphrase is { Length: > 0 } fresh ? fresh
        : old.Passphrase is { Length: > 0 } ? old.Passphrase
        : !old.Protected || r.AllowUnencryptedKey ? null
        : throw new FixException(
            FixFailure.MissingInput,
            $"'{r.Path}': the old key was protected and the new one would be written unencrypted. Give a passphrase in NewPassphrase (--new-passphrase-file, or the old key's in --password-file), or ask for a clear key with AllowUnencryptedKey (--unencrypted-key).");

    /// <summary>Says in the report that a key was written in the clear because the old one was not protected.</summary>
    public static void NoteClear(FixResult result) => result.Add(FixAction.Skipped, "key-protection", Clear);

    /// <summary>Whether the input file holds a private key that needs a passphrase, and that passphrase when the request's opens it.</summary>
    public static (bool Protected, string? Passphrase) OldKey(FixRequest r)
    {
        if (new FileInfo(r.Path).Length > MaxSmallFile)
        {
            return default;
        }

        byte[] file = File.ReadAllBytes(r.Path);
        int clear = 0;
        bool locked = false;
        if (Crypto.TryLoad(file, out LoadedItems? open, out CryptoLoadException? error) && open is not null)
        {
            using (open)
            {
                clear = open.PrivateKeys.Count;
            }
        }
        else
        {
            locked = error?.Error == CryptoLoadError.PasswordRequired;
        }

        if (r.Password?.Invoke(r.Path) is { Length: > 0 } passphrase && Crypto.TryLoad(file, out LoadedItems? full, out _, _ => passphrase) && full is not null)
        {
            using (full)
            {
                if (full.PrivateKeys.Count > clear)
                {
                    return (true, passphrase);
                }
            }
        }

        return (locked, null);
    }

    /// <summary>Encrypts every clear PKCS #8 private key of a result (RFC 5958 §3), refuses, or leaves it clear and says so.</summary>
    public static void Apply(FixRequest r, FixResult result)
    {
        bool noted = false;
        foreach ((string role, byte[] bytes) in result.Files.ToArray())
        {
            if (!role.EndsWith("private-key", StringComparison.Ordinal) || !bytes.AsSpan().StartsWith(Encoding.ASCII.GetBytes(ClearHeader)))
            {
                continue;
            }

            (bool Protected, string? Passphrase) old = OldKey(r);
            if (Choose(r, old) is not { } passphrase)
            {
                if (!old.Protected && !noted)
                {
                    NoteClear(result);
                    noted = true;
                }

                continue;
            }

            using PrivateKeyInfo key = PrivateKeyInfo.FromPem(Encoding.ASCII.GetString(bytes));
            result.ReplaceFile(role, Encoding.ASCII.GetBytes(EncryptedPrivateKeyInfo.Create(key, passphrase).ToPem()));
            result.Redescribe(role, "unencrypted PKCS #8", "passphrase-protected PKCS #8");
        }
    }
}
