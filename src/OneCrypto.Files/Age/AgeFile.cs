using System.Security.Cryptography;

namespace RecursiveAI.OneCrypto.Files;

/// <summary>
/// age v1 encryption and decryption (C2SP age) as stream pipelines with sync and async twins and span one-shots. The header is read
/// synchronously (it is small and bounded); the payload is processed one 64 KiB chunk at a time, so memory use does not depend on
/// the size of the file.
/// </summary>
public static class AgeFile
{
    private static void CheckRecipients(IReadOnlyList<AgeRecipient> recipients)
    {
        ArgumentNullException.ThrowIfNull(recipients);
        if (recipients.Count == 0)
        {
            throw new ArgumentException("At least one recipient is required.", nameof(recipients));
        }

        if (recipients.Count > 1 && recipients.Any(r => r.RequiresSoleRecipient))
        {
            throw new ArgumentException("A passphrase recipient cannot be combined with other recipients.", nameof(recipients));
        }

        // C2SP age: a file for a post-quantum recipient should not also go to a classical one, which would undo the protection.
        if (recipients.Any(r => !r.IsQuantumVulnerable) && recipients.Any(r => r.IsQuantumVulnerable))
        {
            throw new ArgumentException("A post-quantum recipient cannot be combined with classical recipients.", nameof(recipients));
        }
    }

    /// <summary>
    /// Starts an encrypted file on <paramref name="destination"/>: writes the header and returns a stream that encrypts what is written
    /// to it. Dispose it to write the final chunk (and the armor end line).
    /// </summary>
    /// <param name="destination">Receives the age file.</param>
    /// <param name="recipients">One or more recipients; a passphrase recipient must be the only one, and post-quantum recipients cannot be mixed with classical ones.</param>
    /// <param name="armor">Write ASCII armor instead of binary.</param>
    /// <param name="leaveOpen">Keep <paramref name="destination"/> open when the returned stream is disposed.</param>
    /// <returns>A write-only stream.</returns>
    /// <exception cref="ArgumentException">The recipients are not allowed together, or the list is empty.</exception>
    public static Stream CreateEncryptStream(Stream destination, IReadOnlyList<AgeRecipient> recipients, bool armor = false, bool leaveOpen = false)
    {
        ArgumentNullException.ThrowIfNull(destination);
        CheckRecipients(recipients);
        byte[] fileKey = RandomNumberGenerator.GetBytes(16); // C2SP age, "File key": 16 bytes of CSPRNG output
        try
        {
            var stanzas = new List<AgeStanza>();
            foreach (AgeRecipient r in recipients)
            {
                stanzas.AddRange(r.Wrap(fileKey));
            }

            byte[] header = AgeHeader.Write(stanzas, fileKey);
            Stream target = armor ? new AgeArmorWriter(destination, leaveOpen) : destination;
            return new AgeEncryptStream(target, header, fileKey, armor ? false : leaveOpen);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(fileKey);
        }
    }

    /// <summary>Encrypts <paramref name="plaintext"/> to the recipients and writes the age file to <paramref name="destination"/>.</summary>
    /// <exception cref="ArgumentException">The recipients are not allowed together.</exception>
    public static void Encrypt(Stream plaintext, Stream destination, IReadOnlyList<AgeRecipient> recipients, bool armor = false)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        using Stream s = CreateEncryptStream(destination, recipients, armor, leaveOpen: true);
        plaintext.CopyTo(s);
    }

    /// <summary>Asynchronous <see cref="Encrypt(Stream, Stream, IReadOnlyList{AgeRecipient}, bool)"/>.</summary>
    public static async Task EncryptAsync(Stream plaintext, Stream destination, IReadOnlyList<AgeRecipient> recipients, bool armor = false, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        Stream s = CreateEncryptStream(destination, recipients, armor, leaveOpen: true);
        await using (s.ConfigureAwait(false))
        {
            await plaintext.CopyToAsync(s, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Encrypts a buffer and returns the age file.</summary>
    public static byte[] Encrypt(ReadOnlySpan<byte> plaintext, IReadOnlyList<AgeRecipient> recipients, bool armor = false)
    {
        using var ms = new MemoryStream();
        using (Stream s = CreateEncryptStream(ms, recipients, armor, leaveOpen: true))
        {
            s.Write(plaintext);
        }

        return ms.ToArray();
    }

    /// <summary>
    /// Reads the header, finds an identity that unwraps the file key, verifies the header MAC and returns a stream of the plaintext.
    /// Binary and armored files are both accepted. A chunk's plaintext is released only after it authenticates; truncation or any
    /// change raises <see cref="AgeException"/> from <c>Read</c>.
    /// </summary>
    /// <param name="source">The age file.</param>
    /// <param name="identities">The identities to try, in order.</param>
    /// <param name="leaveOpen">Keep <paramref name="source"/> open when the returned stream is disposed.</param>
    /// <exception cref="AgeException">The header is malformed, no identity matches, or the header MAC is wrong.</exception>
    public static Stream OpenDecryptStream(Stream source, IReadOnlyList<AgeIdentity> identities, bool leaveOpen = false)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(identities);
        var raw = new AgeInput(source);
        AgeInput input = raw;
        int first = raw.Peek();
        if (first < 0)
        {
            throw new AgeException(AgeError.HeaderMalformed, "the input is empty");
        }

        if (first != (byte)'a')
        {
            input = new AgeInput(new AgeArmorReader(raw));
        }

        AgeHeader header = AgeHeader.Read(input);
        byte[]? fileKey = null;
        foreach (AgeIdentity id in identities)
        {
            fileKey = id.Unwrap(header.Stanzas);
            if (fileKey is not null)
            {
                break;
            }
        }

        if (fileKey is null)
        {
            throw new AgeException(AgeError.NoMatchingIdentity, "no identity matches any recipient of this file");
        }

        try
        {
            if (!header.MacMatches(fileKey))
            {
                throw new AgeException(AgeError.HeaderMacInvalid, "the header MAC does not match: the header was modified");
            }

            byte[] nonce = new byte[AgePayload.NonceSize];
            if (input.ReadFull(nonce) != nonce.Length)
            {
                throw new AgeException(AgeError.HeaderMalformed, "the payload nonce is missing or short");
            }

            return new AgeDecryptStream(source, input, AgePayload.DeriveKey(fileKey, nonce), leaveOpen);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(fileKey);
        }
    }

    /// <summary>Decrypts an age file from <paramref name="source"/> into <paramref name="destination"/>.</summary>
    /// <exception cref="AgeException">The file is malformed, no identity matches, or authentication fails. Plaintext of chunks that authenticated before the failure has already been written.</exception>
    public static void Decrypt(Stream source, Stream destination, IReadOnlyList<AgeIdentity> identities)
    {
        ArgumentNullException.ThrowIfNull(destination);
        using Stream s = OpenDecryptStream(source, identities, leaveOpen: true);
        s.CopyTo(destination);
    }

    /// <summary>Asynchronous <see cref="Decrypt(Stream, Stream, IReadOnlyList{AgeIdentity})"/>.</summary>
    public static async Task DecryptAsync(Stream source, Stream destination, IReadOnlyList<AgeIdentity> identities, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(destination);
        Stream s = OpenDecryptStream(source, identities, leaveOpen: true);
        await using (s.ConfigureAwait(false))
        {
            await s.CopyToAsync(destination, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Decrypts a buffer. Nothing is returned unless the whole file authenticates.</summary>
    /// <exception cref="AgeException">The file is malformed, no identity matches, or authentication fails.</exception>
    public static byte[] Decrypt(ReadOnlySpan<byte> file, IReadOnlyList<AgeIdentity> identities)
    {
        using var src = new MemoryStream(file.ToArray());
        using var dst = new MemoryStream();
        Decrypt(src, dst, identities);
        return dst.ToArray();
    }

    /// <summary>Decrypts a buffer, returning the failure kind instead of throwing.</summary>
    public static bool TryDecrypt(ReadOnlySpan<byte> file, IReadOnlyList<AgeIdentity> identities, out byte[]? plaintext, out AgeError error)
    {
        try
        {
            plaintext = Decrypt(file, identities);
            error = default;
            return true;
        }
        catch (AgeException e)
        {
            plaintext = null;
            error = e.Error;
            return false;
        }
    }
}
