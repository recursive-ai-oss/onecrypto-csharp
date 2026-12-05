using System.Linq;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Wire.Cms;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.Fixing;

public static partial class CmsFix
{
    /// <summary>
    /// Decrypts a CMS EnvelopedData or AuthEnvelopedData message with the old key and encrypts the content again to new recipients, in one pass and constant memory:
    /// the plaintext moves through a small bounded buffer between the two steps and is never written anywhere else.
    /// </summary>
    /// <remarks>
    /// <para>Recipients that carry ML-KEM or composite ML-KEM keys get a KEMRecipientInfo (RFC 9629, RFC 9936); X25519/ECDH keys a key agreement and RSA keys key transport. At least one recipient must be
    /// post-quantum, otherwise the message would be no safer than it was.</para>
    /// <para>Fail closed: if opening the original fails (wrong key, damaged ciphertext, a failed authentication tag or padding check) the method throws and <paramref name="output"/> holds an
    /// incomplete message that the caller must discard. An authenticated original (AuthEnvelopedData) releases no plaintext before its tag has verified. A CBC original cannot be
    /// checked before its last block (RFC 5652 §6.3), which is why the output must be discarded on any exception. The inner content type is carried over, so a signed-then-enveloped message is still signed inside.</para>
    /// </remarks>
    /// <param name="message">The original message; must be seekable (its first bytes are looked at to see which kind it is).</param>
    /// <param name="output">Where the new message goes; it stays open.</param>
    /// <param name="oldKey">The key that opens the original.</param>
    /// <param name="recipients">The new recipients' certificates.</param>
    /// <param name="options">Options.</param>
    /// <returns>The report; the message itself went to <paramref name="output"/>.</returns>
    /// <exception cref="FixException"><see cref="FixFailure.WrongKey"/>, <see cref="FixFailure.IntegrityFailure"/>, <see cref="FixFailure.UnsupportedInput"/>, <see cref="FixFailure.UnsupportedTarget"/>.</exception>
    public static FixResult ReEncrypt(Stream message, Stream output, CmsDecryptionKey oldKey, IReadOnlyList<Certificate> recipients, ReEncryptOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(message);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(oldKey);
        ArgumentNullException.ThrowIfNull(recipients);
        options ??= new ReEncryptOptions();
        if (recipients.Count == 0)
        {
            throw new FixException(FixFailure.MissingInput, "Give at least one new recipient certificate.");
        }

        var list = new List<CmsRecipient>();
        bool anyPq = false;
        foreach (Certificate c in recipients)
        {
            if (IsPostQuantumKem(c))
            {
                list.Add(CmsRecipient.Kem(c));
                anyPq = true;
            }
            else if (c.PublicKey.KeyAlgorithm == KeyAlgorithm.Rsa)
            {
                list.Add(CmsRecipient.KeyTransport(c));
            }
            else
            {
                list.Add(CmsRecipient.KeyAgreement(c));
            }
        }

        if (!anyPq)
        {
            throw new FixException(FixFailure.UnsupportedTarget, "None of the new recipients has a post-quantum (ML-KEM) key, so the new message would be no safer than the old one.");
        }

        bool authenticated = Sniff(message) switch
        {
            Kind.Enveloped => false,
            Kind.AuthEnveloped => true,
            _ => throw new FixException(FixFailure.UnsupportedInput, "The input is not a CMS EnvelopedData or AuthEnvelopedData message."),
        };
        bool writeAuth = authenticated || options.ForceAuthenticated;
        CmsDecryptOptions dec = options.Decrypt ?? new CmsDecryptOptions { Policy = options.Policy, ReferenceTime = options.ReferenceTime };
        string innerType = InnerContentType(message, options.Decrypt?.Limits ?? CmsLimits.Default);
        var enc = new CmsEncryptOptions { Policy = options.Policy, ContentType = innerType };

        using var pipe = new BoundedPipe(1 << 20);
        Exception? failure = null;
        var producer = new Thread(() =>
        {
            try
            {
                if (authenticated)
                {
                    AuthEnvelopedData.DecryptStream(message, pipe.Writer, oldKey, dec);
                }
                else
                {
                    EnvelopedData.DecryptStream(message, pipe.Writer, oldKey, dec);
                }

                pipe.CompleteWriting(null);
            }
            catch (Exception e) when (e is not OutOfMemoryException)
            {
                failure = e;
                pipe.CompleteWriting(e);
            }
        })
        {
            IsBackground = true,
        };
        producer.Start();
        Exception? writeFailure = null;
        try
        {
            if (writeAuth)
            {
                AuthEnvelopedData.EncryptStream(pipe.Reader, output, list, enc);
            }
            else
            {
                EnvelopedData.EncryptStream(pipe.Reader, output, list, enc);
            }
        }
        catch (Exception e) when (e is not OutOfMemoryException)
        {
            writeFailure = e;
            pipe.Abandon();
        }

        producer.Join();
        if (failure is not null)
        {
            // The decryption error is the cause; an error from the writing side that follows from it is not reported.
            throw Translate(failure);
        }

        if (writeFailure is not null)
        {
            throw new FixException(FixFailure.UnsupportedTarget, "The new message could not be written: " + writeFailure.Message, writeFailure);
        }

        var result = new FixResult("re-encrypt");
        result.Add(FixAction.Written, "message", $"The content is encrypted again to {list.Count} recipient(s), {recipients.Count(IsPostQuantumKem)} of them post-quantum, as {(writeAuth ? "AuthEnvelopedData" : "EnvelopedData")}.");
        result.Add(FixAction.Kept, "old-message", "The original message is unchanged.");
        return result;
    }

    // ML-KEM keys (RFC 9935), and the composite ML-KEM keys once the key algorithm list has them.
    internal static bool IsPostQuantumKem(Certificate c) => c.PublicKey.KeyAlgorithm is KeyAlgorithm.MlKem or KeyAlgorithm.CompositeMlKem;

    /// <summary>Checks, without decrypting anything, that a message file is one this fix can handle and that the new recipients include a post-quantum one.</summary>
    internal static void Check(string path, IReadOnlyList<Certificate> recipients)
    {
        if (!recipients.Any(IsPostQuantumKem))
        {
            throw new FixException(FixFailure.UnsupportedTarget, "None of the new recipients has a post-quantum (ML-KEM) key, so the new message would be no safer than the old one.");
        }

        using FileStream f = File.OpenRead(path);
        if (f.Length > 0 && Sniff(f) == Kind.Unknown && f.ReadByte() == 0x30)
        {
            throw new FixException(FixFailure.UnsupportedInput, "The input is not a CMS EnvelopedData or AuthEnvelopedData message.");
        }
    }

    // RFC 5652 §6.1: EnvelopedData ::= SEQUENCE { version, originatorInfo [0] OPTIONAL, recipientInfos SET, encryptedContentInfo SEQUENCE { contentType OID, ... } };
    // RFC 5083 §2.1 has the same layout for AuthEnvelopedData. The type of the encapsulated content is read from the header and the stream is put back.
    private static string InnerContentType(Stream s, CmsLimits limits)
    {
        long start = s.Position;
        try
        {
            var r = new Asn1StreamReader(s, Asn1Rules.Ber, limits.Asn1);
            int budget = CmsStream.SmallElementBudget;
            CmsStream.Expect(r, Asn1TokenKind.StartConstructed, Asn1Tag.Sequence, "ContentInfo");
            CmsStream.Raw(r, r.ReadToken(), ref budget);
            CmsStream.Expect(r, Asn1TokenKind.StartConstructed, Asn1Tag.Context(0, true), "ContentInfo");
            CmsStream.Expect(r, Asn1TokenKind.StartConstructed, Asn1Tag.Sequence, "EnvelopedData");
            CmsStream.Raw(r, r.ReadToken(), ref budget);
            Asn1Token t = r.ReadToken();
            if (t.Kind == Asn1TokenKind.StartConstructed && t.Tag == Asn1Tag.Context(0, true))
            {
                CmsStream.Raw(r, t, ref budget);
                t = r.ReadToken();
            }

            CmsStream.Raw(r, t, ref budget);
            CmsStream.Expect(r, Asn1TokenKind.StartConstructed, Asn1Tag.Sequence, "EncryptedContentInfo");
            return CmsStream.Oid(CmsStream.Raw(r, r.ReadToken(), ref budget));
        }
        catch (Exception e) when (e is Asn1ParseException or CmsParseException or X509ParseException)
        {
            throw new FixException(FixFailure.UnsupportedInput, "The message header could not be read: " + e.Message, e);
        }
        finally
        {
            s.Position = start;
        }
    }

    private enum Kind
    {
        Unknown,
        Enveloped,
        AuthEnveloped,
    }

    // RFC 5652 §3: ContentInfo ::= SEQUENCE { contentType OBJECT IDENTIFIER, content [0] EXPLICIT ANY }. Only the header and the OID are read; the stream is put back.
    private static Kind Sniff(Stream s)
    {
        if (!s.CanSeek)
        {
            throw new FixException(FixFailure.UnsupportedInput, "The message must be a seekable stream (a file).");
        }

        long start = s.Position;
        try
        {
            Span<byte> head = stackalloc byte[32];
            int n = s.Read(head);
            head = head[..n];
            if (n < 4 || head[0] != 0x30)
            {
                return Kind.Unknown;
            }

            int p = 1;
            if (head[p] == 0x80)
            {
                p++;
            }
            else if ((head[p] & 0x80) != 0)
            {
                p += 1 + (head[p] & 0x7F);
            }
            else
            {
                p++;
            }

            if (p + 2 > n || head[p] != 0x06)
            {
                return Kind.Unknown;
            }

            ReadOnlySpan<byte> oid = head.Slice(p + 2, Math.Min(head[p + 1], n - p - 2));
            ReadOnlySpan<byte> enveloped = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x03]; // 1.2.840.113549.1.7.3
            ReadOnlySpan<byte> auth = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x01, 0x17]; // 1.2.840.113549.1.9.16.1.23
            return oid.SequenceEqual(enveloped) ? Kind.Enveloped : oid.SequenceEqual(auth) ? Kind.AuthEnveloped : Kind.Unknown;
        }
        finally
        {
            s.Position = start;
        }
    }

    private static FixException Translate(Exception e) => e switch
    {
        FixException f => f,
        CmsParseException c when c.Error == CmsError.NoMatchingRecipient => new FixException(FixFailure.WrongKey, "The key matches none of the message's recipients. Nothing was released.", e),
        CmsParseException c when c.Error == CmsError.DecryptionFailed => new FixException(FixFailure.IntegrityFailure, "The key does not open the message or the message is damaged (a wrong key and a failed integrity check look the same by design). Nothing was released.", e),
        CmsParseException c => new FixException(FixFailure.UnsupportedInput, "The original could not be opened: " + c.Message, e),
        _ => new FixException(FixFailure.UnsupportedInput, "The original could not be opened: " + e.Message, e),
    };
}
