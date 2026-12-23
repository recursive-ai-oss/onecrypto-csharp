using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.OpenPgp.Packets;
using Xunit;

namespace RecursiveAI.OneCrypto.OpenPgp.Tests;

/// <summary>
/// A message may carry several session-key packets for one key. Whatever one of them decrypts to, the others are still tried, so the outcome of a
/// read does not say how that packet failed (RFC 9580 §13.5).
/// </summary>
public sealed class SessionKeyPacketTests
{
    private static readonly DateTimeOffset Now = new(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);

    public enum Form
    {
        WrongKey,
        UnknownCipher,
        ShortKey,
        BadChecksum,
        BadPadding,
        NotBelowTheModulus,
    }

    public static TheoryData<PgpKeyProfile, Form> Cases()
    {
        var data = new TheoryData<PgpKeyProfile, Form>();
        foreach (PgpKeyProfile profile in new[] { PgpKeyProfile.Rfc4880Rsa, PgpKeyProfile.Rfc9580Rsa })
        {
            foreach (Form form in Enum.GetValues<Form>())
            {
                data.Add(profile, form);
            }
        }

        return data;
    }

    // An RSA public-key session-key packet for the same recipient as the genuine one, carrying the chosen block.
    private static byte[] Packet(PgpKey recipient, PublicKeyEncryptedSessionKeyPacket genuine, Form form)
    {
        ReadOnlySpan<byte> n = recipient.Packet.Material.Values[0].Span;
        using var rsa = RSA.Create(new RSAParameters { Modulus = n.ToArray(), Exponent = recipient.Packet.Material.Values[1].ToArray() });
        byte[] Block(byte cipher, int keyLength, int error)
        {
            byte[] key = RandomNumberGenerator.GetBytes(keyLength);
            int sum = key.Sum(b => b) + error;
            byte[] m = [.. genuine.Version == 3 ? new[] { cipher } : [], .. key, (byte)(sum >> 8), (byte)sum];
            return rsa.Encrypt(m, RSAEncryptionPadding.Pkcs1);
        }

        byte[] value = form switch
        {
            Form.WrongKey => Block(9, 32, 0),
            Form.UnknownCipher => Block(99, 32, 0),
            Form.ShortKey => Block(9, 16, 0),
            Form.BadChecksum => Block(9, 32, 1),
            Form.BadPadding => Enumerable.Repeat((byte)0x11, n.Length - 1).ToArray(),
            _ => Enumerable.Repeat((byte)0xFF, n.Length).ToArray(),
        };
        byte[] head = genuine.Body.Span[..(genuine.Body.Length - 2 - genuine.Values[0].Length)].ToArray();
        byte[] body = [.. head, (byte)((value.Length * 8) >> 8), (byte)(value.Length * 8), .. value];
        return [0xC1, 0xFF, 0, 0, (byte)(body.Length >> 8), (byte)body.Length, .. body];
    }

    [Theory]
    [MemberData(nameof(Cases))]
    public void TheGenuinePacketStillOpensTheMessage(PgpKeyProfile profile, Form form)
    {
        PgpCertificate alice = PgpKeyGenerator.Generate(new PgpKeyGenerationOptions { Now = Now, UserIds = ["alice"], Profile = profile });
        PgpKey recipient = alice.Keys.Single(k => !k.IsPrimary);
        byte[] message = Pgp.Encrypt("secret"u8, alice, time: new At(Now));
        var genuine = (PublicKeyEncryptedSessionKeyPacket)PacketParser.ParseAll(message)[0];
        byte[] extra = Packet(recipient, genuine, form);
        int first = message.Length - PacketParser.ParseAll(message).Skip(1).Sum(Length);

        // In memory, and held elsewhere: an external key reports a failed decryption as a plain CryptographicException (IDecryptionKey).
        using PgpSecretKey held = PgpSecretKey.Unlock(recipient, []);
        using PgpSecretKey external = PgpSecretKey.FromExternalKey(recipient, held.SigningKey);
        // A caller's own wrapper around the platform key lets the platform's exception subclass through.
        using PgpSecretKey wrapped = PgpSecretKey.FromExternalKey(recipient, new Wrapper((IDecryptionKey)held.SigningKey));
        foreach (byte[] input in new byte[][] { [.. extra, .. message], [.. message.AsSpan(0, first), .. extra, .. message.AsSpan(first)] })
        {
            foreach (PgpReadOptions options in new[] { new PgpReadOptions { Now = Now, SecretKeys = [alice] }, new PgpReadOptions { Now = Now, ExternalKeys = [external] }, new PgpReadOptions { Now = Now, ExternalKeys = [wrapped] } })
            {
                using var plain = new MemoryStream();
                PgpMessageReader.Read(new MemoryStream(input), plain, options);
                Assert.Equal("secret"u8.ToArray(), plain.ToArray());
            }
        }
    }

    private sealed class Wrapper(IDecryptionKey inner) : IDecryptionKey
    {
        public PublicKeyInfo PublicKey => inner.PublicKey;

        public KeyCapabilities Capabilities => inner.Capabilities;

        public bool Supports(DecryptionSpec spec) => inner.Supports(spec);

        public byte[] Decrypt(ReadOnlySpan<byte> ciphertext, DecryptionSpec spec)
        {
            using var platform = RSA.Create(2048);
            byte[] plain;
            try
            {
                plain = inner.Decrypt(ciphertext, spec);
            }
            catch (CryptographicException)
            {
                // Throws the platform's own exception type, as a wrapper calling RSA.Decrypt itself would.
                return platform.Decrypt(new byte[256], RSAEncryptionPadding.Pkcs1);
            }

            return plain;
        }

        public void Dispose()
        {
        }
    }

    private static int Length(Packet p)
    {
        using var ms = new MemoryStream();
        PacketParser.Write([p], ms, false);
        return (int)ms.Length;
    }

    private sealed class At(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
