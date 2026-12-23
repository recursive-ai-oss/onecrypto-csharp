using System.Security.Cryptography;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Wire.Cms;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.Timing;

/// <summary>
/// RSA PKCS #1 v1.5 key transport through the public calls (RFC 3218 §2.3): a well-formed RSA block holding a wrong key (fixed class) against a badly
/// formed one (random class). Both kinds of message fail, so their times must not differ. The classes are drawn from pools of messages rather than
/// from one secret. "opaque-key" stands for a key outside the process: whatever its backend does for a bad block, such as raising, is not evened out.
/// The "two-pools" controls compare two separate pools of well-formed blocks, which shows what the choice of messages does on its own.
/// </summary>
internal static class CmsKeyTransportTargets
{
    public static IEnumerable<TimingTarget> Targets() =>
    [
        new Transport("enveloped-exportable-key", KeyKind.Exportable, authenticated: false),
        new Transport("enveloped-opaque-key", KeyKind.Opaque, authenticated: false),
        new Transport("authenticated-exportable-key", KeyKind.Exportable, authenticated: true),
        new Transport("authenticated-opaque-key", KeyKind.Opaque, authenticated: true),
        new Transport("enveloped-exportable-key-control", KeyKind.Exportable, authenticated: false, control: true),
        new Transport("enveloped-exportable-key-two-pools-control", KeyKind.Exportable, authenticated: false, wellFormedPools: true),
        new Transport("authenticated-exportable-key-two-pools-control", KeyKind.Exportable, authenticated: true, wellFormedPools: true),
    ];

    private enum KeyKind
    {
        Exportable,
        Opaque,
    }

    private sealed class Transport(string operation, KeyKind kind, bool authenticated, bool control = false, bool wellFormedPools = false) : TimingTarget
    {
        private const int Pool = 256;
        private static int s_sink;
        private readonly byte[][][] _pools = [new byte[Pool][], new byte[Pool][]];
        private CmsDecryptionKey? _key;
        private byte[][] _messages = [];

        public override string Primitive => "CmsKeyTransport";

        public override string Operation => operation;

        // Built on first use, so that listing the targets does no key generation.
        private void Build()
        {
            RSA rsa = RSA.Create(2048);
            Certificate cert = CertificateBuilder.CreateSelfSigned(
                new CertificateOptions
                {
                    Subject = DistinguishedName.Create(("2.5.4.3", "timing")),
                    NotBefore = new DateTimeOffset(2025, 1, 1, 0, 0, 0, TimeSpan.Zero),
                    NotAfter = new DateTimeOffset(2035, 1, 1, 0, 0, 0, TimeSpan.Zero),
                },
                X509Signer.FromRsa(rsa, HashAlgorithmName.SHA256));
            #if TIMING_BASELINE
            IKey exportable = PrivateKey.FromRsa(rsa);
#else
            IKey exportable = PrivateKey.FromOwnRsa(rsa, ownsKey: false); // as a key the library loaded
#endif
            _key = CmsDecryptionKey.FromKey(kind == KeyKind.Exportable ? exportable : new Outside(rsa), cert);
            byte[] content = RandomNumberGenerator.GetBytes(64);
            for (int cls = 0; cls < 2; cls++)
            {
                for (int i = 0; i < Pool;)
                {
                    // The recipient info holds a random 32-octet key that is not the content's (or the MAC's); the second pool damages the block.
                    EnvelopedData sealedContent = EnvelopedData.Create(content, [CmsRecipient.KeyTransport(cert, KeyTransportScheme.Pkcs1V15)], new CmsEncryptOptions { AllowLegacy = true });
                    byte[] block = ((KeyTransRecipientInfo)sealedContent.RecipientInfos[0]).EncryptedKey.ToArray();
                    byte[] wrong = rsa.Encrypt(RandomNumberGenerator.GetBytes(32), RSAEncryptionPadding.Pkcs1);
                    if (cls == 1 && !wellFormedPools)
                    {
                        wrong[^1] ^= 1;
                    }

                    byte[] message = sealedContent.Encoded.ToArray();
                    wrong.CopyTo(message.AsSpan(message.AsSpan().IndexOf(block)));
                    if (authenticated)
                    {
                        message = Authenticated(content, cert, EnvelopedData.Parse(message).RecipientInfos[0].Encoded);
                    }

                    // About one CBC message in 256 opens whatever the key: only failing messages go into a pool.
                    if (!Opens(message))
                    {
                        _pools[cls][i++] = message;
                    }
                }
            }

            if (control)
            {
                _pools[1] = [.. _pools[0].Select(static m => (byte[])m.Clone())];
            }
        }

        // AuthenticatedData is not written with PKCS #1 v1.5, so the recipient info is put into a message made for OAEP.
        private static byte[] Authenticated(byte[] content, Certificate cert, ReadOnlyMemory<byte> recipient)
        {
            AuthenticatedData made = AuthenticatedData.Create(content, [CmsRecipient.KeyTransport(cert)]);
            Asn1Reader info = new Asn1Reader(made.Encoded.Span, Asn1Rules.Ber).ReadSequence();
            info.ReadObjectIdentifier();
            Asn1Reader body = info.ReadSequence(Asn1Tag.Context(0, true)).ReadSequence();
            List<byte[]> parts = [body.ReadEncodedValue().ToArray()];
            body.ReadEncodedValue();
            parts.Add(DerWriter.Set(recipient.ToArray()));
            while (body.HasData)
            {
                parts.Add(body.ReadEncodedValue().ToArray());
            }

            return DerWriter.Sequence(DerWriter.Oid(CmsOids.AuthenticatedData), DerWriter.Context(0, DerWriter.Sequence([.. parts])));
        }

        private bool Opens(byte[] message)
        {
            if (authenticated)
            {
                return AuthenticatedData.Parse(message).Verify(_key!).IsValid;
            }

            try
            {
                s_sink += EnvelopedData.Parse(message).Decrypt(_key!).Length;
                return true;
            }
            catch (CmsParseException)
            {
                return false;
            }
        }

        public override void Prepare(ReadOnlySpan<TimingClass> classes)
        {
            if (_key is null)
            {
                Build();
            }

            if (_messages.Length < classes.Length)
            {
                _messages = new byte[classes.Length][];
            }

            for (int i = 0; i < classes.Length; i++)
            {
                _messages[i] = _pools[(int)classes[i]][RandomNumberGenerator.GetInt32(Pool)];
            }
        }

        public override void Run(int index) => s_sink += Opens(_messages[index]) ? 1 : 0;
    }

    // A key that only decrypts, as one in a token does, and reports a block it cannot use the way the key interfaces ask.
    private sealed class Outside(RSA key) : IDecryptionKey
    {
        public PublicKeyInfo PublicKey { get; } = PublicKeyInfo.FromAsymmetricAlgorithm(key);

        public KeyCapabilities Capabilities => KeyCapabilities.Decrypt;

        public bool Supports(DecryptionSpec spec) => spec.Kind == DecryptionKind.RsaPkcs1;

        public byte[] Decrypt(ReadOnlySpan<byte> ciphertext, DecryptionSpec spec)
        {
            try
            {
                return key.Decrypt(ciphertext.ToArray(), RSAEncryptionPadding.Pkcs1);
            }
            catch (CryptographicException)
            {
                throw new CryptographicException("The ciphertext did not decrypt.");
            }
        }

        public void Dispose()
        {
        }
    }
}
