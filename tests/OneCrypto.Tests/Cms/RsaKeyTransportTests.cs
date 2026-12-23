using System.Security.Cryptography;
using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Wire.Cms;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.Tests.Cms;

/// <summary>RSA PKCS #1 v1.5 key transport does not say whether the RSA block was well formed (RFC 3218 §2.3).</summary>
public class RsaKeyTransportTests
{
    private static readonly byte[] Content = "sealed with version one point five"u8.ToArray();
    private static readonly RSA[] Rsa = [RSA.Create(2048), RSA.Create(2048)];
    private static readonly Certificate[] Certificates = [.. Rsa.Select(static (r, i) => CmsKeys.SelfSigned("Recipient " + i, X509Signer.FromRsa(r, HashAlgorithmName.SHA256), KeyUsages.KeyEncipherment))];
    private static readonly CmsEncryptOptions Legacy = new() { AllowLegacy = true };

    private static CmsRecipient To(int who) => CmsRecipient.KeyTransport(Certificates[who], KeyTransportScheme.Pkcs1V15);

    private static CmsDecryptionKey Key(int who, bool certificate = false) => CmsDecryptionKey.FromKey(PrivateKey.FromOwnRsa(Rsa[who], ownsKey: false), certificate ? Certificates[who] : null);

    private static byte[] EncryptedKey(EnvelopedData message, int index) => ((KeyTransRecipientInfo)message.RecipientInfos[index]).EncryptedKey.ToArray();

    // The message with one RSA block replaced.
    private static byte[] WithBlock(ReadOnlyMemory<byte> message, ReadOnlyMemory<byte> block, byte[] replacement)
    {
        byte[] bytes = message.ToArray();
        replacement.CopyTo(bytes.AsSpan(bytes.AsSpan().IndexOf(block.Span)));
        return bytes;
    }

    private static (string Outcome, byte[] Plain) Open(byte[] message, CmsDecryptionKey key)
    {
        try
        {
            return ("opened", EnvelopedData.Parse(message).Decrypt(key));
        }
        catch (CmsParseException e)
        {
            return (e.Error + " " + e.Message, []);
        }
    }

    private static (string Outcome, byte[] Plain) OpenStream(byte[] message, CmsDecryptionKey key)
    {
        var output = new MemoryStream();
        try
        {
            EnvelopedData.DecryptStream(new MemoryStream(message), output, key);
            return ("opened", output.ToArray());
        }
        catch (CmsParseException e)
        {
            return (e.Error + " " + e.Message, []);
        }
    }

    [Fact]
    public async Task GenuineMessagesOpenEveryWay()
    {
        EnvelopedData message = EnvelopedData.Create(Content, [To(0)], Legacy);
        byte[] bytes = message.Encoded.ToArray();
        Assert.Equal(Content, Open(bytes, Key(0)).Plain);
        Assert.Equal(Content, Open(bytes, Key(0, certificate: true)).Plain);
        Assert.Equal(Content, OpenStream(bytes, Key(0)).Plain);
        var output = new MemoryStream();
        await EnvelopedData.DecryptStreamAsync(new MemoryStream(bytes), output, Key(0), cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal(Content, output.ToArray());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ABadBlockBehavesLikeAWellFormedOneHoldingAWrongKey(bool exportable)
    {
        CmsDecryptionKey key = exportable ? Key(0) : CmsDecryptionKey.FromKey(new Opaque(Rsa[0]));
        EnvelopedData message = EnvelopedData.Create(Content, [To(0)], Legacy);
        byte[] block = EncryptedKey(message, 0);
        byte[] bad = [.. block];
        bad[^1] ^= 1;
        byte[] wrongKey = Rsa[0].Encrypt(RandomNumberGenerator.GetBytes(32), RSAEncryptionPadding.Pkcs1);
        byte[] wrongLength = Rsa[0].Encrypt(RandomNumberGenerator.GetBytes(5), RSAEncryptionPadding.Pkcs1);
        foreach (byte[] replacement in new[] { bad, wrongKey, wrongLength })
        {
            byte[] tampered = WithBlock(message.Encoded, block, replacement);
            (string outcome, byte[] plain) = Open(tampered, key);
            Assert.True(outcome == "opened" || outcome.StartsWith("DecryptionFailed", StringComparison.Ordinal), outcome);
            // The same message gets the same answer every time.
            Assert.Equal(outcome, Open(tampered, key).Outcome);
            Assert.Equal(plain, Open(tampered, key).Plain);
            Assert.Equal(outcome, OpenStream(tampered, key).Outcome);
        }
    }

    // RFC 8017 §7.2.2 step 1, also for a key that would take a block of another length as the same number.
    [Fact]
    public void ABlockThatIsNotTheModulusLengthFailsTheSameWayWhateverItHolds()
    {
        using var key = CmsDecryptionKey.FromKey(new Opaque(Rsa[0], lenient: true));
        byte[] cek = RandomNumberGenerator.GetBytes(32);
        byte[] block;
        do
        {
            block = Rsa[0].Encrypt(cek, RSAEncryptionPadding.Pkcs1);
        }
        while (block[0] != 0);

        EnvelopedData message = EnvelopedData.Create(Content, [To(0)], Legacy);
        byte[] bad = [.. block];
        bad[^1] ^= 1;
        bad[0] = 0;
        var outcomes = new HashSet<string>();
        // Content under the key in the block, so that the block would open the message if it were taken.
        using var aes = Aes.Create();
        aes.Key = cek;
        byte[] iv = RandomNumberGenerator.GetBytes(16);
        byte[] content = DerWriter.Sequence(DerWriter.Oid(CmsOids.Data), DerWriter.Sequence(DerWriter.Oid(CmsOids.Aes256Cbc), DerWriter.OctetString(iv)),
            DerWriter.ContextPrimitive(0, aes.EncryptCbc(Content, iv)));
        Assert.Equal(Content, Open(WithEncryptedKey(message, block, content), key).Plain);

        foreach (byte[] candidate in new[] { block[1..], bad[1..], [0, .. block], [0, .. bad] })
        {
            outcomes.Add(Open(WithEncryptedKey(message, candidate, content), key).Outcome);
        }

        Assert.StartsWith("DecryptionFailed", Assert.Single(outcomes), StringComparison.Ordinal);
    }

    // The message written again with another encrypted key for its only recipient.
    private static byte[] WithEncryptedKey(EnvelopedData message, byte[] encryptedKey, byte[] content)
    {
        Asn1Reader info = new Asn1Reader(message.Encoded.Span, Asn1Rules.Ber).ReadSequence();
        info.ReadObjectIdentifier();
        Asn1Reader body = info.ReadSequence(Asn1Tag.Context(0, true)).ReadSequence();
        byte[] version = body.ReadEncodedValue().ToArray();
        Asn1Reader recipient = body.ReadSet().ReadSequence();
        byte[] head = [.. recipient.ReadEncodedValue(), .. recipient.ReadEncodedValue(), .. recipient.ReadEncodedValue()];
        return DerWriter.Sequence(DerWriter.Oid(CmsOids.EnvelopedData), DerWriter.Context(0, DerWriter.Sequence(
            version, DerWriter.Set(DerWriter.Sequence(head, DerWriter.OctetString(encryptedKey))), content)));
    }

    [Fact]
    public void ContentEncryptedUnderNoKeyOfTheSenderStillGivesWhatTheStandInKeyMakesOfIt()
    {
        EnvelopedData message = EnvelopedData.Create(Content, [To(0)], Legacy);
        byte[] block = EncryptedKey(message, 0);
        byte[] bytes = message.Encoded.ToArray();
        CmsDecryptionKey key = Key(0);

        // About one bad block in 256 leaves padding that reads as valid; a failure forced on those alone would never let one through.
        int opened = 0;
        for (int i = 0; i < 3000 && opened == 0; i++)
        {
            byte[] junk = RandomNumberGenerator.GetBytes(block.Length);
            junk[0] = 0;
            opened += Open(WithBlock(bytes, block, junk), key).Outcome == "opened" ? 1 : 0;
        }

        Assert.Equal(1, opened);
    }

    [Fact]
    public void SeveralRecipientsOpenWithoutACertificateToPickOne()
    {
        // Without a certificate the recipient is found by trying each, which now and then cannot tell two apart: that fails, never misreads.
        int opened = 0;
        for (int i = 0; i < 20; i++)
        {
            byte[] bytes = EnvelopedData.Create(Content, [To(1), To(0)], Legacy).Encoded.ToArray();
            (string outcome, byte[] plain) = Open(bytes, Key(0));
            if (outcome == "opened")
            {
                Assert.Equal(Content, plain);
                opened++;
            }

            Assert.Equal(Content, Open(bytes, Key(0, certificate: true)).Plain);
            Assert.Equal(Content, OpenStream(bytes, Key(0, certificate: true)).Plain);
            Assert.StartsWith("NoMatchingRecipient", OpenStream(bytes, Key(0)).Outcome, StringComparison.Ordinal);
        }

        Assert.True(opened >= 17, opened.ToString(System.Globalization.CultureInfo.InvariantCulture));
    }

    [Fact]
    public void AuthenticatedContentOpensForTheRightRecipientOfSeveral()
    {
        byte[] bytes = AuthEnvelopedData.Create(Content, [To(1), To(0)], Legacy).Encoded.ToArray();
        Assert.Equal(Content, AuthEnvelopedData.Parse(bytes).Decrypt(Key(0)));
        Assert.Equal(Content, AuthEnvelopedData.Parse(bytes).Decrypt(Key(0, certificate: true)));
    }

    [Fact]
    public void AKeyThatCannotDoKeyTransportOpensNothing()
    {
        byte[] bytes = EnvelopedData.Create(Content, [To(0)], Legacy).Encoded.ToArray();
        using var shared = CmsDecryptionKey.FromKeyEncryptionKey(new byte[32], [1]);
        using var password = CmsDecryptionKey.FromPassword("password");
        for (int i = 0; i < 2; i++)
        {
            Assert.StartsWith("DecryptionFailed", Open(bytes, i == 0 ? shared : password).Outcome, StringComparison.Ordinal);
        }
    }

    private static CmsRecipient ByKeyIdentifier(int who) =>
        CmsRecipient.KeyTransport(Certificates[who], KeyTransportScheme.Pkcs1V15, CmsIdentifierKind.SubjectKeyIdentifier);

    [Fact]
    public void AnEntryNamingTheKeyByItsSubjectKeyIdentifierIsTheOneUsed()
    {
        for (int i = 0; i < 20; i++)
        {
            byte[] bytes = EnvelopedData.Create(Content, [ByKeyIdentifier(1), ByKeyIdentifier(0)], Legacy).Encoded.ToArray();
            Assert.Equal(Content, Open(bytes, Key(0)).Plain);
            Assert.Equal(Content, OpenStream(bytes, Key(0)).Plain);
            Assert.Equal(Content, Open(bytes, CmsDecryptionKey.FromKey(new Opaque(Rsa[0]))).Plain);
        }
    }

    [Fact]
    public void TheCallerCanSayWhichEntryIsTheirs()
    {
        EnvelopedData message = EnvelopedData.Create(Content, [To(1), To(0)], Legacy);
        byte[] bytes = message.Encoded.ToArray();
        var second = new CmsDecryptOptions { RecipientIndex = 1 };
        Assert.Equal(Content, EnvelopedData.Parse(bytes).Decrypt(Key(0), second));
        var output = new MemoryStream();
        EnvelopedData.DecryptStream(new MemoryStream(bytes), output, Key(0), second);
        Assert.Equal(Content, output.ToArray());
        foreach (int missing in new[] { -1, 2 })
        {
            CmsParseException e = Assert.Throws<CmsParseException>(() => EnvelopedData.Parse(bytes).Decrypt(Key(0), new CmsDecryptOptions { RecipientIndex = missing }));
            Assert.Equal(CmsError.NoMatchingRecipient, e.Error);
        }

        // A bad block in the chosen entry gets the stand-in key: the content is read with it, and the answer is fixed.
        byte[] block = EncryptedKey(message, 1);
        byte[] bad = [.. block];
        bad[^1] ^= 1;
        byte[] tampered = WithBlock(message.Encoded, block, bad);
        var answers = new HashSet<string>();
        for (int i = 0; i < 3; i++)
        {
            var plain = new MemoryStream();
            try
            {
                EnvelopedData.DecryptStream(new MemoryStream(tampered), plain, Key(0), second);
                answers.Add("opened " + Convert.ToHexString(plain.ToArray()));
            }
            catch (CmsParseException e)
            {
                Assert.Equal(CmsError.DecryptionFailed, e.Error);
                answers.Add(e.Message);
            }
        }

        Assert.Single(answers);
    }

    [Fact]
    public void SeveralEntriesReadAsAStreamNeedTheCertificateOrThePositionUnlessTryingEachIsAllowed()
    {
        int opened = 0;
        var every = new CmsDecryptOptions { TryEveryPkcs1V15Recipient = true };
        for (int i = 0; i < 6; i++)
        {
            byte[] bytes = EnvelopedData.Create(Content, [To(1), To(0)], Legacy).Encoded.ToArray();
            string refusal = OpenStream(bytes, Key(0)).Outcome;
            Assert.StartsWith("NoMatchingRecipient", refusal, StringComparison.Ordinal);
            Assert.Contains("certificate", refusal, StringComparison.Ordinal);
            Assert.Contains("RecipientIndex", refusal, StringComparison.Ordinal);
            Assert.Equal(Content, EnvelopedData.Parse(bytes).Decrypt(Key(0), every));
            try
            {
                var output = new MemoryStream();
                EnvelopedData.DecryptStream(new MemoryStream(bytes), output, Key(0), every);
                opened += output.ToArray().AsSpan().SequenceEqual(Content) ? 1 : 0;
            }
            catch (CmsParseException)
            {
                // A platform may return made-up octets of the right length for another recipient's block.
            }
        }

        Assert.True(opened >= 5, $"{opened} of 6 opened");
    }

    [Fact]
    public void TheOneCallErrorSaysWhatToPassAndNothingAboutTheBlocks()
    {
        AuthEnvelopedData message = AuthEnvelopedData.Create(Content, [To(1), To(0)], Legacy);
        byte[] damaged = message.Encoded.ToArray();
        damaged[^1] ^= 1; // the tag
        var errors = new List<CmsParseException> { Assert.Throws<CmsParseException>(() => AuthEnvelopedData.Parse(damaged).Decrypt(Key(0))) };
        for (int i = 0; i < 2; i++)
        {
            byte[] block = ((KeyTransRecipientInfo)message.RecipientInfos[i]).EncryptedKey.ToArray();
            byte[] bytes = (byte[])damaged.Clone();
            bytes[bytes.AsSpan().IndexOf(block) + block.Length - 1] ^= 1;
            errors.Add(Assert.Throws<CmsParseException>(() => AuthEnvelopedData.Parse(bytes).Decrypt(Key(0))));
        }

        Assert.Single(errors.Select(static e => e.Message).Distinct());
        Assert.All(errors, static e => Assert.Equal(CmsError.DecryptionFailed, e.Error));
        Assert.All(errors, static e => Assert.Null(e.InnerException));
        foreach (string named in new[] { "certificate", "subject key identifier", "RecipientIndex", "TryEveryPkcs1V15Recipient" })
        {
            Assert.Contains(named, errors[0].Message, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void AKeyServiceThatFailsIsReportedAsItself()
    {
        using var key = CmsDecryptionKey.FromKey(new Refusing(Rsa[0]));
        foreach (KeyTransportScheme scheme in new[] { KeyTransportScheme.Pkcs1V15, KeyTransportScheme.OaepSha256 })
        {
            var recipient = CmsRecipient.KeyTransport(Certificates[0], scheme);
            byte[] enveloped = EnvelopedData.Create(Content, [recipient], Legacy).Encoded.ToArray();
            Assert.Throws<RefusedException>(() => EnvelopedData.Parse(enveloped).Decrypt(key));
            Assert.Throws<RefusedException>(() => EnvelopedData.DecryptStream(new MemoryStream(enveloped), new MemoryStream(), key));
            Assert.Throws<RefusedException>(() => AuthEnvelopedData.Parse(AuthEnvelopedData.Create(Content, [recipient], Legacy).Encoded).Decrypt(key));
            if (scheme != KeyTransportScheme.Pkcs1V15)
            {
                Assert.Throws<RefusedException>(() => AuthenticatedData.Parse(AuthenticatedData.Create(Content, [recipient]).Encoded).Verify(key));
            }
        }
    }

    // A key the platform holds but refuses to use.
    [Fact]
    public void APlatformKeyThatCannotBeUsedNeverGivesContent()
    {
        byte[] bytes = EnvelopedData.Create(Content, [To(0)], Legacy).Encoded.ToArray();
        using var key = CmsDecryptionKey.FromKey(PrivateKey.FromOwnRsa(new Unusable(Rsa[0])));
        for (int i = 0; i < 3; i++)
        {
            CryptographicException e = Assert.ThrowsAny<CryptographicException>(() => EnvelopedData.Parse(bytes).Decrypt(key));
            Assert.Contains("could not be used", e.Message, StringComparison.Ordinal);
        }
    }

    // A key that lets the platform's own exception through is still saying only that the block did not come out.
    [Fact]
    public void ThePlatformsOwnExceptionForABadBlockIsNotAServiceFailure()
    {
        using var key = CmsDecryptionKey.FromKey(new Opaque(Rsa[0], passThrough: true));
        EnvelopedData message = EnvelopedData.Create(Content, [To(0)], Legacy);
        byte[] block = EncryptedKey(message, 0);
        byte[] bad = [.. block];
        bad[^1] ^= 1;
        (string outcome, _) = Open(WithBlock(message.Encoded, block, bad), key);
        Assert.True(outcome == "opened" || outcome.StartsWith("DecryptionFailed", StringComparison.Ordinal), outcome);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AKeyTheLibraryDidNotBuildIsUsedOnceForEachRecipientInfoAndNotExported(bool certificate)
    {
        var rsa = new Counting(Rsa[0]);
        using var key = CmsDecryptionKey.FromKey(PrivateKey.FromRsa(rsa), certificate ? Certificates[0] : null);
        AuthEnvelopedData message = AuthEnvelopedData.Create(Content, [To(0), To(1)], Legacy);
        int entries = certificate ? 1 : 2;
        Assert.Equal(Content, message.Decrypt(key));
        Assert.Equal((entries, 0, 0), (rsa.Decryptions, rsa.Encryptions, rsa.PrivateExports));

        byte[] bytes = message.Encoded.ToArray();
        foreach (RecipientInfo info in message.RecipientInfos)
        {
            byte[] block = ((KeyTransRecipientInfo)info).EncryptedKey.ToArray();
            bytes[bytes.AsSpan().IndexOf(block) + block.Length - 1] ^= 1;
        }

        rsa.Decryptions = 0;
        CmsParseException e = Assert.Throws<CmsParseException>(() => AuthEnvelopedData.Parse(bytes).Decrypt(key));
        Assert.Equal(CmsError.DecryptionFailed, e.Error);
        Assert.Equal((entries, 0, 0), (rsa.Decryptions, rsa.Encryptions, rsa.PrivateExports));
    }

    // A key that refuses to be used looks like a block that does not come out: it is not tried a second time to tell the two apart.
    [Fact]
    public void AKeyTheLibraryDidNotBuildThatRefusesUseIsADecryptionFailure()
    {
        AuthEnvelopedData message = AuthEnvelopedData.Create(Content, [To(0)], Legacy);
        using var key = CmsDecryptionKey.FromRsa(new Unusable(Rsa[0]));
        Assert.Equal(CmsError.DecryptionFailed, Assert.Throws<CmsParseException>(() => message.Decrypt(key)).Error);
    }

    // A key object that only does private-key operations, as a remote or hardware key may.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AKeyObjectThatCannotEncryptStillOpensItsMessages(bool platformError)
    {
        using var key = CmsDecryptionKey.FromRsa(new DecryptOnly(Rsa[0], platformError ? new CryptographicException("no encryption") : new NotSupportedException()));
        AuthEnvelopedData message = AuthEnvelopedData.Create(Content, [To(0)], Legacy);
        Assert.Equal(Content, message.Decrypt(key));

        byte[] block = ((KeyTransRecipientInfo)message.RecipientInfos[0]).EncryptedKey.ToArray();
        byte[] bytes = message.Encoded.ToArray();
        bytes[bytes.AsSpan().IndexOf(block) + block.Length - 1] ^= 1;
        Assert.Equal(CmsError.DecryptionFailed, Assert.Throws<CmsParseException>(() => AuthEnvelopedData.Parse(bytes).Decrypt(key)).Error);
    }

    [Theory]
    [InlineData(0x80090036u)]
    [InlineData(0x8010006Eu)]
    [InlineData(0x800704C7u)]
    public void ACancelledPromptReachesTheCallerAsItself(uint code)
    {
        var cancelled = new CryptographicException("cancelled") { HResult = unchecked((int)code) };
        using var key = CmsDecryptionKey.FromRsa(new DecryptOnly(Rsa[0], new NotSupportedException(), cancelled));
        foreach (KeyTransportScheme scheme in new[] { KeyTransportScheme.Pkcs1V15, KeyTransportScheme.OaepSha256 })
        {
            var recipient = CmsRecipient.KeyTransport(Certificates[0], scheme);
            EnvelopedData enveloped = EnvelopedData.Create(Content, [recipient], Legacy);
            Assert.Same(cancelled, Assert.Throws<CryptographicException>(() => enveloped.Decrypt(key)));
            Assert.Same(cancelled, Assert.Throws<CryptographicException>(() => EnvelopedData.DecryptStream(new MemoryStream(enveloped.Encoded.ToArray()), new MemoryStream(), key)));
        }
    }

    // A PFX opened by the library with its password gives a key in memory, and CMS takes it as one.
    [Fact]
    public void AKeyLoadedFromAPfxIsInMemory()
    {
        using var info = PrivateKeyInfo.FromAsymmetricAlgorithm(Rsa[0]);
        var options = new Pkcs12WriteOptions { MacIterations = 1000 };
        byte[] pfx = Pkcs12File.Create(info, Certificates[0], null, "pw", null, options).Encoded.ToArray();
        using LoadedItems loaded = Crypto.Load(pfx, static _ => "pw");
        IDecryptionKey decryption = loaded.PrivateKeys[0].Decryption!;
        Assert.True(Assert.IsAssignableFrom<ILocalRsaKey>(decryption).InMemory);
        Assert.False(Assert.IsAssignableFrom<ILocalRsaKey>(PrivateKey.FromRsa(Rsa[0])).InMemory);

        using var key = CmsDecryptionKey.FromKey(decryption, Certificates[0]);
        Assert.Equal(Content, EnvelopedData.Create(Content, [To(0)], Legacy).Decrypt(key));
    }

    private sealed class DecryptOnly(RSA key, Exception noEncryption, CryptographicException? onDecrypt = null) : RSA
    {
        public override int KeySize => key.KeySize;

        public override RSAParameters ExportParameters(bool includePrivateParameters) =>
            includePrivateParameters ? throw new CryptographicException("not exportable") : key.ExportParameters(false);

        public override void ImportParameters(RSAParameters parameters) => throw new NotSupportedException();

        public override byte[] Encrypt(byte[] data, RSAEncryptionPadding padding) => throw noEncryption;

        public override byte[] Decrypt(byte[] data, RSAEncryptionPadding padding) => onDecrypt is null ? key.Decrypt(data, padding) : throw onDecrypt;
    }

    private sealed class Counting(RSA key) : RSA
    {
        public int Decryptions { get; set; }

        public int Encryptions { get; private set; }

        public int PrivateExports { get; private set; }

        public override int KeySize => key.KeySize;

        public override RSAParameters ExportParameters(bool includePrivateParameters)
        {
            PrivateExports += includePrivateParameters ? 1 : 0;
            return key.ExportParameters(includePrivateParameters);
        }

        public override void ImportParameters(RSAParameters parameters) => throw new NotSupportedException();

        public override byte[] Encrypt(byte[] data, RSAEncryptionPadding padding)
        {
            Encryptions++;
            return key.Encrypt(data, padding);
        }

        public override byte[] Decrypt(byte[] data, RSAEncryptionPadding padding)
        {
            Decryptions++;
            return key.Decrypt(data, padding);
        }
    }

    private sealed class RefusedException() : CryptographicException("access refused");

    private sealed class Refusing(RSA key) : IDecryptionKey
    {
        public PublicKeyInfo PublicKey { get; } = PublicKeyInfo.FromAsymmetricAlgorithm(key);

        public KeyCapabilities Capabilities => KeyCapabilities.Decrypt;

        public bool Supports(DecryptionSpec spec) => true;

        public byte[] Decrypt(ReadOnlySpan<byte> ciphertext, DecryptionSpec spec) => throw new RefusedException();

        public void Dispose()
        {
        }
    }

    private sealed class Unusable(RSA key) : RSA
    {
        public override int KeySize => key.KeySize;

        public override RSAParameters ExportParameters(bool includePrivateParameters) =>
            includePrivateParameters ? throw new CryptographicException("not exportable") : key.ExportParameters(false);

        public override void ImportParameters(RSAParameters parameters) => throw new NotSupportedException();

        public override byte[] Encrypt(byte[] data, RSAEncryptionPadding padding) => key.Encrypt(data, padding);

        public override byte[] Decrypt(byte[] data, RSAEncryptionPadding padding) => throw new CryptographicException("access refused");
    }

    // An RSA key that decrypts and gives nothing else away, like one in a token.
    private sealed class Opaque(RSA key, bool lenient = false, bool passThrough = false) : IDecryptionKey
    {
        public PublicKeyInfo PublicKey { get; } = PublicKeyInfo.FromAsymmetricAlgorithm(key);

        public KeyCapabilities Capabilities => KeyCapabilities.Decrypt;

        public bool Supports(DecryptionSpec spec) => spec.Kind == DecryptionKind.RsaPkcs1;

        public byte[] Decrypt(ReadOnlySpan<byte> ciphertext, DecryptionSpec spec)
        {
            byte[] block = ciphertext.ToArray();
            if (lenient)
            {
                // Takes any block that stands for a number below the modulus.
                byte[] number = [.. ciphertext.TrimStart((byte)0)];
                block = new byte[key.KeySize / 8];
                number.CopyTo(block, block.Length - number.Length);
            }

            try
            {
                return key.Decrypt(block, RSAEncryptionPadding.Pkcs1);
            }
            catch (CryptographicException) when (!passThrough)
            {
                throw new CryptographicException("The ciphertext did not decrypt.");
            }
        }

        public void Dispose()
        {
        }
    }
}
