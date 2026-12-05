using System.Runtime.InteropServices;
using System.Security.Cryptography;
using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Internal;
using RecursiveAI.OneCrypto.Primitives;

namespace OneCrypto.Smoke;

/// <summary>
/// The phone smoke: one list of steps run by both the iOS and the Android app. Each step prints <c>STEP name PASS</c>, <c>STEP name FAIL
/// reason</c> or <c>STEP name UNSUPPORTED reason</c> (the platform lacks a primitive and the library said so with a typed
/// <see cref="AlgorithmNotSupportedException"/>), then the platform's availability section, then one <c>SMOKE-RESULT</c> line. An
/// unsupported step is a result the availability table has to explain, so it fails the run unless <c>allowUnsupported</c>
/// lists it.
/// </summary>
internal static class MobileSmoke
{
    public static bool RunAll(TextWriter output, ISet<string>? allowUnsupported = null)
    {
        allowUnsupported ??= new HashSet<string>();
        int failed = 0;
        int unsupported = 0;
        int passed = 0;

        void Step(string name, Func<bool> body)
        {
            // The line before a step shows where a run stopped when a step hangs or the process ends.
            output.WriteLine($"BEGIN {name}");
            try
            {
                if (body())
                {
                    passed++;
                    output.WriteLine($"STEP {name} PASS");
                }
                else
                {
                    failed++;
                    output.WriteLine($"STEP {name} FAIL returned false");
                }
            }
            catch (AlgorithmNotSupportedException e) when (allowUnsupported.Contains(name))
            {
                unsupported++;
                output.WriteLine($"STEP {name} UNSUPPORTED {e.Message}");
            }
            catch (Exception e)
            {
                failed++;
                output.WriteLine($"STEP {name} FAIL {e.GetType().Name}: {e.Message}");
            }
        }

        // The shared smokes print to the console; keep their lines in the same stream.
        TextWriter previous = Console.Out;
        Console.SetOut(output);
        try
        {
            output.WriteLine($"PLATFORM {RuntimeInformation.OSDescription} {RuntimeInformation.ProcessArchitecture} {RuntimeInformation.FrameworkDescription}");
            Step("curves", Curves);
            Step("aead-and-key-wrap", AeadAndKeyWrap);
            Step("kdfs", Kdfs);
            Step("post-quantum-kem", MlKemSmoke.Run);
            Step("post-quantum-signatures", PostQuantumSmoke.Run);
            Step("x509-parse-and-validate", ValidationSmoke.Run);
            Step("cms", Cms);
            Step("openpgp-keys", OpenPgpSmoke.Run);
            Step("openpgp-messages", OpenPgpSmoke.RunMessages);
            Step("openpgp-post-quantum", () => OpenPgpSmoke.RunPostQuantum());
            Step("load", () => LoadSmoke.Run(true));
            Step("scan", ScanSmoke.Run);
            Step("fallbacks-and-availability", FallbackSmoke.Run);
        }
        finally
        {
            Console.SetOut(previous);
        }

        output.WriteLine($"SMOKE-RESULT {(failed == 0 ? "PASS" : "FAIL")} passed={passed} unsupported={unsupported} failed={failed}");
        return failed == 0;
    }

    // RFC 8032 section 7.1 test 1 and RFC 7748 section 6.1, then agreement both ways.
    private static bool Curves()
    {
        byte[] seed = Convert.FromHexString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        byte[] publicKey = new byte[32];
        Ed25519.DerivePublicKey(seed, publicKey);
        byte[] signature = new byte[64];
        if (!Ed25519.TrySign(seed, [], signature, out int written) || written != 64
            || Convert.ToHexString(publicKey) != "D75A980182B10AB7D54BFED3C964073A0EE172F3DAA62325AF021A68F707511A"
            || Convert.ToHexString(signature) != "E5564300C360AC729086E2CC806E828A84877F1EB8E5D974D873E065224901555FB8821590A33BACC61E39701CF9B46BD25BF5F0595BBE24655141438E7A100B"
            || !Ed25519.Verify(publicKey, [], signature))
        {
            return false;
        }

        signature[0] ^= 1;
        if (Ed25519.Verify(publicKey, [], signature))
        {
            return false;
        }

        byte[] alice = Convert.FromHexString("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        byte[] alicePublic = new byte[32];
        X25519.DerivePublicKey(alice, alicePublic);
        if (Convert.ToHexString(alicePublic) != "8520F0098930A754748B7DDCB43EF75A0DBF3A0D26381AF4EBA4A98EAA9B4E6A")
        {
            return false;
        }

        using Ed448PrivateKey ed448 = Ed448PrivateKey.Generate();
        byte[] sig448 = new byte[Ed448.SignatureSize];
        if (!ed448.TrySign("phone"u8, [], sig448, out _) || !Ed448.Verify(ed448.PublicKey.ToArray(), "phone"u8, [], sig448))
        {
            return false;
        }

        using X448PrivateKey a = X448PrivateKey.Generate();
        using X448PrivateKey b = X448PrivateKey.Generate();
        byte[] ab = new byte[56];
        byte[] ba = new byte[56];
        return a.TryDeriveSharedSecret(b.PublicKey, ab) && b.TryDeriveSharedSecret(a.PublicKey, ba) && ab.AsSpan().SequenceEqual(ba);
    }

    // RFC 3394 section 4.1 and RFC 7253 Appendix A (empty message), then an OCB, an EAX and a GCM round trip.
    private static bool AeadAndKeyWrap()
    {
        byte[] kek = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");
        byte[] data = Convert.FromHexString("00112233445566778899AABBCCDDEEFF");
        Console.WriteLine("  aes-kw");
        byte[] wrapped = new byte[24];
        using (var kw = new AesKeyWrap(kek))
        {
            kw.Wrap(data, wrapped);
            byte[] back = new byte[16];
            if (Convert.ToHexString(wrapped) != "1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5" || !kw.TryUnwrap(wrapped, back) || !back.AsSpan().SequenceEqual(data))
            {
                return false;
            }
        }

        Console.WriteLine("  ocb");
        byte[] tag = new byte[16];
        using (var ocb = new AesOcb(kek))
        {
            ocb.Encrypt(Convert.FromHexString("BBAA99887766554433221100"), [], [], tag);
            if (Convert.ToHexString(tag) != "785407BFFFC8AD9EDCC5520AC9111EE6")
            {
                return false;
            }

            byte[] nonce = new byte[12];
            byte[] cipher = new byte[data.Length];
            ocb.Encrypt(nonce, data, cipher, tag, "ad"u8);
            byte[] plain = new byte[data.Length];
            if (!ocb.TryDecrypt(nonce, cipher, tag, plain, "ad"u8) || !plain.AsSpan().SequenceEqual(data))
            {
                return false;
            }

            tag[0] ^= 1;
            if (ocb.TryDecrypt(nonce, cipher, tag, plain, "ad"u8))
            {
                return false;
            }
        }

        Console.WriteLine("  eax");
        using var eax = new AesEax(kek);
        byte[] eaxNonce = new byte[16];
        byte[] eaxCipher = new byte[data.Length];
        byte[] eaxTag = new byte[16];
        eax.Encrypt(eaxNonce, data, eaxCipher, eaxTag, "ad"u8);
        byte[] eaxPlain = new byte[data.Length];
        if (!eax.TryDecrypt(eaxNonce, eaxCipher, eaxTag, eaxPlain, "ad"u8) || !eaxPlain.AsSpan().SequenceEqual(data))
        {
            return false;
        }

        Console.WriteLine("  gcm");
        using var gcm = new AesGcm(kek, 16);
        byte[] gcmCipher = new byte[data.Length];
        byte[] gcmTag = new byte[16];
        gcm.Encrypt(new byte[12], data, gcmCipher, gcmTag);
        byte[] gcmPlain = new byte[data.Length];
        gcm.Decrypt(new byte[12], gcmCipher, gcmTag, gcmPlain);
        return gcmPlain.AsSpan().SequenceEqual(data);
    }

    // RFC 7914 section 12 (first vector), and Argon2id: deterministic, salt-sensitive, and the limits refuse a cost bomb.
    private static bool Kdfs()
    {
        byte[] scrypt = Scrypt.DeriveKey([], [], 16, 1, 1, 64);
        if (Convert.ToHexString(scrypt) != "77D6576238657B203B19CA42C18A0497F16B4844E3074AE8DFDFFA3FEDE21442FCD0069DED0948F8326A753A0FC81F17E8D3E0FB2E0D3628CF35E20C38D18906")
        {
            return false;
        }

        byte[] one = Argon2.DeriveKey(Argon2Type.Argon2id, "password"u8, "somesaltsomesalt"u8, 64, 2, 1, 32);
        byte[] two = Argon2.DeriveKey(Argon2Type.Argon2id, "password"u8, "somesaltsomesalt"u8, 64, 2, 1, 32);
        byte[] other = Argon2.DeriveKey(Argon2Type.Argon2id, "password"u8, "othersaltothersa"u8, 64, 2, 1, 32);
        if (!one.AsSpan().SequenceEqual(two) || one.AsSpan().SequenceEqual(other))
        {
            return false;
        }

        try
        {
            Argon2.DeriveKey(Argon2Type.Argon2id, "p"u8, "somesaltsomesalt"u8, int.MaxValue / 2, 1, 1, 32);
            return false;
        }
        catch (KdfLimitExceededException)
        {
            return true;
        }
    }

    // A signed CMS message with two signers, enveloped data to key transport, key agreement and a password, and the streamed forms.
    private static bool Cms()
    {
        byte[] content = CmsFixture.Content;
        SignerKit rsa = CmsKeys.Get(SigKind.Rsa);
        SignerKit ec = CmsKeys.Get(SigKind.P256);
        SignedData signed = SignedData.Create(content, [rsa.Spec(), ec.Spec()]);
        SignedDataReport report = SignedData.Parse(signed.Encoded).Verify();
        if (!report.IsValid || report.Signers.Count != 2)
        {
            return false;
        }

        byte[] bad = signed.Encoded.ToArray();
        bad[^1] ^= 1;
        if (SignedData.TryParse(bad, out SignedData? tampered) && tampered is not null && tampered.Verify().IsValid)
        {
            return false;
        }

        RecipientKit rsaRecipient = RecipientKit.Get(RecipKind.Rsa);
        RecipientKit ecRecipient = RecipientKit.Get(RecipKind.P256);
        RecipientKit xRecipient = RecipientKit.Get(RecipKind.X25519);
        EnvelopedData env = EnvelopedData.Parse(EnvelopedData.Create(content,
            [CmsRecipient.KeyTransport(rsaRecipient.Certificate), CmsRecipient.KeyAgreement(ecRecipient.Certificate), CmsRecipient.KeyAgreement(xRecipient.Certificate), CmsRecipient.Password("pw", 1000)]).Encoded);
        foreach (CmsDecryptionKey key in new[] { rsaRecipient.Key(), ecRecipient.Key(), xRecipient.Key(), CmsDecryptionKey.FromPassword("pw") })
        {
            using (key)
            {
                if (!env.Decrypt(key).AsSpan().SequenceEqual(content))
                {
                    return false;
                }
            }
        }

        using CmsDecryptionKey streamKey = rsaRecipient.Key();
        var cipher = new MemoryStream();
        EnvelopedData.EncryptStream(new MemoryStream(content), cipher, [CmsRecipient.KeyTransport(rsaRecipient.Certificate)]);
        var plain = new MemoryStream();
        EnvelopedData.DecryptStream(new MemoryStream(cipher.ToArray()), plain, streamKey);
        return plain.ToArray().AsSpan().SequenceEqual(content);
    }
}
