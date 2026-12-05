using System.Security.Cryptography;
using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.Tests.Keys;

/// <summary>
/// Probes of the post-quantum integration layers (docs/reviews/pq.md): composite verification needs both halves, composite KEM and
/// KEMRecipientInfo failures are closed, the serialised external-mu state cannot be bent, and FIPS mode never falls back silently.
/// </summary>
public class PqIntegrationReviewTests
{
    private static readonly bool Sweep = Environment.GetEnvironmentVariable("ONECRYPTO_PQ_SWEEP") == "1";
    private static readonly byte[] Message = "composite review"u8.ToArray();
    private static readonly CryptoPolicy Fips = CryptoPolicy.Standard with { FipsMode = true };

    private static IEnumerable<int> Positions(int length)
    {
        int stride = Sweep ? 1 : Math.Max(1, length / 120);
        return Enumerable.Range(0, length).Where(i => i < 40 || i >= length - 40 || i % stride == 0);
    }

    // ---- composite ML-DSA ----

    [Theory]
    [InlineData(CompositeMlDsaSet.MlDsa44Ed25519)]
    [InlineData(CompositeMlDsaSet.MlDsa65EcdsaP256)]
    [InlineData(CompositeMlDsaSet.MlDsa44Rsa2048Pss)]
    [InlineData(CompositeMlDsaSet.MlDsa87Ed448)]
    public void ACompositeSignatureVerifiesOnlyWhenBothHalvesVerify(CompositeMlDsaSet set)
    {
        using CompositeMlDsaPrivateKey key = CompositeMlDsaPrivateKey.Generate(set);
        byte[] sig = key.Sign(Message, []);
        int mlLength = CompositeMlDsa.GetMlDsaSignatureSize(set);
        Assert.True(key.PublicKey.Verify(Message, [], sig));
        Assert.False(key.PublicKey.Verify("other"u8, [], sig));
        Assert.False(key.PublicKey.Verify(Message, [1], sig));
        Assert.False(key.PublicKey.Verify(Message, new byte[256], sig));

        // Damage either half alone: the other half stays valid on its own, and the composite must still be refused.
        foreach (int i in Positions(sig.Length))
        {
            byte[] bad = (byte[])sig.Clone();
            bad[i] ^= 0x01;
            Assert.False(key.PublicKey.Verify(Message, [], bad), $"a flipped bit at {i} ({(i < mlLength ? "ML-DSA" : "traditional")} half) was accepted");
        }

        foreach (int cut in new[] { 0, 1, mlLength - 1, mlLength, mlLength + 1, sig.Length - 1 })
        {
            Assert.False(key.PublicKey.Verify(Message, [], sig.AsSpan(0, cut)), $"a signature cut to {cut} bytes was accepted");
        }

        Assert.False(key.PublicKey.Verify(Message, [], [.. sig, 0]));
        Assert.False(key.PublicKey.Verify(Message, [], [.. sig, .. new byte[7]]));

        // Halves of two valid signatures over different messages do not combine.
        byte[] other = key.Sign("different"u8, []);
        if (other.Length == sig.Length)
        {
            Assert.False(key.PublicKey.Verify(Message, [], [.. sig[..mlLength], .. other[mlLength..]]));
            Assert.False(key.PublicKey.Verify(Message, [], [.. other[..mlLength], .. sig[mlLength..]]));
        }
    }

    [Fact]
    public void ACompositeSignatureIsNotAPlainMlDsaSignature()
    {
        using CompositeMlDsaPrivateKey key = CompositeMlDsaPrivateKey.Generate(CompositeMlDsaSet.MlDsa44Ed25519);
        byte[] sig = key.Sign(Message, []);
        byte[] pub = key.PublicKey.ToArray();
        int ml = MlDsaScheme.GetPublicKeySize(MlDsaParameterSet.MlDsa44);
        int mlSig = MlDsaScheme.GetSignatureSize(MlDsaParameterSet.MlDsa44);
        // The ML-DSA half alone must not verify as an ordinary ML-DSA signature of the message (the representative and context differ).
        Assert.False(MlDsaScheme.Verify(MlDsaParameterSet.MlDsa44, pub.AsSpan(0, ml), Message, [], sig.AsSpan(0, mlSig)));
        // Another composite algorithm's key with the same components is a different algorithm: the label is signed.
        Assert.Throws<CryptographicException>(() => CompositeMlDsaPublicKey.FromBytes(CompositeMlDsaSet.MlDsa44EcdsaP256, pub));
    }

    // ---- composite ML-KEM ----

    [Theory]
    [InlineData(CompositeMlKemSet.MlKem768X25519)]
    [InlineData(CompositeMlKemSet.MlKem768P256)]
    [InlineData(CompositeMlKemSet.MlKem1024X448)]
    public void ACompositeKemRefusesBadLengthsAndRejectsImplicitlyOtherwise(CompositeMlKemSet set)
    {
        using CompositeMlKemPrivateKey key = CompositeMlKemPrivateKey.Generate(set);
        byte[] secret = key.PublicKey.Encapsulate(out byte[] ct);
        Assert.Equal(secret, key.Decapsulate(ct));
        int mlCt = MlKemFips203.CiphertextSize(CompositeMlKem.GetMlKemSet(set));

        Assert.Throws<CryptographicException>(() => key.Decapsulate(ct.AsSpan(0, ct.Length - 1)));
        Assert.Throws<CryptographicException>(() => key.Decapsulate([.. ct, 0]));
        Assert.Throws<CryptographicException>(() => key.Decapsulate([]));

        // An altered ML-KEM part gives a different secret (FIPS 203 implicit rejection), never an exception.
        foreach (int i in Positions(mlCt))
        {
            byte[] bad = (byte[])ct.Clone();
            bad[i] ^= 0x01;
            Assert.NotEqual(secret, key.Decapsulate(bad));
        }

        // An altered traditional part gives a different secret or a typed failure, never the original secret and never another exception type.
        for (int i = mlCt; i < ct.Length; i += set == CompositeMlKemSet.MlKem768P256 ? 5 : 1)
        {
            byte[] bad = (byte[])ct.Clone();
            bad[i] ^= 0x01;
            try
            {
                Assert.NotEqual(secret, key.Decapsulate(bad));
            }
            catch (CryptographicException)
            {
            }
        }

        // Section 7.2 modulus check on the public key's ML-KEM part.
        byte[] pub = key.PublicKey.ToArray();
        pub[0] = 0xFF;
        pub[1] |= 0x0F;
        Assert.Throws<CryptographicException>(() => CompositeMlKemPublicKey.FromBytes(set, pub));
        Assert.Throws<CryptographicException>(() => CompositeMlKemPublicKey.FromBytes(set, key.PublicKey.ToArray().AsSpan(1)));
    }

    // ---- KEMRecipientInfo ----

    [Fact]
    public void AKemRecipientInfoWithAnAlteredCiphertextWrapOrKekLengthFailsClosed()
    {
        using MlKemDecapsulationKey kem = MlKemDecapsulationKey.Generate(MlKemSet.MlKem768);
        using RecursiveAI.OneCrypto.Pkcs.PrivateKeyInfo info = RecursiveAI.OneCrypto.Pkcs.PrivateKeyInfo.FromMlKemDecapsulationKey(kem);
        Certificate cert = RecipientKit.Issue("kem review", info.GetPublicKey(), KeyUsages.KeyEncipherment);
        byte[] content = "kem review content"u8.ToArray();
        byte[] encoded = EnvelopedData.Create(content, [CmsRecipient.Kem(cert)]).Encoded.ToArray();
        using CmsDecryptionKey dk = CmsDecryptionKey.FromMlKemDecapsulationKey(kem, cert);
        Assert.Equal(content, EnvelopedData.Parse(encoded).Decrypt(dk));

        // Flip bytes across the whole message: the outcome is the content, or a typed failure; plaintext never differs from the original.
        int refused = 0;
        foreach (int i in Positions(encoded.Length))
        {
            byte[] bad = (byte[])encoded.Clone();
            bad[i] ^= 0x01;
            try
            {
                byte[] got = EnvelopedData.Parse(bad).Decrypt(dk);
                // The encrypted content itself is not authenticated in plain EnvelopedData (CBC is malleable by design): only damage to the
                // recipient part, which comes first, must never change what opens.
                if (i < encoded.Length - 64)
                {
                    Assert.Equal(content, got);
                }
            }
            catch (Exception e) when (e is CryptographicException or ArgumentException or FormatException)
            {
                refused++;
            }
        }

        Assert.True(refused > 0);
    }

    // ---- two-phase external-mu state ----

    [Fact]
    public void ASerialisedMuStateCannotBeBentToAnotherDocumentKeyOrContext()
    {
        using MlDsaPrivateKey key = MlDsaPrivateKey.Generate(MlDsaParameterSet.MlDsa44);
        using ISigningKey signer = PrivateKey.FromMlDsaPrivateKey(key);
        SignatureSpec spec = SignatureSpec.MlDsa("ctx"u8);
        PreparedSignature p = PreparedSignature.PrepareMu(signer.PublicKey, spec, "doc"u8, CryptoPolicy.Standard, DateTimeOffset.UnixEpoch.AddYears(56), "purpose");
        byte[] state = p.Encode();
        byte[] sig = ((IMuSigningKey)signer).SignMu(p.ToSign.Span, spec);
        Assert.Equal(sig.Length, PreparedSignature.Decode(state).Complete(sig).Length);

        int accepted = 0;
        for (int i = 0; i < state.Length; i++)
        {
            byte[] bad = (byte[])state.Clone();
            bad[i] ^= 0x01;
            if (!PreparedSignature.TryDecode(bad, out PreparedSignature? q, out _) || q is null)
            {
                continue;
            }

            // A state that still decodes (the free-text purpose label, nothing else) must bind the same key, spec, mu and data.
            accepted++;
            Assert.Equal(p.ToSign.ToArray(), q.ToSign.ToArray());
            Assert.True(q.PublicKey.Equals(p.PublicKey));
            Assert.True(q.TryComplete(sig, out _, out _));
        }

        Assert.True(accepted <= "purpose".Length, $"{accepted} flipped states decoded");

        // A signature over another document does not complete the state, and neither does one under another context.
        byte[] otherDoc = ((IMuSigningKey)signer).SignMu(PreparedSignature.PrepareMu(signer.PublicKey, spec, "doc2"u8, CryptoPolicy.Standard, DateTimeOffset.UnixEpoch.AddYears(56)).ToSign.Span, spec);
        Assert.False(p.TryComplete(otherDoc, out _, out _));
        Assert.Throws<InvalidSignatureException>(() => p.Complete(otherDoc));
        Assert.False(p.TryComplete(sig.AsSpan(0, sig.Length - 1), out _, out _));
        Assert.False(p.TryComplete([.. sig, 0], out _, out _));
        Assert.False(p.TryComplete([], out _, out _));
    }

    [Fact]
    public void AMuStateForAnotherKeyIsRefusedAtSignTime()
    {
        using MlDsaPrivateKey a = MlDsaPrivateKey.Generate(MlDsaParameterSet.MlDsa44);
        using MlDsaPrivateKey b = MlDsaPrivateKey.Generate(MlDsaParameterSet.MlDsa44);
        using ISigningKey sa = PrivateKey.FromMlDsaPrivateKey(a);
        using ISigningKey sb = PrivateKey.FromMlDsaPrivateKey(b);
        PreparedSignature p = PreparedSignature.PrepareMu(sa.PublicKey, SignatureSpec.MlDsa(), "x"u8, CryptoPolicy.Standard, DateTimeOffset.UnixEpoch.AddYears(56));
        Assert.Throws<ArgumentException>(() => p.SignWith(sb));
        // A signature by the other key, produced out of band, is refused by the check against the recorded key.
        byte[] foreign = ((IMuSigningKey)sb).SignMu(p.ToSign.Span, SignatureSpec.MlDsa());
        Assert.False(p.TryComplete(foreign, out _, out _));
    }

    // ---- PKCS#8 ----

    [Fact]
    public void DamagedPostQuantumPkcs8KeysAreTypedFailuresOrStillAValidKey()
    {
        using MlDsaPrivateKey dsa = MlDsaPrivateKey.Generate(MlDsaParameterSet.MlDsa44);
        using MlKemDecapsulationKey kem = MlKemDecapsulationKey.Generate(MlKemSet.MlKem512);
        using CompositeMlKemPrivateKey ck = CompositeMlKemPrivateKey.Generate(CompositeMlKemSet.MlKem768X25519);
        var forms = new List<(byte[] Der, Action<RecursiveAI.OneCrypto.Pkcs.PrivateKeyInfo> Use)>();
        foreach (RecursiveAI.OneCrypto.Pkcs.PqKeyForm form in new[] { RecursiveAI.OneCrypto.Pkcs.PqKeyForm.Seed, RecursiveAI.OneCrypto.Pkcs.PqKeyForm.Expanded, RecursiveAI.OneCrypto.Pkcs.PqKeyForm.Both })
        {
            forms.Add((RecursiveAI.OneCrypto.Pkcs.PrivateKeyInfo.FromMlDsaPrivateKey(dsa, form).ExportEncoded(), k => k.ToMlDsaPrivateKey().Dispose()));
            forms.Add((RecursiveAI.OneCrypto.Pkcs.PrivateKeyInfo.FromMlKemDecapsulationKey(kem, form).ExportEncoded(), k => k.ToMlKemDecapsulationKey().Dispose()));
        }

        forms.Add((RecursiveAI.OneCrypto.Pkcs.PrivateKeyInfo.FromCompositeMlKemPrivateKey(ck).ExportEncoded(), k => k.ToCompositeMlKemPrivateKey().Dispose()));
        foreach ((byte[] der, Action<RecursiveAI.OneCrypto.Pkcs.PrivateKeyInfo> use) in forms)
        {
            use(RecursiveAI.OneCrypto.Pkcs.PrivateKeyInfo.Parse(der));
            for (int i = 0; i < der.Length; i += Sweep ? 1 : 3)
            {
                byte[] bad = (byte[])der.Clone();
                bad[i] ^= 0x01;
                try
                {
                    use(RecursiveAI.OneCrypto.Pkcs.PrivateKeyInfo.Parse(bad));
                }
                catch (Exception e) when (e is FormatException or CryptographicException or NotSupportedException or ArgumentException or InvalidOperationException)
                {
                }
            }

            foreach (int cut in new[] { 0, 1, der.Length / 2, der.Length - 1 })
            {
                Assert.False(RecursiveAI.OneCrypto.Pkcs.PrivateKeyInfo.TryParse(der.AsSpan(0, cut), out _));
            }
        }
    }

    // ---- FIPS mode ----

    [Fact]
    public void FipsModeNeverVerifiesAChainSignatureOrACompositeWithTheLibrarysOwnMlDsa()
    {
        using MlDsaPrivateKey key = MlDsaPrivateKey.Generate(MlDsaParameterSet.MlDsa65);
        Certificate cert = CmsKeys.SelfSigned("fips chain", X509Signer.FromKey(PrivateKey.FromMlDsaPrivateKey(key)));

        long before = PostQuantum.OwnCalls;
        SignatureVerification v = cert.VerifySignature(cert.PublicKey, platformPq: true);
        Assert.Equal(before, PostQuantum.OwnCalls);
        if (!RecursiveAI.OneCrypto.Internal.PlatformPostQuantum.MlDsaSupported)
        {
            Assert.Equal(SignatureStatus.AlgorithmNotSupported, v.Status);
        }
        else
        {
            Assert.True(v.IsValid, v.Reason);
        }

        using CompositeMlDsaPrivateKey ckey = CompositeMlDsaPrivateKey.Generate(CompositeMlDsaSet.MlDsa44Ed25519);
        Certificate ccert = CmsKeys.SelfSigned("fips composite", X509Signer.FromKey(PrivateKey.FromCompositeMlDsa(ckey)));
        before = PostQuantum.OwnCalls;
        Assert.Equal(SignatureStatus.AlgorithmNotSupported, ccert.VerifySignature(ccert.PublicKey, platformPq: true).Status);
        Assert.Equal(before, PostQuantum.OwnCalls);
        Assert.True(ccert.VerifySignature(ccert.PublicKey).IsValid);

        // The path validator takes the switch from its policy.
        RecursiveAI.OneCrypto.Validation.ValidationOptions o = new() { TrustAnchors = [RecursiveAI.OneCrypto.Validation.TrustAnchor.FromCertificate(ccert)], ReferenceTime = CmsKeys.SigningTime, Policy = Fips };
        before = PostQuantum.OwnCalls;
        _ = RecursiveAI.OneCrypto.Validation.PathValidator.Validate(ccert, o);
        Assert.Equal(before, PostQuantum.OwnCalls);
    }

    [Fact]
    public void FipsModeRefusesACompositeKemRecipientInsteadOfSwitchingToTheLibrarysCode()
    {
        using CompositeMlKemPrivateKey key = CompositeMlKemPrivateKey.Generate(CompositeMlKemSet.MlKem768X25519);
        byte[] spkiBody = key.PublicKey.ToArray();
        PublicKeyInfo pki = PublicKeyInfo.Parse(DerWriter.Sequence(DerWriter.Sequence(DerWriter.Oid(CompositeMlKem.GetOid(CompositeMlKemSet.MlKem768X25519))), DerWriter.Tlv(0x03, [0, .. spkiBody])));
        Certificate cert = RecipientKit.Issue("fips composite kem", pki, KeyUsages.KeyEncipherment);
        long before = PostQuantum.OwnCalls;
        Assert.Throws<AlgorithmNotSupportedException>(() => EnvelopedData.Create("x"u8, [CmsRecipient.Kem(cert, CmsIdentifierKind.IssuerAndSerialNumber, Fips)]));
        Assert.Equal(before, PostQuantum.OwnCalls);
        // Without the switch the same recipient works and opens with the key.
        byte[] ed = EnvelopedData.Create("x"u8, [CmsRecipient.Kem(cert)]).Encoded.ToArray();
        using CmsDecryptionKey dk = CmsDecryptionKey.FromCompositeMlKem(key, cert);
        Assert.Equal("x"u8.ToArray(), EnvelopedData.Parse(ed).Decrypt(dk));
    }
}
