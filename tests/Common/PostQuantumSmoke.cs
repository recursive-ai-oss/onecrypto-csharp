using System.Security.Cryptography;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Internal;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.Smoke;

/// <summary>
/// The post-quantum formats in an app that has to be trimmed, AOT-compiled or run in the browser: an SLH-DSA, an HSS/LMS and an XMSS certificate signed and
/// verified, a composite ML-KEM key through PKCS#8, and a CMS message to an ML-KEM recipient (the content is decrypted where the platform has AES; elsewhere the
/// failure must be the typed "not supported" error, after the KEM step has worked).
/// </summary>
internal static class PostQuantumSmoke
{
    public static bool Run()
    {
        // Each stage prints its elapsed time, so a slow platform shows where the time goes.
        long start = System.Diagnostics.Stopwatch.GetTimestamp();
        void Lap(string stage) => Console.WriteLine($"  pq {stage} {System.Diagnostics.Stopwatch.GetElapsedTime(start).TotalMilliseconds:F0} ms");
        // The issuer signs with Ed25519, which the library does everywhere.
        using Ed25519PrivateKey ca = Ed25519PrivateKey.Generate();
        ISigningKey caKey = PrivateKey.FromEd25519(ca);
        var when = new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero);

        Certificate Issue(string cn, PublicKeyInfo key, KeyUsages usage) => CertificateBuilder.Create(
            new CertificateOptions
            {
                Subject = DistinguishedName.Create((KnownOids.CommonName, cn)),
                PublicKey = key,
                NotBefore = when,
                NotAfter = when.AddYears(1),
                Extensions = [Extension.Create(new BasicConstraints(false, null), critical: true), Extension.Create(new KeyUsageExtension(usage), critical: true)],
            },
            SelfSigned("ca", caKey),
            X509Signer.FromKey(caKey));

        Certificate SelfSigned(string cn, ISigningKey key) => CertificateBuilder.CreateSelfSigned(
            new CertificateOptions
            {
                Subject = DistinguishedName.Create((KnownOids.CommonName, cn)),
                NotBefore = when,
                NotAfter = when.AddYears(1),
                Extensions = [Extension.Create(new BasicConstraints(false, null), critical: true), Extension.Create(new KeyUsageExtension(KeyUsages.DigitalSignature), critical: true)],
            },
            X509Signer.FromKey(key));

        using SlhDsaPrivateKey slh = SlhDsaPrivateKey.Generate(SlhDsaVariant.Sha2128f);
        Lap("slh-keygen");
        Certificate slhCert = SelfSigned("slh", PrivateKey.FromSlhDsa(slh));
        if (!slhCert.VerifySignature(slhCert.PublicKey).IsValid)
        {
            return false;
        }

        Lap("slh-cert");
        using HssPrivateKey hss = HssPrivateKey.Generate([new LmsParameters(LmsType.Sha256M32H5, LmotsType.Sha256N32W4)], new InMemorySignatureStateStore());
        Certificate hssCert = SelfSigned("hss", PrivateKey.FromHss(hss));
        Lap("hss");
        using XmssPrivateKey xmss = XmssPrivateKey.Generate(XmssType.Sha2H10N256, new InMemorySignatureStateStore());
        Certificate xmssCert = SelfSigned("xmss", PrivateKey.FromXmss(xmss));
        Lap("xmss");
        if (!hssCert.VerifySignature(hssCert.PublicKey).IsValid || !xmssCert.VerifySignature(xmssCert.PublicKey).IsValid)
        {
            return false;
        }

        Lap("hss-xmss-verify");
        // ML-DSA and composite ML-DSA (with Ed25519, which runs everywhere): certificates, and a two-phase signature through an external mu.
        using MlDsaPrivateKey mldsa = MlDsaPrivateKey.Generate(MlDsaParameterSet.MlDsa65);
        ISigningKey mlKey = PrivateKey.FromMlDsaPrivateKey(mldsa);
        Certificate mlCert = SelfSigned("mldsa", mlKey);
        using CompositeMlDsaPrivateKey comp = CompositeMlDsaPrivateKey.Generate(CompositeMlDsaSet.MlDsa65Ed25519);
        Certificate compCert = SelfSigned("composite", PrivateKey.FromCompositeMlDsa(comp));
        if (!mlCert.VerifySignature(mlCert.PublicKey).IsValid || !compCert.VerifySignature(compCert.PublicKey).IsValid)
        {
            return false;
        }

        Lap("mldsa");
        PreparedSignature prepared = PreparedSignature.PrepareMu(mlKey.PublicKey, SignatureSpec.MlDsa(), "mu"u8, RecursiveAI.OneCrypto.Policy.CryptoPolicy.Permissive, when);
        if (prepared.SignWith(mlKey).Length != MlDsaScheme.GetSignatureSize(MlDsaParameterSet.MlDsa65))
        {
            return false;
        }

        byte[] tampered = hssCert.Encoded.ToArray();
        tampered[^3] ^= 1;
        if (Certificate.TryParse(tampered, out Certificate? bad) && bad!.VerifySignature(hssCert.PublicKey).IsValid)
        {
            return false;
        }

        Lap("mu");
        // Composite ML-KEM with X25519 through PKCS#8, and a CMS message to it.
        using CompositeMlKemPrivateKey composite = CompositeMlKemPrivateKey.Generate(CompositeMlKemSet.MlKem768X25519);
        using PrivateKeyInfo info = PrivateKeyInfo.FromCompositeMlKemPrivateKey(composite);
        using PrivateKeyInfo again = PrivateKeyInfo.Parse(info.ExportEncoded());
        using CompositeMlKemPrivateKey back = again.ToCompositeMlKemPrivateKey();
        if (!back.PublicKey.ToArray().AsSpan().SequenceEqual(composite.PublicKey.ToArray()))
        {
            return false;
        }

        using MlKemDecapsulationKey kem = MlKemDecapsulationKey.Generate(MlKemSet.MlKem768);
        using PrivateKeyInfo kemInfo = PrivateKeyInfo.FromMlKemDecapsulationKey(kem);
        Certificate kemCert = Issue("kem", kemInfo.GetPublicKey(), KeyUsages.KeyEncipherment);
        byte[] content = "post-quantum smoke"u8.ToArray();
        try
        {
            EnvelopedData ed = EnvelopedData.Parse(EnvelopedData.Create(content, [CmsRecipient.Kem(kemCert)]).Encoded);
            using CmsDecryptionKey key = CmsDecryptionKey.FromMlKemDecapsulationKey(kem, kemCert);
            return ed.Decrypt(key).AsSpan().SequenceEqual(content);
        }
        catch (AlgorithmNotSupportedException) when (!Platform.HasAes)
        {
            // No AES on this platform (the browser): the encryption step reports it by type.
            return true;
        }
    }
}
