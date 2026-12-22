using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Asn1;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Wire.Cms;
using RecursiveAI.OneCrypto.Tsp;

// A detached SignedData with one signer and no certificates, written with the DER writer: enough to exercise parsing, which needs
// no public-key operations. Signature verification needs RSA or ECDSA, which the browser runtime does not offer.
byte[] sha256 = DerWriter.Sequence(DerWriter.Oid(KnownOids.Sha256));
byte[] signerInfo = DerWriter.Sequence(
    DerWriter.SignedInteger(1),
    DerWriter.Sequence(DerWriter.Sequence(DerWriter.Set(DerWriter.Sequence(DerWriter.Oid("2.5.4.3"), DerWriter.Tlv(0x0C, "smoke"u8.ToArray())))), DerWriter.SignedInteger(7)),
    sha256,
    DerWriter.Sequence(DerWriter.Oid(KnownOids.Sha256WithRsa), DerWriter.Null()),
    DerWriter.OctetString(new byte[256]));
byte[] signedData = DerWriter.Sequence(
    DerWriter.SignedInteger(1),
    DerWriter.Set(sha256),
    DerWriter.Sequence(DerWriter.Oid(CmsOids.Data)),
    DerWriter.Set(signerInfo));
byte[] cms = DerWriter.Sequence(DerWriter.Oid(CmsOids.SignedData), DerWriter.Context(0, signedData));

if (!SignedData.TryParse(cms, out SignedData? sd) || sd is null || sd.Signers.Count != 1)
{
    Console.Error.WriteLine("CMS did not parse");
    return 1;
}

if (sd.Signers[0].DigestAlgorithm.Oid != KnownOids.Sha256)
{
    Console.Error.WriteLine("digest algorithm not recognised");
    return 1;
}

// Hashing is available in the browser runtime.
byte[] digest = SHA256.HashData(cms);
byte[] request = Rfc3161.BuildRequest(HashAlgorithmName.SHA256, digest, new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 });
if (!BerToDer.TryConvert(request, out byte[] der) || der.Length != request.Length)
{
    Console.Error.WriteLine("time-stamp request did not round-trip");
    return 1;
}

// The issuer side's message layer needs no signing to parse: a request round trip, a refusal read back and checked by the client, a TSTInfo read.
TimeStampRequest wasmReq = TimeStampRequest.Create(new TimeStampRequestOptions { Hash = HashAlgorithmName.SHA256, MessageImprint = digest, Nonce = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 }, Policy = "1.2.3.4.5" });
byte[] refusal = DerWriter.Sequence(DerWriter.Sequence(DerWriter.SignedInteger(2), DerWriter.Sequence(DerWriter.Utf8String("no")), DerWriter.Tlv(0x03, [7, 0x80])));
TimeStampResponse parsedRefusal = TimeStampResponse.Parse(refusal);
TimeStampReport refusedReport = TimeStampVerifier.Verify(wasmReq, refusal);
if (TimeStampRequest.Parse(wasmReq.Encoded).Policy != "1.2.3.4.5" || parsedRefusal.Status != TimeStampStatus.Rejection || parsedRefusal.FailureInfo != TimeStampFailure.BadAlg || refusedReport.IsValid
    || TstInfo.TryParse(new byte[] { 0x30, 0x00 }, out _) || RecursiveAI.OneCrypto.Issuance.CertificateProfile.TlsServer.MaxValidityAt(new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero)).TotalDays != 200)
{
    Console.Error.WriteLine("time-stamp messages failed");
    return 1;
}

// Stateful hash-based signatures: key generation, signing and verification with LMS (SHA-256 and SHAKE256) and XMSS^MT, all in managed
// code, so they run in the browser. Small trees keep the run short.
using (var lms = RecursiveAI.OneCrypto.Primitives.LmsPrivateKey.Generate(
           new RecursiveAI.OneCrypto.Primitives.LmsParameters(RecursiveAI.OneCrypto.Primitives.LmsType.Sha256M24H5, RecursiveAI.OneCrypto.Primitives.LmotsType.Sha256N24W1),
           new RecursiveAI.OneCrypto.Primitives.InMemorySignatureStateStore()))
using (var lmsShake = RecursiveAI.OneCrypto.Primitives.LmsPrivateKey.Generate(
           new RecursiveAI.OneCrypto.Primitives.LmsParameters(RecursiveAI.OneCrypto.Primitives.LmsType.Shake256M24H5, RecursiveAI.OneCrypto.Primitives.LmotsType.Shake256N24W2),
           new RecursiveAI.OneCrypto.Primitives.InMemorySignatureStateStore()))
using (var xmss = RecursiveAI.OneCrypto.Primitives.XmssMtPrivateKey.Generate(
           RecursiveAI.OneCrypto.Primitives.XmssMtType.Sha2H20D4N192, new RecursiveAI.OneCrypto.Primitives.InMemorySignatureStateStore()))
{
    byte[] a = lms.Sign("smoke"u8), b = lmsShake.Sign("smoke"u8), c = xmss.Sign("smoke"u8);
    bool ok = RecursiveAI.OneCrypto.Primitives.Lms.Verify(lms.PublicKey, "smoke"u8, a) && !RecursiveAI.OneCrypto.Primitives.Lms.Verify(lms.PublicKey, "smokf"u8, a)
        && RecursiveAI.OneCrypto.Primitives.Lms.Verify(lmsShake.PublicKey, "smoke"u8, b)
        && RecursiveAI.OneCrypto.Primitives.XmssMt.Verify(xmss.PublicKey, "smoke"u8, c) && !RecursiveAI.OneCrypto.Primitives.XmssMt.Verify(xmss.PublicKey, "smokf"u8, c);
    if (!ok)
    {
        Console.Error.WriteLine("hash-based signatures failed");
        return 1;
    }
}

// The curves the platform lacks: sign and verify with each, and agree a secret both ways.
using (var ed = RecursiveAI.OneCrypto.Primitives.Ed25519PrivateKey.Generate())
using (var ed4 = RecursiveAI.OneCrypto.Primitives.Ed448PrivateKey.Generate())
using (var xa = RecursiveAI.OneCrypto.Primitives.X25519PrivateKey.Generate())
using (var xb = RecursiveAI.OneCrypto.Primitives.X25519PrivateKey.Generate())
using (var xa4 = RecursiveAI.OneCrypto.Primitives.X448PrivateKey.Generate())
using (var xb4 = RecursiveAI.OneCrypto.Primitives.X448PrivateKey.Generate())
{
    byte[] sig = new byte[64], sig4 = new byte[114], s1 = new byte[32], s2 = new byte[32], t1 = new byte[56], t2 = new byte[56];
    bool ok = ed.TrySign("smoke"u8, sig, out _) && ed.PublicKey.Verify("smoke"u8, sig) && !ed.PublicKey.Verify("smokf"u8, sig)
        && ed4.TrySign("smoke"u8, [], sig4, out _) && ed4.PublicKey.Verify("smoke"u8, [], sig4)
        && xa.TryDeriveSharedSecret(xb.PublicKey, s1) && xb.TryDeriveSharedSecret(xa.PublicKey, s2) && s1.AsSpan().SequenceEqual(s2)
        && xa4.TryDeriveSharedSecret(xb4.PublicKey, t1) && xb4.TryDeriveSharedSecret(xa4.PublicKey, t2) && t1.AsSpan().SequenceEqual(t2);
    if (!ok)
    {
        Console.Error.WriteLine("curve primitives failed");
        return 1;
    }
}

// Finite-field Diffie-Hellman: agree both ways in the 2048-bit group.
using (var da = RecursiveAI.OneCrypto.Primitives.FiniteFieldDiffieHellman.Generate(RecursiveAI.OneCrypto.Primitives.FiniteFieldDhGroup.Modp2048))
using (var db = RecursiveAI.OneCrypto.Primitives.FiniteFieldDiffieHellman.Generate(RecursiveAI.OneCrypto.Primitives.FiniteFieldDhGroup.Modp2048))
{
    byte[] k1 = new byte[256], k2 = new byte[256];
    da.DeriveSharedSecret(db.ExportPublicKey(), k1);
    db.DeriveSharedSecret(da.ExportPublicKey(), k2);
    if (!k1.AsSpan().SequenceEqual(k2))
    {
        Console.Error.WriteLine("finite-field Diffie-Hellman failed");
        return 1;
    }
}

// SLH-DSA (FIPS 205): the SHAKE and the SHA2 instantiation of the fast 128-bit set, key generation, signing, verification and a rejection.
foreach (var variant in new[] { RecursiveAI.OneCrypto.Primitives.SlhDsaVariant.Shake128f, RecursiveAI.OneCrypto.Primitives.SlhDsaVariant.Sha2128f })
{
    using var slh = RecursiveAI.OneCrypto.Primitives.SlhDsaPrivateKey.Generate(variant);
    byte[] slhSig = new byte[RecursiveAI.OneCrypto.Primitives.SlhDsaScheme.GetSignatureSize(variant)];
    if (!slh.TrySign("smoke"u8, slhSig, out _, "ctx"u8) || !slh.PublicKey.Verify("smoke"u8, slhSig, "ctx"u8) || slh.PublicKey.Verify("smokf"u8, slhSig, "ctx"u8))
    {
        Console.Error.WriteLine("SLH-DSA failed");
        return 1;
    }
}

// ML-DSA (FIPS 204), the library's own implementation: generate, sign (hedged, deterministic, pre-hashed, from mu) and verify for each parameter set.
foreach (var mlSet in new[] { RecursiveAI.OneCrypto.Primitives.MlDsaParameterSet.MlDsa44, RecursiveAI.OneCrypto.Primitives.MlDsaParameterSet.MlDsa65, RecursiveAI.OneCrypto.Primitives.MlDsaParameterSet.MlDsa87 })
{
    using var mlKey = RecursiveAI.OneCrypto.Primitives.MlDsaPrivateKey.Generate(mlSet);
    byte[] mlSig = new byte[RecursiveAI.OneCrypto.Primitives.MlDsaScheme.GetSignatureSize(mlSet)], mlMu = new byte[64];
    mlKey.PublicKey.ComputeMu("smoke"u8, "ctx"u8, mlMu);
    bool mlOk = mlKey.TrySign("smoke"u8, "ctx"u8, mlSig, out _) && mlKey.PublicKey.Verify("smoke"u8, "ctx"u8, mlSig) && !mlKey.PublicKey.Verify("smokf"u8, "ctx"u8, mlSig)
        && mlKey.TrySignPreHash(RecursiveAI.OneCrypto.Primitives.MlDsaPreHash.Sha256, "smoke"u8, [], RecursiveAI.OneCrypto.Primitives.MlDsaScheme.DeterministicRandomness, mlSig, out _)
        && mlKey.PublicKey.VerifyPreHash(RecursiveAI.OneCrypto.Primitives.MlDsaPreHash.Sha256, "smoke"u8, [], mlSig)
        && mlKey.TrySignMu(mlMu, RecursiveAI.OneCrypto.Primitives.MlDsaScheme.DeterministicRandomness, mlSig, out _) && mlKey.PublicKey.VerifyMu(mlMu, mlSig);
    if (!mlOk)
    {
        Console.Error.WriteLine("ML-DSA failed");
        return 1;
    }
}

// Camellia (RFC 3713 Appendix A) and the decrypt-only legacy ciphers (RFC 2144 B.1 for CAST5, the published Twofish known answer).
using (var cam = new RecursiveAI.OneCrypto.Primitives.Camellia(Convert.FromHexString("0123456789abcdeffedcba9876543210")))
using (var cast = new RecursiveAI.OneCrypto.Primitives.Cast5(Convert.FromHexString("0123456712345678234567893456789A")))
using (var two = new RecursiveAI.OneCrypto.Primitives.Twofish(new byte[16]))
{
    byte[] camPlain = Convert.FromHexString("0123456789abcdeffedcba9876543210");
    byte[] camOut = new byte[16], castOut = new byte[8], twoOut = new byte[16];
    cam.EncryptEcb(camPlain, camOut);
    cast.DecryptEcb(Convert.FromHexString("238B4FE5847E44B2"), castOut);
    two.DecryptEcb(Convert.FromHexString("9F589F5CF6122C32B6BFEC2F2AE8C35A"), twoOut);
    if (Convert.ToHexString(camOut) != "67673138549669730857065648EABE43" || Convert.ToHexString(castOut) != "0123456789ABCDEF" || twoOut.AsSpan().ContainsAnyExcept((byte)0))
    {
        Console.Error.WriteLine("block ciphers gave a wrong result");
        return 1;
    }
}

// The asynchronous ASN.1 reader walks the same tokens as the synchronous one, and streaming decompression runs through its async twin.
var syncReader = new Asn1StreamReader(new MemoryStream(cms));
var asyncReader = new Asn1StreamReader(new MemoryStream(cms));
int tokens = 0;
while (syncReader.TryReadToken(out Asn1Token t1))
{
    (bool more, Asn1Token t2) = await asyncReader.TryReadTokenAsync();
    if (!more || t1.Kind != t2.Kind || t1.Offset != t2.Offset || t1.Length != t2.Length)
    {
        Console.Error.WriteLine("the async reader diverged from the sync reader");
        return 1;
    }

    tokens++;
}

var inflated = new MemoryStream();
await CompressedData.DecompressStreamAsync(new MemoryStream(CompressedData.Create(cms).Encoded.ToArray()), inflated);
if (tokens < 10 || !inflated.ToArray().AsSpan().SequenceEqual(cms) || PreparedSignedData.TryDecode(cms, out _, out _)
    || RecursiveAI.OneCrypto.Policy.CryptoPolicy.Strict.CheckContentCipher("AES-256-CBC", RecursiveAI.OneCrypto.Policy.CryptoUse.Decrypt).IsAllowed)
{
    Console.Error.WriteLine("async streaming or the policy gave a wrong result");
    return 1;
}

if (!OneCrypto.Smoke.LoadSmoke.Run(false))
{
    Console.Error.WriteLine("Crypto.Load gave a wrong result");
    return 1;
}

if (!OneCrypto.Smoke.MlKemSmoke.Run())
{
    Console.Error.WriteLine("ML-KEM gave a wrong result");
    return 1;
}

if (!OneCrypto.Smoke.Sntrup761Smoke.Run())
{
    Console.Error.WriteLine("sntrup761 gave a wrong result");
    return 1;
}

if (!OneCrypto.Smoke.PostQuantumSmoke.Run())
{
    Console.Error.WriteLine("post-quantum certificates or CMS gave a wrong result");
    return 1;
}

if (!OneCrypto.Smoke.OpenPgpSmoke.RunPostQuantum(encrypt: false))
{
    Console.Error.WriteLine("the post-quantum OpenPGP round trips failed in the browser runtime");
    return 1;
}

Console.WriteLine("openpgp post-quantum: ML-DSA and SLH-DSA signatures ok (no AES in the browser runtime, so no encryption)");

if (!OneCrypto.Smoke.FallbackSmoke.Run())
{
    Console.Error.WriteLine("platform-gap code failed");
    return 1;
}

if (!OneCrypto.Smoke.ValidationSmoke.Run())
{
    Console.Error.WriteLine("path validation gave the wrong answer");
    return 1;
}

if (!OneCrypto.Smoke.FilesSmoke.Run())
{
    Console.Error.WriteLine("the file formats (minisign, SSHSIG, age, Sigstore) failed in the browser runtime");
    return 1;
}

// The raw ChaCha20 and Poly1305 run in the browser; AES-CTR and UMAC need the platform's AES and say so.
byte[] streamData = new byte[1500];
byte[] polyTag = new byte[16];
using (var chacha = new RecursiveAI.OneCrypto.Primitives.ChaCha20(new byte[32]))
{
    chacha.SetNonce(new byte[8]);
    chacha.Transform(streamData, streamData);
    // The first keystream byte for the zero key and nonce (draft-agl-tls-chacha20poly1305, section 7).
    bool first = streamData[0] == 0x76;
    chacha.SetNonce(new byte[8]);
    chacha.Transform(streamData, streamData);
    RecursiveAI.OneCrypto.Primitives.Poly1305.ComputeTag(new byte[32], streamData, polyTag);
    if (!first || streamData.AsSpan().ContainsAnyExcept((byte)0) || polyTag.AsSpan().ContainsAnyExcept((byte)0))
    {
        Console.Error.WriteLine("ChaCha20 or Poly1305 gave a wrong result");
        return 1;
    }
}

try
{
    new RecursiveAI.OneCrypto.Primitives.AesCtr(new byte[16], new byte[16]).Dispose();
    Console.Error.WriteLine("AES-CTR did not report the missing AES");
    return 1;
}
catch (AlgorithmNotSupportedException)
{
}

try
{
    new RecursiveAI.OneCrypto.Primitives.Umac(new byte[16], 8).Dispose();
    Console.Error.WriteLine("UMAC did not report the missing AES");
    return 1;
}
catch (AlgorithmNotSupportedException)
{
}

Console.WriteLine("OneCrypto WASM smoke: ok");
return 0;
