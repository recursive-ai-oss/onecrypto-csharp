using System.Linq;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.AdES.Cades;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.Tsp;
using RecursiveAI.OneCrypto.X509;

// onecrypto-ades-stream make-pki <dir>
// onecrypto-ades-stream sign <dir> <file> <basic|timestamped|archive>
// onecrypto-ades-stream augment <dir> <file>   (raises the timestamped signature to B-LTA)
// onecrypto-ades-stream verify <dir> <file>
// Throwaway keys only. Reads the file through a FileStream with no buffering of its own; the library hashes it in constant memory.
internal static class Program
{
    private static async Task<int> Main(string[] args)
    {
        if (args.Length < 2)
        {
            Console.Error.WriteLine("usage: make-pki <dir> | sign <dir> <file> <level> | augment <dir> <file> | verify <dir> <file>");
            return 2;
        }

        string dir = args[1];
        DateTimeOffset now = new(2026, 12, 5, 12, 0, 0, TimeSpan.Zero);
        switch (args[0])
        {
            case "make-pki":
            {
                Directory.CreateDirectory(dir);
                var rootKey = RSA.Create(3072);
                CertificateAuthority root = CertificateAuthority.CreateRoot(DistinguishedName.Create((KnownOids.CommonName, "Stream Test Root")), X509Signer.FromRsa(rootKey, HashAlgorithmName.SHA256), now.AddDays(-30), TimeSpan.FromDays(365), new CertificateAuthorityOptions());
                RSA signerKey = RSA.Create(2048);
                Certificate signer = root.Issue(PublicKeyInfo.FromAsymmetricAlgorithm(signerKey), DistinguishedName.Create((KnownOids.CommonName, "Stream Test Signer")), new CertificateIssueOptions { Profile = CertificateProfile.SMime, NotBefore = now.AddDays(-10), Validity = TimeSpan.FromDays(200), SubjectAlternativeNames = [GeneralName.Email("signer@example.test")] });
                RSA tsaKey = RSA.Create(2048);
                Certificate tsa = root.Issue(PublicKeyInfo.FromAsymmetricAlgorithm(tsaKey), DistinguishedName.Create((KnownOids.CommonName, "Stream Test TSA")), new CertificateIssueOptions { Profile = CertificateProfile.TimeStamping, NotBefore = now.AddDays(-10), Validity = TimeSpan.FromDays(200) });
                File.WriteAllBytes(Path.Combine(dir, "root.crl"), root.IssueCrl(new CrlIssueOptions { ThisUpdate = now.AddMinutes(1), NextUpdate = now.AddDays(30), Number = 1 }).Encoded.ToArray());
                File.WriteAllBytes(Path.Combine(dir, "root.cer"), root.Certificate.Encoded.ToArray());
                File.WriteAllBytes(Path.Combine(dir, "signer.cer"), signer.Encoded.ToArray());
                File.WriteAllBytes(Path.Combine(dir, "signer.key"), signerKey.ExportPkcs8PrivateKey());
                File.WriteAllBytes(Path.Combine(dir, "tsa.cer"), tsa.Encoded.ToArray());
                File.WriteAllBytes(Path.Combine(dir, "tsa.key"), tsaKey.ExportPkcs8PrivateKey());
                return 0;
            }

            case "sign":
            {
                Certificate signer = Certificate.Parse(File.ReadAllBytes(Path.Combine(dir, "signer.cer")));
                var key = RSA.Create();
                key.ImportPkcs8PrivateKey(File.ReadAllBytes(Path.Combine(dir, "signer.key")), out _);
                var level = args[3] switch { "basic" => CadesLevel.Basic, "timestamped" => CadesLevel.Timestamped, _ => CadesLevel.Timestamped };
                Certificate tsaCert = Certificate.Parse(File.ReadAllBytes(Path.Combine(dir, "tsa.cer")));
                var tsaKey = RSA.Create();
                tsaKey.ImportPkcs8PrivateKey(File.ReadAllBytes(Path.Combine(dir, "tsa.key")), out _);
                var authority = new TimeStampAuthority(new TimeStampAuthorityOptions { Certificate = tsaCert, Signer = X509Signer.FromRsa(tsaKey, HashAlgorithmName.SHA256), DefaultPolicy = "1.2.3.4.5" }, new CounterTimeStampSerialSource(1));
                await using FileStream input = new(args[2], FileMode.Open, FileAccess.Read, FileShare.Read, 1, useAsync: true);
                SignedData cms = await CadesSigner.SignDetachedAsync(input, new CmsSignerSpec { Certificate = signer, Key = PrivateKey.FromRsa(key, ownsKey: true) }, new CadesSignOptions
                {
                    Level = level,
                    SigningTime = now,
                    Timestamp = (request, ct) => ValueTask.FromResult(authority.Handle(request.Encoded, now).Encoded.ToArray()),
                });
                File.WriteAllBytes(Path.Combine(dir, "sig.p7s"), cms.Encoded.ToArray());
                Console.WriteLine($"signed, level {CadesReader.LevelOf(cms, cms.Signers[0])}");
                return 0;
            }

            case "augment":
            {
                // Raises the signature written by `sign ... timestamped` to B-LTA: the content is read once more, for the archive time-stamp.
                Certificate root = Certificate.Parse(File.ReadAllBytes(Path.Combine(dir, "root.cer")));
                Certificate tsaCert = Certificate.Parse(File.ReadAllBytes(Path.Combine(dir, "tsa.cer")));
                var tsaKey = RSA.Create();
                tsaKey.ImportPkcs8PrivateKey(File.ReadAllBytes(Path.Combine(dir, "tsa.key")), out _);
                var authority = new TimeStampAuthority(new TimeStampAuthorityOptions { Certificate = tsaCert, Signer = X509Signer.FromRsa(tsaKey, HashAlgorithmName.SHA256), DefaultPolicy = "1.2.3.4.5" }, new CounterTimeStampSerialSource(1));
                DateTimeOffset at = now.AddMinutes(3);
                var crl = CertificateRevocationList.Parse(File.ReadAllBytes(Path.Combine(dir, "root.crl")));
                await using FileStream input = new(args[2], FileMode.Open, FileAccess.Read, FileShare.Read, 1, useAsync: true);
                SignedData cms = await CadesAugmenter.AugmentDetachedAsync(SignedData.Parse(File.ReadAllBytes(Path.Combine(dir, "sig.p7s"))), input, new CadesAugmentOptions
                {
                    Level = CadesLevel.LongTermArchive,
                    Timestamp = (request, ct) => ValueTask.FromResult(authority.Handle(request.Encoded, at).Encoded.ToArray()),
                    ValidationData = new CadesValidationData { TrustAnchors = [TrustAnchor.FromCertificate(root)], Revocation = new RevocationData { Crls = [crl] }, ReferenceTime = at },
                });
                File.WriteAllBytes(Path.Combine(dir, "sig.p7s"), cms.Encoded.ToArray());
                Console.WriteLine($"augmented, level {CadesReader.LevelOf(cms, cms.Signers[0])}");
                return 0;
            }

            case "verify":
            {
                Certificate root = Certificate.Parse(File.ReadAllBytes(Path.Combine(dir, "root.cer")));
                await using FileStream input = new(args[2], FileMode.Open, FileAccess.Read, FileShare.Read, 1, useAsync: true);
                CadesReport report = await CadesVerifier.VerifyDetachedAsync(File.ReadAllBytes(Path.Combine(dir, "sig.p7s")), input, new CadesVerifyOptions
                {
                    TrustAnchors = [TrustAnchor.FromCertificate(root)],
                    ReferenceTime = now.AddDays(1),
                    RequireRevocation = false,
                });
                Console.WriteLine($"verdict {report.Verdict}, level {report.Signers[0].Level}, checks failed: {report.Signers[0].Checks.Count(static c => c.Status == RecursiveAI.OneCrypto.CmsCheckStatus.Failed)}");
                return report.Verdict == CadesVerdict.Invalid ? 1 : 0;
            }

            default:
                return 2;
        }
    }
}
