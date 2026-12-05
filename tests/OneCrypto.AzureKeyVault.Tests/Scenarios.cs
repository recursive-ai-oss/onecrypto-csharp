using System.Security.Cryptography;
using System.Text;
using OnePdf;
using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.AzureKeyVault;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.OpenPgp;
using RecursiveAI.OneCrypto.Pdf;
using RecursiveAI.OneCrypto.Wire.Cms;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.AzureKeyVault.Tests;

/// <summary>
/// What a vault key does across the library, written once and run twice: against the fake service on every build, and against the sandbox vault when its
/// settings are in the environment. Each scenario checks with the library's own verifier and, where the tool exists on the machine, with a black-box one.
/// </summary>
internal static class Scenarios
{
    public static readonly DateTimeOffset Now = new(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
    private static readonly byte[] Doc = RandomNumberGenerator.GetBytes(40_000);

    public static string Dir(string name) => Kit.Dir(name + "-" + Guid.NewGuid().ToString("N")[..6]);

    public static Certificate SelfSigned(AzureKeyVaultKey key, string commonName, KeyUsages usages, SignatureSpec? spec = null) =>
        CertificateBuilder.CreateSelfSigned(
            new CertificateOptions
            {
                Subject = DistinguishedName.Create(("2.5.4.10", "OneCrypto Tests"), ("2.5.4.3", commonName)),
                NotBefore = Now.AddYears(-1),
                NotAfter = Now.AddYears(10),
                Extensions =
                [
                    Extension.Create(new BasicConstraints(false, null), critical: true),
                    Extension.Create(new KeyUsageExtension(usages), critical: true),
                ],
            },
            X509Signer.FromKey(key, spec));

    public static KeyUsages UsagesOf(AzureKeyVaultKey key) =>
        key is AzureKeyVaultRsaKey ? KeyUsages.DigitalSignature | KeyUsages.KeyEncipherment : KeyUsages.DigitalSignature;

    /// <summary>CMS SignedData signed in the vault: ours verifies it, and openssl cms does when it is there. Returns the certificate.</summary>
    public static Certificate CmsSignedData(AzureKeyVaultKey key, SignatureSpec spec, string label)
    {
        Certificate cert = SelfSigned(key, "vault signer " + label, UsagesOf(key), spec);
        Assert.True(cert.VerifySignature(cert).IsValid, "the self-signature made in the vault verifies");
        foreach (bool detached in new[] { true, false })
        {
            SignedData sd = SignedData.Create(Doc, [new CmsSignerSpec { Certificate = cert, Key = key, SignatureSpec = spec }], new SignedDataOptions { Detached = detached });
            Assert.True((detached ? sd.Verify(Doc) : sd.Verify()).IsValid, $"{label} detached={detached}: ours");

            if (!OpenSslTool.Available)
            {
                continue;
            }

            string dir = Dir($"cms-{label}-{detached}");
            File.WriteAllBytes(Path.Combine(dir, "msg.der"), sd.Encoded.ToArray());
            File.WriteAllBytes(Path.Combine(dir, "content.bin"), Doc);
            string[] args = ["cms", "-verify", "-inform", "DER", "-in", Path.Combine(dir, "msg.der"), "-noverify", "-binary", "-out", Path.Combine(dir, "out.bin")];
            if (detached)
            {
                args = [.. args, "-content", Path.Combine(dir, "content.bin")];
            }

            (int code, string output) = OpenSslTool.Run(args);
            Assert.True(code == 0, $"{label} detached={detached}: openssl cms -verify: {output}");
            Assert.Equal(Doc, File.ReadAllBytes(Path.Combine(dir, "out.bin")));
        }

        return cert;
    }

    /// <summary>EnvelopedData to the vault's RSA key: ours writes it, the vault opens it; openssl writes one, the vault opens that too.</summary>
    public static void CmsEnvelopedData(AzureKeyVaultRsaKey key, KeyTransportScheme scheme, string label)
    {
        Certificate cert = SelfSigned(key, "vault recipient " + label, UsagesOf(key));
        EnvelopedData ed = EnvelopedData.Create(Doc, [CmsRecipient.KeyTransport(cert, scheme)], new CmsEncryptOptions { AllowLegacy = scheme == KeyTransportScheme.Pkcs1V15 });
        using CmsDecryptionKey dk = CmsDecryptionKey.FromKey(key, cert);
        Assert.Equal(Doc, ed.Decrypt(dk));

        if (!OpenSslTool.Available || scheme == KeyTransportScheme.OaepSha256)
        {
            return;
        }

        string dir = Dir($"env-{label}");
        File.WriteAllText(Path.Combine(dir, "cert.pem"), Kit.Pem("CERTIFICATE", cert.Encoded.ToArray()));
        File.WriteAllBytes(Path.Combine(dir, "content.bin"), Doc);
        string[] args = ["cms", "-encrypt", "-aes-256-cbc", "-binary", "-outform", "DER", "-in", Path.Combine(dir, "content.bin"), "-out", Path.Combine(dir, "msg.der")];
        args = scheme == KeyTransportScheme.OaepSha1
            ? [.. args, "-recip", Path.Combine(dir, "cert.pem"), "-keyopt", "rsa_padding_mode:oaep", "-keyopt", "rsa_oaep_md:sha1", "-keyopt", "rsa_mgf1_md:sha1"]
            : [.. args, Path.Combine(dir, "cert.pem")];
        (int code, string output) = OpenSslTool.Run(args);
        Assert.True(code == 0, "openssl cms -encrypt: " + output);
        EnvelopedData fromOpenSsl = EnvelopedData.Parse(File.ReadAllBytes(Path.Combine(dir, "msg.der")));
        Assert.Equal(Doc, fromOpenSsl.Decrypt(dk, new CmsDecryptOptions()));
    }

    /// <summary>A CA whose key is in the vault: it signs its own certificate and a leaf for a local key; the chain verifies here and in openssl verify.</summary>
    public static void Issuance(AzureKeyVaultKey caKey, SignatureSpec spec, string label)
    {
        var ca = CertificateAuthority.CreateRoot(DistinguishedName.Create(("2.5.4.10", "OneCrypto Tests"), ("2.5.4.3", "Vault CA " + label)), X509Signer.FromKey(caKey, spec), Now, TimeSpan.FromDays(3650));
        Assert.True(ca.Certificate.IsSelfSigned);

        using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Certificate leaf = ca.Issue(PublicKeyInfo.FromAsymmetricAlgorithm(leafKey), DistinguishedName.Create(("2.5.4.3", "leaf.example.test")), new CertificateIssueOptions
        {
            Profile = CertificateProfile.TlsServer,
            NotBefore = Now,
            Validity = TimeSpan.FromDays(90),
            SubjectAlternativeNames = [GeneralName.Dns("leaf.example.test")],
        });
        Assert.True(leaf.VerifySignature(ca.Certificate).IsValid, "the leaf's issuer signature, made in the vault");

        if (!OpenSslTool.Available)
        {
            return;
        }

        string dir = Dir($"issue-{label}");
        File.WriteAllText(Path.Combine(dir, "ca.pem"), Kit.Pem("CERTIFICATE", ca.Certificate.Encoded.ToArray()));
        File.WriteAllText(Path.Combine(dir, "leaf.pem"), Kit.Pem("CERTIFICATE", leaf.Encoded.ToArray()));
        (int code, string output) = OpenSslTool.Run("verify", "-attime", Now.AddDays(1).ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture), "-CAfile", Path.Combine(dir, "ca.pem"), Path.Combine(dir, "leaf.pem"));
        Assert.True(code == 0 && output.Contains("OK", StringComparison.Ordinal), "openssl verify: " + output);
    }

    /// <summary>Issuing in two steps: the certificate's to-be-signed bytes are prepared and serialised, the vault signs the digest, the state completes.</summary>
    public static void TwoPhaseIssuance(AzureKeyVaultKey caKey, SignatureSpec spec)
    {
        // The CA certificate is made first (its own signature is the first vault call); the leaf then goes through the two phases.
        var ca = CertificateAuthority.CreateRoot(DistinguishedName.Create(("2.5.4.3", "Vault CA two-phase")), X509Signer.FromKey(caKey, spec), Now, TimeSpan.FromDays(3650));
        using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        PreparedSignature prepared = ca.PrepareIssue(PublicKeyInfo.FromAsymmetricAlgorithm(leafKey), DistinguishedName.Create(("2.5.4.3", "two-phase.example.test")),
            new CertificateIssueOptions { Profile = CertificateProfile.TlsServer, NotBefore = Now, Validity = TimeSpan.FromDays(90), SubjectAlternativeNames = [GeneralName.Dns("two-phase.example.test")] }, spec);
        PreparedSignature again = PreparedSignature.Decode(prepared.Encode());
        byte[] signature = again.SignWith(caKey);
        Certificate leaf = CertificateAuthority.CompleteIssue(again, signature);
        Assert.True(leaf.VerifySignature(ca.Certificate).IsValid);
    }

    /// <summary>A PAdES signature with the vault key in a small PDF; the report must be valid with the key's certificate as the anchor.</summary>
    public static void Pades(AzureKeyVaultKey key, SignatureSpec spec, string label)
    {
        Certificate cert = SelfSigned(key, "vault pades " + label, KeyUsages.DigitalSignature, spec);
        using var doc = PdfDocument.Open(MinimalPdf(), new PdfOpenOptions { AllowEditing = true });
        using var ms = new MemoryStream();
        doc.SignPades(ms, key, cert, null, new PadesSignOptions { ReferenceTime = Now, RsaPss = spec.Kind == SignatureKind.RsaPss });
        byte[] pdf = ms.ToArray();

        using PdfDocument signed = PdfDocument.Open(pdf);
        PadesReport report = signed.VerifyPades(new PadesVerifyOptions { TrustAnchors = [RecursiveAI.OneCrypto.Validation.TrustAnchor.FromCertificate(cert)], ReferenceTime = Now.AddHours(1) });
        PadesSignatureReport sig = report.Signatures.Single(static s => s.Kind == PadesSignatureKind.Signature);
        Assert.True(sig.IsValid, string.Join("; ", sig.Checks.Where(static c => c.Status is CmsCheckStatus.Failed or CmsCheckStatus.Unsupported).Select(static c => c.Rule + ": " + c.Reason)));

        string? pdfsig = ToolRunner.Find("pdfsig");
        if (pdfsig is not null)
        {
            string dir = Dir($"pades-{label}");
            File.WriteAllBytes(Path.Combine(dir, "vault.pdf"), pdf);
            (_, string output) = ToolRunner.Run(pdfsig, dir, "vault.pdf");
            Assert.Contains("Signature is Valid", output, StringComparison.Ordinal);
        }
    }

    /// <summary>An OpenPGP certificate around the vault key, a detached signature made in the vault, verified here and in GnuPG when it is installed.</summary>
    public static PgpCertificate OpenPgpSignature(AzureKeyVaultKey key, string label)
    {
        bool rsa = key is AzureKeyVaultRsaKey;
        PgpKeyUsage usage = PgpKeyUsage.Certify | PgpKeyUsage.Sign | (rsa ? PgpKeyUsage.EncryptCommunications | PgpKeyUsage.EncryptStorage : 0);
        PgpCertificate cert = PgpExternalKeys.CreateCertificate(key.PublicKey, key, ["Vault Key <vault@example.test>"], Now, usage);
        using PgpSecretKey signer = PgpSecretKey.FromExternalKey(cert.Primary, key);
        using var data = new MemoryStream(Doc);
        using var sig = new MemoryStream();
        PgpMessageWriter.SignDetached(data, sig, new PgpWriteOptions { Now = Now, Signers = [signer], Armor = true });

        var ok = PgpMessageReader.VerifyDetached(new MemoryStream(Doc), new MemoryStream(sig.ToArray()), new PgpReadOptions { Now = Now.AddMinutes(1), Certificates = [cert] });
        Assert.Contains(ok.Signatures, static s => s.IsValid);
        var bad = PgpMessageReader.VerifyDetached(new MemoryStream([.. Doc, 0]), new MemoryStream(sig.ToArray()), new PgpReadOptions { Now = Now.AddMinutes(1), Certificates = [cert] });
        Assert.DoesNotContain(bad.Signatures, static s => s.IsValid);

        string? gpg = ToolRunner.Find("gpg");
        if (gpg is not null)
        {
            string dir = Dir($"pgp-{label}");
            string home = Path.Combine(dir, "home");
            Directory.CreateDirectory(home);
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(home, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }

            File.WriteAllBytes(Path.Combine(dir, "data.bin"), Doc);
            File.WriteAllBytes(Path.Combine(dir, "sig.asc"), sig.ToArray());
            File.WriteAllBytes(Path.Combine(dir, "cert.pgp"), cert.ExportPublic(armor: true));
            (int ic, string io) = ToolRunner.Run(gpg, dir, "--homedir", home, "--batch", "--import", "cert.pgp");
            Assert.True(ic == 0, "gpg --import: " + io);
            (int vc, string vo) = ToolRunner.Run(gpg, dir, "--homedir", home, "--batch", "--verify", "sig.asc", "data.bin");
            Assert.True(vc == 0 && vo.Contains("Good signature", StringComparison.Ordinal), "gpg --verify: " + vo);
            _ = ToolRunner.Run("gpgconf", dir, "--homedir", home, "--kill", "all");
        }

        return cert;
    }

    /// <summary>A message encrypted to the vault's RSA key (as OpenPGP does it, PKCS #1 v1.5) is opened by the vault.</summary>
    public static void OpenPgpDecryption(AzureKeyVaultRsaKey key, PgpCertificate cert)
    {
        using PgpSecretKey ext = PgpSecretKey.FromExternalKey(cert.Primary, key);
        using var enc = new MemoryStream();
        PgpMessageWriter.Write(new MemoryStream(Doc), enc, new PgpWriteOptions { Now = Now, Recipients = [cert] });
        using var plain = new MemoryStream();
        PgpReadResult r = PgpMessageReader.Read(new MemoryStream(enc.ToArray()), plain, new PgpReadOptions { Now = Now.AddMinutes(1), Certificates = [cert], ExternalKeys = [ext] });
        Assert.Equal(Doc, plain.ToArray());
        Assert.True(r.WasEncrypted);
    }

    /// <summary>A one-page PDF 1.7 with a line of text.</summary>
    public static byte[] MinimalPdf()
    {
        const string stream = "BT /F1 18 Tf 40 700 Td (Signed with a key in a vault) Tj ET";
        string[] objects =
        [
            "<< /Type /Catalog /Pages 2 0 R >>",
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
            $"<< /Length {stream.Length} >>\nstream\n{stream}\nendstream",
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        ];
        var sb = new StringBuilder("%PDF-1.7\n%\u00e2\u00e3\u00cf\u00d3\n");
        var offsets = new List<int>();
        for (int i = 0; i < objects.Length; i++)
        {
            offsets.Add(sb.Length);
            sb.Append(i + 1).Append(" 0 obj\n").Append(objects[i]).Append("\nendobj\n");
        }

        int xref = sb.Length;
        sb.Append("xref\n0 ").Append(objects.Length + 1).Append("\n0000000000 65535 f \n");
        foreach (int o in offsets)
        {
            sb.Append(o.ToString("D10", System.Globalization.CultureInfo.InvariantCulture)).Append(" 00000 n \n");
        }

        sb.Append("trailer\n<< /Size ").Append(objects.Length + 1).Append(" /Root 1 0 R >>\nstartxref\n").Append(xref).Append("\n%%EOF\n");
        return Encoding.Latin1.GetBytes(sb.ToString());
    }
}
