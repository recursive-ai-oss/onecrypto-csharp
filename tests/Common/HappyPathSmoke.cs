using System.Text;
using OnePdf;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.OpenPgp;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Online;
using RecursiveAI.OneCrypto.Pdf;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Tsp;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.Smoke;

/// <summary>
/// The happy-path entry points in an app that has to be trimmed and AOT-compiled: each of Pki, Cms, Tsa, Pgp and the PDF extensions is called once
/// under the default policy, and the PDF and OpenPGP calls once more under CNSA 2.0 where it applies.
/// </summary>
internal static class HappyPathSmoke
{
    // No revocation data is supplied here, so the best outcome of a good signature is RevocationUnknown.
    private static bool Sound(VerificationOutcome o) => o is VerificationOutcome.Valid or VerificationOutcome.RevocationUnknown;

    public static async Task<bool> Run()
    {
        byte[] data = "happy path\n"u8.ToArray();
        DateTimeOffset now = DateTimeOffset.UtcNow;
        TimeProvider time = new Clock(now);

        // Pki and Cms under the default policy (hybrid composite keys) and under CNSA 2.0.
        foreach (CryptoPolicy policy in new[] { CryptoPolicy.Standard, CryptoPolicy.Cnsa2 })
        {
            using PkiIdentity ca = Pki.CreateCa("Smoke CA", policy, time);
            using PkiIdentity signer = Pki.IssueSigner(ca, "signer@example.org", policy, time);
            using PkiIdentity recipient = Pki.IssueEncryption(ca, "recipient@example.org", policy, time);
            using PkiIdentity server = Pki.IssueTlsServer(ca, ["localhost", "127.0.0.1"], policy, time);
            if (Pki.Validate(server.Certificate, [ca.Certificate], policy: policy, time: time).Verdict != ValidationVerdict.Valid)
            {
                return false;
            }

            byte[] detached = Cms.SignDetached(data, signer, policy, time);
            if (!Sound(Cms.VerifyDetached(detached, data, [ca.Certificate], policy: policy, time: time).Outcome)
                || Sound(Cms.VerifyDetached(detached, "other"u8, [ca.Certificate], policy: policy, time: time).Outcome))
            {
                return false;
            }

            byte[] attached = Cms.Sign(data, signer, policy, time);
            if (!Sound(Cms.Verify(attached, [ca.Certificate], policy: policy, time: time).Outcome))
            {
                return false;
            }

            byte[] enveloped = Cms.Encrypt(data, recipient.Certificate, policy);
            if (!Cms.Decrypt(enveloped, recipient, policy, time).AsSpan().SequenceEqual(data))
            {
                return false;
            }

            byte[] pfx = signer.ToPkcs12("smoke");
            using PkiIdentity reopened = PkiIdentity.FromPkcs12(pfx, "smoke");
            if (!reopened.Certificate.Equals(signer.Certificate))
            {
                return false;
            }

            CertificateSigningRequest csr = Pki.CreateCsr("web.example.org", ["web.example.org"], out PrivateKeyInfo key, policy, time);
            key.Dispose();
            if (Pki.Issue(ca, csr, PkiCertificateKind.TlsServer, policy, time).Subject.ToString().Length == 0
                || Pki.Revoke(ca, [server.Certificate], RevocationReason.Superseded, policy, time).Entries.Count() != 1)
            {
                return false;
            }
        }

        // Tsa and the PDF calls, against an authority in this process.
        CryptoPolicy classical = CryptoPolicy.Permissive;
        using PkiIdentity root = Pki.CreateCa("Smoke CA", classical, time);
        using PkiIdentity pdfSigner = Pki.IssueSigner(root, "signer@example.org", classical, time);
        using PkiIdentity tsaIdentity = Pki.IssueTimeStamping(root, "Smoke TSA", classical, time);
        var authority = new TimeStampAuthority(new TimeStampAuthorityOptions
        {
            Certificate = tsaIdentity.Certificate,
            Signer = X509Signer.FromKey(tsaIdentity.SigningKey!),
            DefaultPolicy = "1.2.3.4.5",
            ChainCertificates = [root.Certificate],
            Policy = classical,
        }, new CounterTimeStampSerialSource(1));
        var fetcher = new Fetcher(new LocalAuthority(authority), new FetchOptions { Cache = null });
        TimestampResult stamp = await Tsa.StampAsync(data, new Uri("https://tsa.example.test/"), [root.Certificate], fetcher, classical, time);
        if (!stamp.IsGranted || !Sound(Tsa.Verify(stamp.Token, data, [root.Certificate], classical).Outcome) || Sound(Tsa.Verify(stamp.Token, "other"u8, [root.Certificate], classical).Outcome))
        {
            return false;
        }

        var validation = new PadesValidationData
        {
            TrustAnchors = [TrustAnchor.FromCertificate(root.Certificate)],
            Revocation = new RevocationData { Crls = [Pki.Revoke(root, [], policy: classical, time: time)] },
            ReferenceTime = now.AddMinutes(2),
            Policy = classical,
        };
        using var output = new MemoryStream();
        using (PdfDocument doc = PdfDocument.Open(OnePagePdf(), new PdfOpenOptions { AllowEditing = true }))
        {
            doc.SignLta(output, pdfSigner, new TsaClient(fetcher, new Uri("https://tsa.example.test/")).GetTimestampAsync, validation, classical, time);
        }

        using PdfDocument signed = PdfDocument.Open(output.ToArray());
        if (signed.Validate([root.Certificate], classical, new Clock(now.AddMinutes(2))).Outcome is not (VerificationOutcome.Valid or VerificationOutcome.RevocationUnknown))
        {
            return false;
        }

        // Pgp: keys by policy, encrypt, sign, verify.
        foreach (CryptoPolicy policy in new[] { CryptoPolicy.Standard, CryptoPolicy.Cnsa2 })
        {
            PgpCertificate key = Pgp.GenerateKey("Smoke <smoke@example.org>", policy, time: time);
            byte[] message = Pgp.Encrypt(data, key, policy: policy, time: time);
            byte[] signature = Pgp.SignDetached(data, key, policy: policy, time: time);
            if (!Pgp.Decrypt(message, key, policy: policy, time: time).Content.AsSpan().SequenceEqual(data)
                || !Pgp.VerifyDetached(data, signature, [key.ToPublicCertificate()], policy, time).HasValidSignature
                || !Pgp.Verify(Pgp.Sign(data, key, policy: policy, time: time), [key.ToPublicCertificate()], policy, time).HasValidSignature)
            {
                return false;
            }
        }

        byte[] sealedWithPassword = Pgp.EncryptWithPassword(data, "smoke", time: time);
        return Pgp.DecryptWithPassword(sealedWithPassword, "smoke", time: time).Content.AsSpan().SequenceEqual(data);
    }

    private static byte[] OnePagePdf()
    {
        const string stream = "BT /F1 18 Tf 40 700 Td (Hello) Tj ET";
        string[] objects =
        [
            "<< /Type /Catalog /Pages 2 0 R >>",
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
            $"<< /Length {stream.Length} >>\nstream\n{stream}\nendstream",
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        ];
        var sb = new StringBuilder("%PDF-1.7\n");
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

    private sealed class Clock(DateTimeOffset at) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => at;
    }

    private sealed class LocalAuthority(TimeStampAuthority authority) : ITransport
    {
        public ValueTask<TransportResponse> SendAsync(TransportRequest request, CancellationToken cancellationToken)
        {
            byte[] reply = authority.Handle(request.Body, DateTimeOffset.UtcNow).Encoded.ToArray();
            return ValueTask.FromResult(new TransportResponse(200, [new("Content-Type", "application/timestamp-reply")], new MemoryStream(reply)));
        }
    }
}
