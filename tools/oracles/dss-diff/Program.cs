// dss-diff: makes a small PAdES corpus (or takes the PDFs you name), validates each file with the EU DSS oracle (tools/oracles/eu-dss.sh) and with
// our EN 319 102-1 process, and lists every difference in indication and sub-indication. Exit code: the number of unexplained differences.
//   dotnet run --project tools/oracles/dss-diff -- --work DIR [--dss "tools/oracles/eu-dss.sh --run"] [--pdf file.pdf --anchor root.cer]...
// Without --pdf it generates: B-B, B-LTA, B-LTA with a flipped byte in the signed range, B-LTA validated after the signer certificate expired.
using System.Diagnostics;
using System.Text;
using OnePdf;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.AdES.Tests.Pades;
using RecursiveAI.OneCrypto.AdES.Validation;
using RecursiveAI.OneCrypto.Online;
using RecursiveAI.OneCrypto.Pdf;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Tsp;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.X509;

string work = Arg("--work") ?? Path.Combine(Path.GetTempPath(), "dss-diff");
string dss = Arg("--dss") ?? "tools/oracles/eu-dss.sh --run";
Directory.CreateDirectory(work);

var cases = new List<Case>();
string[] pdfs = [.. Args("--pdf")];
if (pdfs.Length > 0)
{
    string[] anchors = [.. Args("--anchor")];
    foreach (string p in pdfs)
    {
        cases.Add(new Case(Path.GetFileName(p), p, anchors, DateTimeOffset.UtcNow, null));
    }
}
else
{
    cases.AddRange(Generate(work));
}

var differences = new List<string>();
foreach (Case c in cases)
{
    (string ours, string theirs) = (Ours(c), Theirs(c));
    bool same = ours == theirs;
    Console.WriteLine($"{(same ? "same" : "DIFF")}  {c.Name,-28} ours={ours,-40} dss={theirs}");
    if (!same && !Explained(c, ours, theirs))
    {
        differences.Add(c.Name);
    }
}

Console.WriteLine($"{cases.Count} files, {differences.Count} unexplained differences");
return differences.Count;

string? Arg(string name) { int i = Array.IndexOf(args, name); return i >= 0 && i + 1 < args.Length ? args[i + 1] : null; }
IEnumerable<string> Args(string name) { for (int i = 0; i + 1 < args.Length; i++) { if (args[i] == name) { yield return args[i + 1]; } } }

// Differences that were examined and are understood. Each entry says why; an empty list means every difference is a finding.
// - Expired signer, only revocation data issued before the expiry: EN 319 102-1 §5.2.6.4 step 7 and NOTE 8 call the certificate "known not revoked" only when the
//   CA kept publishing status after the expiry, so we say OUT_OF_BOUNDS_NO_POE; DSS 6.5.1 says OUT_OF_BOUNDS_NOT_REVOKED from the same pre-expiry CRL.
static bool Explained(Case c, string ours, string theirs) =>
    ours == "INDETERMINATE/OUT_OF_BOUNDS_NO_POE" && theirs == "INDETERMINATE/OUT_OF_BOUNDS_NOT_REVOKED";

string Ours(Case c)
{
    using PdfDocument doc = PdfDocument.Open(File.ReadAllBytes(c.Pdf));
    var inputs = PadesMapper.ToInputs(doc, c.Material);
    var certs = c.Anchors.Select(a => Certificate.Parse(File.ReadAllBytes(a))).ToList();
    var policy = new ValidationPolicy
    {
        TrustSource = StaticTrustSource.FromCertificates("dss-diff", certs),
        Crypto = CryptoPolicy.Permissive,
        Revocation = RevocationScope.AllCertificates,
    };
    return string.Join(";", inputs.Select(i => SignatureValidator.Validate(i, policy, c.Time, ValidationProcess.LongTerm)).Select(r => Norm(Indications.Name(r.Indication), Indications.Name(r.SubIndication))));
}

string Theirs(Case c)
{
    var cmd = new List<string>(dss.Split(' ')) { "validate", "--in", c.Pdf, "--anchor", string.Join(",", c.Anchors), "--offline", "--time", c.Time.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") };
    if (c.Crl is not null) { cmd.AddRange(["--crl", c.Crl]); }
    cmd.AddRange(["--etsi", Path.ChangeExtension(c.Pdf, ".etsi.xml")]);
    var psi = new ProcessStartInfo(cmd[0]) { RedirectStandardOutput = true, RedirectStandardError = true };
    foreach (string a in cmd.Skip(1)) { psi.ArgumentList.Add(a); }
    using Process p = Process.Start(psi)!;
    string o = p.StandardOutput.ReadToEnd();
    p.StandardError.ReadToEnd();
    p.WaitForExit();
    var results = new List<string>();
    foreach (string line in o.Split('\n'))
    {
        if (line.StartsWith("signature ", StringComparison.Ordinal))
        {
            string ind = Field(line, "indication"), sub = Field(line, "sub");
            results.Add(Norm(ind, sub == "null" ? "" : sub));
        }
    }

    return string.Join(";", results);
}

static string Field(string line, string key)
{
    int i = line.IndexOf(" " + key + "=", StringComparison.Ordinal) + key.Length + 2;
    int j = line.IndexOf(' ', i);
    return line[i..(j < 0 ? line.Length : j)];
}

static string Norm(string indication, string sub) => indication.Replace('_', '-') + (sub.Length == 0 ? "" : "/" + sub);

static IEnumerable<Case> Generate(string work)
{
    CryptoPolicy policy = CryptoPolicy.Permissive;
    using PkiIdentity ca = Pki.CreateCa("DssDiff CA", policy);
    using PkiIdentity signer = Pki.IssueSigner(ca, "signer@example.org", policy);
    using PkiIdentity tsaId = Pki.IssueTimeStamping(ca, "DssDiff TSA", policy);
    var authority = new TimeStampAuthority(new TimeStampAuthorityOptions
    {
        Certificate = tsaId.Certificate,
        Signer = X509Signer.FromKey(tsaId.SigningKey!),
        DefaultPolicy = "1.2.3.4.5",
        ChainCertificates = [ca.Certificate],
        Policy = policy,
    }, new CounterTimeStampSerialSource(1));
    var tsa = new TsaClient(new Fetcher(new LocalTsa(authority), new FetchOptions { Cache = null }), new Uri("https://tsa.example.test/"));
    CertificateRevocationList crl = Pki.Revoke(ca, [], policy: policy);
    var validation = new PadesValidationData
    {
        TrustAnchors = [TrustAnchor.FromCertificate(ca.Certificate)],
        Revocation = new RevocationData { Crls = [crl] },
        ReferenceTime = DateTimeOffset.UtcNow.AddMinutes(2),
        Policy = policy,
    };
    string root = Path.Combine(work, "root.cer");
    File.WriteAllBytes(root, ca.Certificate.Encoded.ToArray());
    string crlFile = Path.Combine(work, "ca.crl");
    File.WriteAllBytes(crlFile, crl.Encoded.ToArray());
    CertificateRevocationList revoked = Pki.Revoke(ca, [signer.Certificate], RevocationReason.KeyCompromise, policy);
    string revokedFile = Path.Combine(work, "ca-revoked.crl");
    File.WriteAllBytes(revokedFile, revoked.Encoded.ToArray());
    var material = new ValidationMaterial { Revocation = new RevocationData { Crls = [crl] } };
    DateTimeOffset now = DateTimeOffset.UtcNow.AddMinutes(5);

    byte[] blank = Pdf("DssDiff");
    string bb = Path.Combine(work, "b-b.pdf");
    using (var o = new MemoryStream())
    {
        using (PdfDocument d = PdfDocument.Open(blank, new PdfOpenOptions { AllowEditing = true }))
        {
            d.SignPades(o, signer.SigningKey!, signer.Certificate, [ca.Certificate]);
        }

        File.WriteAllBytes(bb, o.ToArray());
    }

    string lta = Path.Combine(work, "b-lta.pdf");
    using (var o = new MemoryStream())
    {
        using (PdfDocument d = PdfDocument.Open(blank, new PdfOpenOptions { AllowEditing = true }))
        {
            d.SignLta(o, signer, tsa.GetTimestampAsync, validation, policy);
        }

        File.WriteAllBytes(lta, o.ToArray());
    }

    byte[] tampered = File.ReadAllBytes(lta);
    tampered[tampered.AsSpan().IndexOf("DssDiff"u8)] ^= 1; // inside the signed content stream, so the signature's hash no longer matches
    string bad = Path.Combine(work, "b-lta-tampered.pdf");
    File.WriteAllBytes(bad, tampered);

    yield return new Case("B-B", bb, [root], now, crlFile, material);
    yield return new Case("B-LTA", lta, [root], now, crlFile, material);
    yield return new Case("B-LTA tampered", bad, [root], now, crlFile, material);
    yield return new Case("B-B, signer revoked", bb, [root], now, revokedFile, new ValidationMaterial { Revocation = new RevocationData { Crls = [revoked] } });
    yield return new Case("B-LTA, long after expiry", lta, [root], now.AddYears(30), crlFile, material);
}

static byte[] Pdf(string text)
{
    string stream = $"BT /F1 18 Tf 40 700 Td ({text}) Tj ET";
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

sealed record Case(string Name, string Pdf, string[] Anchors, DateTimeOffset Time, string? Crl, ValidationMaterial? Material = null);

sealed class LocalTsa(TimeStampAuthority authority) : ITransport
{
    public ValueTask<TransportResponse> SendAsync(TransportRequest request, CancellationToken cancellationToken)
    {
        byte[] reply = authority.Handle(request.Body, DateTimeOffset.UtcNow).Encoded.ToArray();
        return ValueTask.FromResult(new TransportResponse(200, [new("Content-Type", "application/timestamp-reply")], new MemoryStream(reply)));
    }
}
