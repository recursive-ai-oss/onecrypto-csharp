#:project ../src/OneCrypto.Pdf/OneCrypto.Pdf.csproj
#:project ../src/OneCrypto.Online/OneCrypto.Online.csproj
#:project ../src/OneCrypto.AdES/OneCrypto.AdES.csproj

// Task 6: sign a PDF at PAdES B-LTA (signature, time-stamp, validation data, document time-stamp), validate it, and say whether the signer's certificate is qualified.
// Usage: dotnet run samples/06-pdf-lta.cs -- [--pq | --cnsa2]
// The default keys are classical, because no PDF reader reads post-quantum signatures yet. --pq (hybrid) and --cnsa2 (ML-DSA-87) sign the same way; OnePDF's own
// check does not know those algorithms in the version this library builds on, so it is the one rule that reports failed there, and the exit code allows for it.
// The qualified status comes from the EU Trusted Lists; the sample reads the lists recorded in testdata/tl (run it from the repository root), a real program fetches them
// with TrustedListSet.LoadAsync. The sample's throwaway CA is on no list, so its answer is "not qualified".
// It makes a one-page PDF, a dev CA, a signer and a local time-stamp authority, so it needs no network. With a real signer and authority, pass them to SignLta the same way.
using System.Linq;
using System.Text;
using OnePdf;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.AdES.Qualification;
using RecursiveAI.OneCrypto.AdES.TrustedLists;
using RecursiveAI.OneCrypto.Online;
using RecursiveAI.OneCrypto.Pdf;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Tsp;
using RecursiveAI.OneCrypto.X509;
using RecursiveAI.OneCrypto.Validation;

CryptoPolicy policy = args.Contains("--cnsa2") ? CryptoPolicy.Cnsa2 : args.Contains("--pq") ? CryptoPolicy.Standard : CryptoPolicy.Permissive;

// Demo scaffolding: a PDF, a CA, a signer, a time-stamp authority and a CRL that says nothing is revoked.
using PkiIdentity ca = Pki.CreateCa("Sample CA", policy);
using PkiIdentity signer = Pki.IssueSigner(ca, "signer@example.org", policy);
using PkiIdentity tsaIdentity = Pki.IssueTimeStamping(ca, "Sample Time-Stamp Authority", policy);
var authority = new TimeStampAuthority(new TimeStampAuthorityOptions
{
    Certificate = tsaIdentity.Certificate,
    Signer = X509Signer.FromKey(tsaIdentity.SigningKey!),
    DefaultPolicy = "1.2.3.4.5",
    ChainCertificates = [ca.Certificate],
    Policy = policy,
}, new CounterTimeStampSerialSource(1));
var tsa = new TsaClient(new Fetcher(new LocalTsa(authority), new FetchOptions { Cache = null }), new Uri("https://tsa.example.test/"));
var validation = new PadesValidationData
{
    TrustAnchors = [TrustAnchor.FromCertificate(ca.Certificate)],
    // The CRL has to be issued after the signature time-stamp (older revocation data cannot show the certificate was not revoked then) and before the document
    // time-stamp (which must cover it). Time-stamps and CRL carry whole seconds, so the local authority's clock steps: first stamp now, second stamp two seconds
    // on, and the CRL is dated one second on. Real authorities and responders are separated by real time instead.
    Revocation = new RevocationData { Crls = [Pki.Revoke(ca, [], policy: policy, time: new FutureClock(TimeSpan.FromSeconds(1)))] },
    ReferenceTime = DateTimeOffset.UtcNow.AddMinutes(2),
    Policy = policy,
};
byte[] pdf = OnePagePdf("Agreement, signed.");

// The two lines.
using var output = new MemoryStream();
using (PdfDocument doc = PdfDocument.Open(pdf, new PdfOpenOptions { AllowEditing = true }))
{
    doc.SignLta(output, signer, tsa.GetTimestampAsync, validation, policy);
}

using PdfDocument signed = PdfDocument.Open(output.ToArray());
PadesReport report = signed.Validate([ca.Certificate], policy, new FutureClock(TimeSpan.FromMinutes(2)));

foreach (PadesSignatureReport s in report.Signatures)
{
    Console.WriteLine(s);
}

string[] failedRules = [.. report.Signatures.SelectMany(s => s.Checks).Where(c => c.Status is CmsCheckStatus.Failed or CmsCheckStatus.Unsupported).Select(c => c.Rule)];
Console.WriteLine(report.Summary);

// The qualified status: the signer's certificate against the Trusted Lists, at the time the signature is proven to have existed.
PadesSignatureReport first = report.Signatures[0];
PdfEtsiReport etsi = signed.ValidateEtsi([ca.Certificate], RecordedTrustedLists(), policy, new FutureClock(TimeSpan.FromMinutes(2)));
CertificateQualification qualified = etsi.Qualifications[0]?.Certificate ?? Qualifier.Determine(first.Cms!.Signers[0].Certificate!, RecordedTrustedLists(), first.ProofOfExistence ?? first.ValidationTime);
Console.WriteLine($"Qualified status: {(qualified.IsQualified ? "qualified" : "not qualified")} (e-signature: {qualified.ForESignature}, QSCD: {qualified.IsQscd}).");
if (failedRules.Length > 0)
{
    Console.WriteLine($"rules that failed: {string.Join(", ", failedRules.Distinct())}");
}

bool classical = policy == CryptoPolicy.Permissive;
return classical ? (report.AllValid && report.Signatures.Any(s => s.Level == PadesLevel.LongTermArchive) ? 0 : 1) : (failedRules.All(r => r == "onepdf") ? 0 : 1);

static TrustedListSet RecordedTrustedLists()
{
    string dir = Path.Combine(Directory.GetCurrentDirectory(), "testdata", "tl");
    byte[] lotl = File.ReadAllBytes(Path.Combine(dir, "eu-lotl.xml"));
    // The list of lists is signed with the certificates the Official Journal publishes; the recording names the same ones for itself.
    Certificate[] signers = [.. TrustedListParser.Parse(lotl).Pointers.First(p => p.Location.EndsWith("eu-lotl.xml", StringComparison.Ordinal)).SigningCertificates];
    var members = new Dictionary<string, ReadOnlyMemory<byte>>();
    foreach (OtherTrustedListPointer p in TrustedListParser.Parse(lotl).Pointers)
    {
        string file = Path.Combine(dir, "tl-" + p.Territory.ToLowerInvariant() + ".xml");
        if (File.Exists(file))
        {
            members[p.Location] = File.ReadAllBytes(file);
        }
    }

    return TrustedListSet.Load(lotl, members, new TrustedListOptions { ListOfListsSigners = signers, Verifier = new TrustedListXmlSignatureVerifier(DateTimeOffset.UtcNow) });
}

static byte[] OnePagePdf(string text)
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

sealed class LocalTsa(TimeStampAuthority authority) : ITransport
{
    private int _calls;

    public ValueTask<TransportResponse> SendAsync(TransportRequest request, CancellationToken cancellationToken)
    {
        byte[] reply = authority.Handle(request.Body, DateTimeOffset.UtcNow.AddSeconds(2 * _calls++)).Encoded.ToArray();
        return ValueTask.FromResult(new TransportResponse(200, [new("Content-Type", "application/timestamp-reply")], new MemoryStream(reply)));
    }
}

sealed class FutureClock(TimeSpan ahead) : TimeProvider
{
    public override DateTimeOffset GetUtcNow() => base.GetUtcNow() + ahead;
}
