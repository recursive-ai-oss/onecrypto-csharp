using System.Text;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Online;
using RecursiveAI.OneCrypto.Tsp;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.HappyPath.Tests;

/// <summary>A clock that stands still, so that a happy-path call and the layered call it forwards to see the same instant.</summary>
internal sealed class FixedTime(DateTimeOffset at) : TimeProvider
{
    public override DateTimeOffset GetUtcNow() => at;
}

/// <summary>A transport that hands time-stamp requests to an authority in this process.</summary>
internal sealed class LocalTsaTransport(TimeStampAuthority authority, TimeProvider time) : ITransport
{
    public int Requests { get; private set; }

    public ValueTask<TransportResponse> SendAsync(TransportRequest request, CancellationToken cancellationToken)
    {
        Requests++;
        byte[] reply = authority.Handle(request.Body, time.GetUtcNow()).Encoded.ToArray();
        return ValueTask.FromResult(new TransportResponse(200, [new("Content-Type", "application/timestamp-reply")], new MemoryStream(reply)));
    }
}

internal static class Kit
{
    public static TimeStampAuthority Authority(PkiIdentity ca, PkiIdentity tsa, RecursiveAI.OneCrypto.Policy.CryptoPolicy? policy = null) => new(new TimeStampAuthorityOptions
    {
        Certificate = tsa.Certificate,
        Signer = X509Signer.FromKey(tsa.SigningKey!),
        DefaultPolicy = "1.2.3.4.5",
        ChainCertificates = [ca.Certificate],
        Policy = policy ?? RecursiveAI.OneCrypto.Policy.CryptoPolicy.Standard,
    }, new CounterTimeStampSerialSource(1));

    public static byte[] OnePagePdf(string text = "Hello")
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
}
