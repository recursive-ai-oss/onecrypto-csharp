using System.Runtime.CompilerServices;
using RecursiveAI.OneCrypto.AdES.TrustedLists;

namespace OneCrypto.Fuzz;

/// <summary>EU Trusted Lists (TS 119 612): whatever the parser accepts reads out consistently, and nothing but the typed error may escape.</summary>
internal static class TrustedListTarget
{
    public static void Run(ReadOnlySpan<byte> data)
    {
        byte[] xml = data.ToArray();
        bool ok = TrustedListParser.TryParse(xml, out TrustedList? list);
        try
        {
            TrustedList parsed = TrustedListParser.Parse(xml);
            if (!ok)
            {
                throw new InvalidOperationException("Parse accepted what TryParse refused.");
            }

            // Walk everything a consumer would: services, their status history and the anchors derived from them.
            foreach (var (_, service) in parsed.Services)
            {
                _ = service.StateAt(DateTimeOffset.UnixEpoch);
                _ = service.StateAt(DateTimeOffset.UtcNow);
            }
        }
        catch (TrustedListParseException)
        {
            if (ok)
            {
                throw new InvalidOperationException("TryParse accepted what Parse refused.");
            }
        }

        _ = list;
    }

    public static IEnumerable<byte[]> Seeds([CallerFilePath] string here = "")
    {
        string dir = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(here)!, "..", "..", "testdata", "tl"));
        foreach (string name in new[] { "tl-is.xml" })
        {
            string file = Path.Combine(dir, name);
            if (File.Exists(file))
            {
                yield return File.ReadAllBytes(file);
            }
        }

        yield return "<TrustServiceStatusList xmlns=\"http://uri.etsi.org/02231/v2#\"/>"u8.ToArray();
    }
}
