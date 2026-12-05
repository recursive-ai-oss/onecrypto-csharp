using System.Text.Json;
using RecursiveAI.OneCrypto.Cli.Fixes;
using RecursiveAI.OneCrypto.Fixing;
using RecursiveAI.OneCrypto.Scanning;

namespace OneCrypto.Fuzz;

/// <summary>
/// The scan result that 'onecrypto fix --from' reads: arbitrary bytes may be refused with the documented errors, nothing else may escape,
/// and every finding that is read names a verb and a location that print back.
/// </summary>
internal static class FixFromTarget
{
    public static void Run(ReadOnlySpan<byte> data)
    {
        List<Finding> findings;
        try
        {
            findings = FixCommand.ReadFindings(data.ToArray());
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or ArgumentException)
        {
            return;
        }

        foreach (Finding f in findings)
        {
            _ = f.Location.ToString();
            _ = FixVerbs.Name(f.Verb);
            int i = f.Command.LastIndexOf("--to ", StringComparison.Ordinal);
            _ = FixTarget.TryParse(i < 0 ? f.Command : f.Command[(i + 5)..], out _);
        }
    }

    public static IEnumerable<byte[]> Seeds()
    {
        yield return """{"findings":[{"id":"f1","asset":"a1","summary":"s","algorithm":"RSA-2048","deadline":"2030","verb":"Reissue","command":"onecrypto fix reissue a.pem --to ml-dsa-65","location":"a.pem"}]}"""u8.ToArray();
        yield return """{"findings":[]}"""u8.ToArray();
        yield return """{"findings":[{"verb":"Rotate","id":"","asset":"","summary":"","algorithm":"","deadline":"","command":"","location":"k.zip!x:3"}]}"""u8.ToArray();
    }
}
