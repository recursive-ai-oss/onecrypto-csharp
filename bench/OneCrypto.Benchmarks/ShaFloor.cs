using System.Diagnostics;
using System.Security.Cryptography;

namespace OneCrypto.Benchmarks;

/// <summary>
/// Measures the platform's cost of one SHA-256 call on the input sizes the hash-based signature chains use, so the per-call
/// overhead of the platform hash can be separated from the cost of the code around it. Run as <c>sha-floor</c>.
/// </summary>
internal static class ShaFloor
{
    public static int Run()
    {
        Console.WriteLine($"{RuntimeInformationSummary()}");
        foreach (int size in new[] { 0, 32, 55, 64, 119 })
        {
            byte[] input = new byte[size];
            byte[] output = new byte[32];
            for (int i = 0; i < 200_000; i++)
            {
                SHA256.HashData(input, output);
            }

            double best = double.MaxValue;
            for (int rep = 0; rep < 5; rep++)
            {
                const int n = 2_000_000;
                long t0 = Stopwatch.GetTimestamp();
                for (int i = 0; i < n; i++)
                {
                    SHA256.HashData(input, output);
                }

                best = Math.Min(best, Stopwatch.GetElapsedTime(t0).TotalNanoseconds / n);
            }

            Console.WriteLine($"SHA256.HashData {size,3} bytes: {best:F1} ns/call (best of 5 x 2M)");
        }

        return 0;
    }

    private static string RuntimeInformationSummary() =>
        $"{System.Runtime.InteropServices.RuntimeInformation.OSDescription} {System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture} {Environment.Version} cores={Environment.ProcessorCount}";
}
