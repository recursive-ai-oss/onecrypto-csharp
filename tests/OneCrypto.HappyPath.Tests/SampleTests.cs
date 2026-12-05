using System.Diagnostics;
using System.Runtime.CompilerServices;
using RecursiveAI.OneCrypto;

namespace OneCrypto.HappyPath.Tests;

/// <summary>Each sample is a complete program; these tests run the files as a reader would (<c>dotnet run samples/NN-name.cs</c>), offline, and check the exit code and the lines that matter.</summary>
public class SampleTests
{
    private static string Root([CallerFilePath] string here = "") => Path.GetFullPath(Path.Combine(Path.GetDirectoryName(here)!, "..", ".."));

    private static (int Exit, string Output) Run(string sample, params string[] args)
    {
        string dotnet = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet";
        var psi = new ProcessStartInfo(dotnet) { WorkingDirectory = Root(), RedirectStandardOutput = true, RedirectStandardError = true };
        psi.ArgumentList.Add("run");
        psi.ArgumentList.Add(Path.Combine("samples", sample));
        psi.ArgumentList.Add("--");
        foreach (string a in args)
        {
            psi.ArgumentList.Add(a);
        }

        using Process p = Process.Start(psi)!;
        Task<string> err = p.StandardError.ReadToEndAsync();
        string output = p.StandardOutput.ReadToEnd();
        if (!p.WaitForExit(TimeSpan.FromMinutes(6)))
        {
            p.Kill(true);
            throw new TimeoutException(sample);
        }

        return (p.ExitCode, output + err.GetAwaiter().GetResult());
    }

    [Theory]
    [InlineData("01-openpgp-encrypt-file.cs", "identical: True")]
    [InlineData("02-detached-signature.cs", "valid: True")]
    [InlineData("03-cms-sign-with-pfx.cs", "outcome: RevocationUnknown")]
    [InlineData("04-dev-ca.cs", "chain verdict: Valid")]
    [InlineData("05-timestamp.cs", "outcome: RevocationUnknown")]
    [InlineData("06-pdf-lta.cs", "valid")]
    public void TheSampleRunsGreen(string sample, string expected)
    {
        (int exit, string output) = Run(sample);
        Assert.True(exit == 0, output);
        Assert.Contains(expected, output);
    }

    [Theory]
    [InlineData("01-openpgp-encrypt-file.cs", "MlKem1024X448")]
    [InlineData("03-cms-sign-with-pfx.cs", "2.16.840.1.101.3.4.3.19")]
    [InlineData("04-dev-ca.cs", "2.16.840.1.101.3.4.3.19")]
    public void TheSameSampleUnderCnsa2MakesMlDsa87AndMlKem1024(string sample, string expected)
    {
        (int exit, string output) = Run(sample, "--cnsa2");
        Assert.True(exit == 0, output);
        Assert.Contains(expected, output);
    }

    [Fact]
    public void TheLoadSampleReadsAFile()
    {
        string pem = Path.Combine(Path.GetTempPath(), "sample9-" + Guid.NewGuid().ToString("N") + ".pem");
        try
        {
            using PkiIdentity ca = Pki.CreateCa("Sample CA");
            File.WriteAllText(pem, ca.Certificate.ToPem());
            (int exit, string output) = Run("09-load-any-file.cs", pem);
            Assert.True(exit == 0, output);
            Assert.Contains("1 certificates", output);
        }
        finally
        {
            File.Delete(pem);
        }
    }
}
