using System.Diagnostics;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Files;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Primitives;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace OneCrypto.Files.Tests;

/// <summary>SSH signatures made with a security key, the authenticator played by a software key (PROTOCOL.u2f, PROTOCOL.sshsig).</summary>
public class SshSigSecurityKeyTests
{
    private const string Application = "ssh:";

    private static byte[] Wire(params object[] fields)
    {
        using var w = new SshWriter();
        foreach (object field in fields)
        {
            if (field is string text)
            {
                w.WriteString(text);
            }
            else
            {
                w.WriteString((byte[])field);
            }
        }

        return w.ToArray();
    }

    [Theory]
    [InlineData("sk-ssh-ed25519@openssh.com")]
    [InlineData("sk-ecdsa-sha2-nistp256@openssh.com")]
    public void ASecurityKeySignatureVerifies(string type)
    {
        byte[] message = "signed with a security key"u8.ToArray();
        using Ed25519PrivateKey ed = Ed25519PrivateKey.FromSeed(RandomNumberGenerator.GetBytes(32));
        using ECDsa ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        bool edwards = type.StartsWith("sk-ssh", StringComparison.Ordinal);
        ECPoint q = ec.ExportParameters(false).Q;
        byte[] key = edwards
            ? Wire(type, SshPublicKey.FromPublicKeyInfo(PrivateKey.FromEd25519(ed).PublicKey).Ed25519Key.ToArray(), Application)
            : Wire(type, "nistp256", (byte[])[4, .. q.X!, .. q.Y!], Application);

        byte[] signedData = [.. "SSHSIG"u8, .. Wire("file", "", "sha512", SHA512.HashData(message))];
        byte[] counter = [0, 0, 0, 7];
        byte[] authenticated = [.. SHA256.HashData("ssh:"u8), 1, .. counter, .. SHA256.HashData(signedData)];
        byte[] signature;
        if (edwards)
        {
            signature = new byte[64];
            Assert.True(ed.TrySign(authenticated, signature, out _));
        }
        else
        {
            byte[] raw = ec.SignData(authenticated, HashAlgorithmName.SHA256);
            using var rs = new SshWriter();
            rs.WriteMpint(raw.AsSpan(0, 32));
            rs.WriteMpint(raw.AsSpan(32));
            signature = rs.ToArray();
        }

        byte[] signatureBlob = [.. Wire(type, signature), 1, .. counter];
        byte[] blob = [.. "SSHSIG"u8, 0, 0, 0, 1, .. Wire(key, "file", "", "sha512", signatureBlob)];
        SshSignature parsed = SshSignature.ParseBlob(blob);

        Assert.Equal(SshSigStatus.Valid, SshSigVerifier.VerifyCryptography(parsed, message, "file").Status);
        Assert.Equal(SshSigStatus.SignatureInvalid, SshSigVerifier.VerifyCryptography(parsed, message.AsSpan(1), "file").Status);
        AssertKeygenAccepts(parsed.ToString(), message);
    }

    // ssh-keygen -Y check-novalidate, where there is one.
    private static void AssertKeygenAccepts(string armored, byte[] message)
    {
        string directory = Directory.CreateTempSubdirectory("sshsig-sk-").FullName;
        try
        {
            string path = Path.Combine(directory, "message.sig");
            File.WriteAllText(path, armored);
            var start = new ProcessStartInfo("ssh-keygen", ["-Y", "check-novalidate", "-n", "file", "-s", path])
            {
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            Process process;
            try
            {
                process = Process.Start(start)!;
            }
            catch (System.ComponentModel.Win32Exception)
            {
                return;
            }

            using (process)
            {
                process.StandardInput.BaseStream.Write(message);
                process.StandardInput.Close();
                string output = process.StandardOutput.ReadToEnd() + process.StandardError.ReadToEnd();
                process.WaitForExit();
                Assert.True(process.ExitCode == 0, output);
            }
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }
}
