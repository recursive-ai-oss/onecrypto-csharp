using System.Diagnostics;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Primitives;

namespace OneCrypto.Tests.Primitives;

/// <summary>
/// ChaCha20, Poly1305 and AES-CTR compared with OpenSSL, used as a black box (<c>ONECRYPTO_OPENSSL_HOME</c>, see
/// <see cref="OpenSslAesModesInteropTests"/>); the tests skip when it is not set. OpenSSL has no UMAC.
/// </summary>
public class OpenSslStreamInteropTests
{
    private static readonly int[] Lengths = [0, 1, 15, 16, 17, 63, 64, 65, 255, 256, 1024, 4095, 4097, 32768, 100_003];

    private static byte[] OpenSsl(byte[] input, params string[] args)
    {
        string? home = Environment.GetEnvironmentVariable("ONECRYPTO_OPENSSL_HOME");
        if (string.IsNullOrEmpty(home))
        {
            Assert.Skip("ONECRYPTO_OPENSSL_HOME is not set");
        }

        var psi = new ProcessStartInfo(Path.Combine(home, "bin", "openssl")) { RedirectStandardInput = true, RedirectStandardOutput = true };
        string lib = Path.Combine(home, Directory.Exists(Path.Combine(home, "lib64")) ? "lib64" : "lib");
        psi.Environment["LD_LIBRARY_PATH"] = lib;
        psi.Environment["DYLD_LIBRARY_PATH"] = lib;
        foreach (string a in args)
        {
            psi.ArgumentList.Add(a);
        }

        using Process p = Process.Start(psi)!;
        var output = new MemoryStream();
        Task copy = p.StandardOutput.BaseStream.CopyToAsync(output);
        p.StandardInput.BaseStream.Write(input);
        p.StandardInput.Close();
        copy.Wait();
        p.WaitForExit();
        Assert.Equal(0, p.ExitCode);
        return output.ToArray();
    }

    // OpenSSL's 16-byte ChaCha20 IV is the state's words 12 to 15, so it carries either layout: an 8-byte counter and 8-byte
    // nonce, or a 4-byte counter and 12-byte nonce, the counter little-endian.
    [Theory]
    [InlineData(8, 0UL)]
    [InlineData(8, 0xFFFFFFF0UL)]
    [InlineData(12, 0UL)]
    [InlineData(12, 1UL)]
    public void ChaCha20(int nonceSize, ulong counter)
    {
        foreach (int length in Lengths.Where(l => l > 0))
        {
            byte[] key = RandomNumberGenerator.GetBytes(32);
            byte[] iv = RandomNumberGenerator.GetBytes(16);
            BitConverter.TryWriteBytes(iv, counter);
            byte[] nonce = iv[(16 - nonceSize)..];
            if (nonceSize == 12)
            {
                BitConverter.TryWriteBytes(iv, (uint)counter);
                nonce.CopyTo(iv, 4);
            }

            byte[] plain = RandomNumberGenerator.GetBytes(length);
            byte[] expected = OpenSsl(plain, "enc", "-chacha20", "-K", Convert.ToHexString(key), "-iv", Convert.ToHexString(iv));
            using var cipher = new ChaCha20(key);
            cipher.SetNonce(nonce, counter);
            byte[] actual = new byte[length];
            cipher.Transform(plain, actual);
            Assert.Equal(expected, actual);
        }
    }

    [Fact]
    public void Poly1305Tags()
    {
        foreach (int length in Lengths)
        {
            byte[] key = RandomNumberGenerator.GetBytes(32);
            byte[] message = RandomNumberGenerator.GetBytes(length);
            byte[] expected = OpenSsl(message, "mac", "-binary", "-macopt", "hexkey:" + Convert.ToHexString(key), "Poly1305");
            byte[] tag = new byte[16];
            Poly1305.ComputeTag(key, message, tag);
            Assert.Equal(expected, tag);
        }
    }

    [Theory]
    [InlineData(16)]
    [InlineData(24)]
    [InlineData(32)]
    public void AesCtrStreams(int keySize)
    {
        foreach (int length in Lengths.Where(l => l > 0))
        {
            byte[] key = RandomNumberGenerator.GetBytes(keySize);
            byte[] counter = RandomNumberGenerator.GetBytes(16);
            counter.AsSpan(length % 2 == 0 ? 8 : 1, length % 2 == 0 ? 8 : 15).Fill(0xFF); // make the increment carry far
            byte[] plain = RandomNumberGenerator.GetBytes(length);
            byte[] expected = OpenSsl(plain, "enc", $"-aes-{keySize * 8}-ctr", "-K", Convert.ToHexString(key), "-iv", Convert.ToHexString(counter));
            using var ctr = new AesCtr(key, counter);
            byte[] actual = new byte[length];
            ctr.Transform(plain, actual);
            Assert.Equal(expected, actual);
        }
    }
}
