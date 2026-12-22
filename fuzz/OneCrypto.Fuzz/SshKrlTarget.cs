using System.Linq;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace OneCrypto.Fuzz;

/// <summary>Revocation lists and public-key signature checks (WebAuthn, FIDO, ssh-dss) on untrusted bytes.</summary>
internal static class SshKrlTarget
{
    private static readonly CryptoPolicy Legacy = CryptoPolicy.Standard with { AllowSshDss = true };

    private static readonly string[] Allowed =
    [
        "ssh-ed25519", "ssh-rsa", "rsa-sha2-256", "rsa-sha2-512", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-dss",
        "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com", "webauthn-sk-ecdsa-sha2-nistp256@openssh.com",
    ];

    public static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 1)
        {
            return;
        }

        ReadOnlySpan<byte> rest = data[1..];
        if (data[0] % 2 == 0)
        {
            if (SshKrl.TryParse(rest, out SshKrl? krl) && krl is not null)
            {
                foreach (SshKrlCertificateSection section in krl.CertificateSections)
                {
                    _ = section.KeyIds.Count() + section.Serials.Count;
                }

                try
                {
                    _ = SshKrlBuilder.From(krl).Build();
                }
                catch (OverflowException)
                {
                    // The version number is already the largest.
                }
            }

            return;
        }

        // A key blob (with a 2-byte length) and then a signature over fixed data.
        if (rest.Length < 2)
        {
            return;
        }

        int length = Math.Min((rest[0] << 8) | rest[1], rest.Length - 2);
        if (SshPublicKey.TryParse(rest.Slice(2, length), out SshPublicKey? key) && key is not null)
        {
            _ = key.VerifySignature("fuzz"u8, rest[(2 + length)..], Allowed, Legacy);
        }
    }

    public static IEnumerable<byte[]> Seeds()
    {
        var krl = new SshKrlBuilder { Comment = "seed" };
        krl.RevokeSerial(null, 7).RevokeSerialRange(null, 20, 40).RevokeKeyId(null, "id").AddExtension("x@y", new byte[1]);
        for (ulong i = 100; i < 160; i += 2)
        {
            krl.RevokeSerial(null, i);
        }

        yield return [0, .. krl.Build().Encoded.Span];
        using var sk = new SshWriter();
        sk.WriteString("sk-ssh-ed25519@openssh.com");
        sk.WriteString(new byte[32]);
        sk.WriteString("ssh:");
        using var sig = new SshWriter();
        sig.WriteString("sk-ssh-ed25519@openssh.com");
        sig.WriteString(new byte[64]);
        sig.WriteByte(1);
        sig.WriteUInt32(1);
        yield return [1, 0, (byte)sk.Written.Length, .. sk.Written, .. sig.Written];
    }
}
