using System.Linq;
using System.Security.Cryptography;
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

    // What parsed lists are asked about: a fixed CA, a key and a certificate that the seeds revoke in every way the format has.
    private static readonly SshPublicKey Ca = Ed25519Key(1);
    private static readonly SshPublicKey Subject = Ed25519Key(2);
    private static readonly SshCertificate Certificate = Issue();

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

                SshRevocation byKey = krl.Check(Subject), byCertificate = krl.Check(Certificate);
                try
                {
                    // A rewritten list revokes what the original did.
                    SshKrl again = SshKrlBuilder.From(krl).Build();
                    if (again.Check(Subject) != byKey || again.Check(Certificate) != byCertificate)
                    {
                        throw new InvalidOperationException("the rewritten list gives another verdict");
                    }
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
        var all = new SshKrlBuilder();
        all.RevokeSerial(Ca, 5).RevokeKeyId(Ca, "kid").AddCertificateExtension(Ca, "x@y", new byte[1]).RevokeKey(Subject).RevokeKeySha1(Ca).RevokeKeySha256(Ca);
        byte[] full = all.Build().Encoded.ToArray();
        yield return [0, .. full];
        using var signed = new SshWriter();
        signed.WriteByte(4);
        signed.WriteString(Ca.Blob.Span);
        signed.WriteString(new byte[64]);
        yield return [0, .. full, .. signed.Written];

        using ECDsa ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        ECParameters q = ec.ExportParameters(false);
        using var web = new SshWriter();
        web.WriteString("sk-ecdsa-sha2-nistp256@openssh.com");
        web.WriteString("nistp256");
        web.WriteString([4, .. q.Q.X!, .. q.Q.Y!]);
        web.WriteString("ssh:");
        using var rs = new SshWriter();
        rs.WriteMpint([1]);
        rs.WriteMpint([1]);
        using var assertion = new SshWriter();
        assertion.WriteString("webauthn-sk-ecdsa-sha2-nistp256@openssh.com");
        assertion.WriteString(rs.Written);
        assertion.WriteByte(1);
        assertion.WriteUInt32(1);
        assertion.WriteString("https://example.test");
        // The challenge is the base64url of the data the target checks, "fuzz".
        assertion.WriteString("{\"type\":\"webauthn.get\",\"challenge\":\"ZnV6eg\",\"origin\":\"https://example.test\"}");
        assertion.WriteString(ReadOnlySpan<byte>.Empty);
        yield return [1, 0, (byte)web.Written.Length, .. web.Written, .. assertion.Written];

        byte[] p = new byte[128], order = new byte[20];
        p[0] = order[0] = 0x80;
        p[127] = order[19] = 1;
        using var dss = new SshWriter();
        dss.WriteString("ssh-dss");
        dss.WriteMpint(p);
        dss.WriteMpint(order);
        dss.WriteMpint([2]);
        dss.WriteMpint([3]);
        using var dsig = new SshWriter();
        dsig.WriteString("ssh-dss");
        dsig.WriteString(new byte[40]);
        yield return [1, (byte)(dss.Written.Length >> 8), (byte)dss.Written.Length, .. dss.Written, .. dsig.Written];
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

    private static SshPublicKey Ed25519Key(byte seed)
    {
        using var w = new SshWriter();
        w.WriteString("ssh-ed25519");
        w.WriteString(Enumerable.Repeat(seed, 32).ToArray());
        return SshPublicKey.Parse(w.Written);
    }

    // Revocation checks do not look at the CA's signature, so it is left empty.
    private static SshCertificate Issue()
    {
        using var w = new SshWriter();
        w.WriteString("ssh-ed25519-cert-v01@openssh.com");
        w.WriteString(new byte[32]);
        w.WriteString(Subject.Ed25519Key.Span);
        w.WriteUInt64(5);
        w.WriteUInt32(1);
        w.WriteString("kid");
        w.WriteString(ReadOnlySpan<byte>.Empty);
        w.WriteUInt64(0);
        w.WriteUInt64(ulong.MaxValue);
        w.WriteString(ReadOnlySpan<byte>.Empty);
        w.WriteString(ReadOnlySpan<byte>.Empty);
        w.WriteString(ReadOnlySpan<byte>.Empty);
        w.WriteString(Ca.Blob.Span);
        w.WriteString(ReadOnlySpan<byte>.Empty);
        return SshCertificate.Parse(w.Written);
    }
}
