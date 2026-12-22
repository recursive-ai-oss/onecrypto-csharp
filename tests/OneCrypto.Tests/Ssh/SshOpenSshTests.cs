using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Wire.Ssh;
using static OneCrypto.Tests.Ssh.SshFixtures;

namespace OneCrypto.Tests.Ssh;

/// <summary>
/// A live OpenSSH server and client accept the certificates and honour the revocation list. <c>ONECRYPTO_OPENSSH</c> names an installation
/// prefix (with <c>sbin/sshd</c> and <c>bin/ssh</c>); the server runs unprivileged on a loopback port, and nothing under <c>~/.ssh</c> is read.
/// </summary>
public class SshOpenSshTests
{
    [Fact]
    public void SshdAcceptsOurUserCertificateAndSshOurHostCertificate()
    {
        string? prefix = Environment.GetEnvironmentVariable("ONECRYPTO_OPENSSH");
        Assert.SkipWhen(prefix is null || Keygen is null, "ONECRYPTO_OPENSSH is not set");
        string dir = ToolRunner.TempDir("sshd");
        Run(dir, "-q", "-t", "ed25519", "-N", "", "-f", "hostkey");
        Run(dir, "-q", "-t", "ecdsa", "-N", "", "-f", "user");
        (ISigningKey userCa, SshPublicKey userCaPublic) = Signer("rsa");
        (ISigningKey hostCa, SshPublicKey hostCaPublic) = Signer("p384");
        using ISigningKey first = userCa, second = hostCa;
        string me = Environment.UserName;

        var user = new SshCertificateBuilder(SshPublicKey.ParseAuthorizedKey(File.ReadAllText(Path.Combine(dir, "user.pub"))), SshCertificateType.User)
        {
            Serial = 9,
            KeyId = "test user",
            ValidAfter = DateTimeOffset.UtcNow.AddMinutes(-5),
            ValidBefore = DateTimeOffset.UtcNow.AddMinutes(5),
        };
        user.Principals.Add(me);
        user.CriticalOptions.Add(SshCertificateOption.ForceCommand("echo forced-by-certificate"));
        user.CriticalOptions.Add(SshCertificateOption.SourceAddress("127.0.0.0/8"));
        SshCertificate userCert = user.Sign(userCa);
        Write(dir, "user-cert.pub", userCert.ToLine() + "\n");

        var host = new SshCertificateBuilder(SshPublicKey.ParseAuthorizedKey(File.ReadAllText(Path.Combine(dir, "hostkey.pub"))), SshCertificateType.Host) { NeverExpires = true };
        host.Principals.Add("cert-host");
        Write(dir, "hostkey-cert.pub", host.Sign(hostCa).ToLine() + "\n");

        Write(dir, "user_ca.pub", userCaPublic.ToAuthorizedKey() + "\n");
        Write(dir, "known_hosts", "@cert-authority cert-host " + hostCaPublic.ToAuthorizedKey() + "\n");
        File.WriteAllBytes(Path.Combine(dir, "revoked"), new SshKrlBuilder().Build().Encoded.ToArray());

        int port;
        using (var listener = new TcpListener(IPAddress.Loopback, 0))
        {
            listener.Start();
            port = ((IPEndPoint)listener.LocalEndpoint).Port;
        }

        Write(dir, "sshd_config", $"""
            Port {port}
            ListenAddress 127.0.0.1
            HostKey {dir}/hostkey
            HostCertificate {dir}/hostkey-cert.pub
            TrustedUserCAKeys {dir}/user_ca.pub
            RevokedKeys {dir}/revoked
            AuthorizedKeysFile none
            PidFile {dir}/sshd.pid
            UsePAM no
            StrictModes no
            """ + "\n");

        var start = new ProcessStartInfo(Path.Combine(prefix!, "sbin/sshd")) { RedirectStandardError = true };
        foreach (string a in new[] { "-D", "-e", "-f", dir + "/sshd_config" })
        {
            start.ArgumentList.Add(a);
        }

        using Process sshd = Process.Start(start)!;
        Task<string> log = sshd.StandardError.ReadToEndAsync();
        try
        {
            (int Code, string Output) Connect() => ToolRunner.Run(
                Path.Combine(prefix!, "bin/ssh"), dir, "-F", "none", "-p", port.ToString(), "-i", dir + "/user", "-o", "CertificateFile=" + dir + "/user-cert.pub",
                "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "UserKnownHostsFile=" + dir + "/known_hosts", "-o", "GlobalKnownHostsFile=/dev/null",
                "-o", "HostKeyAlias=cert-host", "-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes", "-o", "HostKeyAlgorithms=ssh-ed25519-cert-v01@openssh.com",
                me + "@127.0.0.1", "true");

            (int code, string output) = Connect();
            for (int i = 0; i < 50 && output.Contains("Connection refused", StringComparison.Ordinal); i++)
            {
                Thread.Sleep(100);
                (code, output) = Connect();
            }

            Assert.True(code == 0, output);
            Assert.Contains("forced-by-certificate", output);

            File.WriteAllBytes(Path.Combine(dir, "revoked"), new SshKrlBuilder().RevokeCertificate(userCert).Build().Encoded.ToArray());
            (code, output) = Connect();
            Assert.True(code != 0, output);
            Assert.Contains("Permission denied", output);
        }
        finally
        {
            sshd.Kill(entireProcessTree: true);
            sshd.WaitForExit();
            _ = log.Result;
        }
    }
}
