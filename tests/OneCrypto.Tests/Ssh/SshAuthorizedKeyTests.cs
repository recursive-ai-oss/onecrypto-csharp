using OneCrypto.Tests.Support;
using RecursiveAI.OneCrypto.Wire.Ssh;

namespace OneCrypto.Tests.Ssh;

// sshd(8) AUTHORIZED_KEYS FILE FORMAT: \" is a quote inside an option value and does not end the quoted string.
public class SshAuthorizedKeyTests
{
    private const string First = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJfYh1/UdqlpDO0tHQUSR4QehvSYMAHtaUVO1yoSs3A0";
    private const string Second = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f";

    public static TheoryData<string> Options => new()
    {
        "command=\"echo \\\"hi there\\\"\",no-pty",
        "command=\"a \\\" " + First + " \\\"\"",
        "command=\"a\\\\\" " + First + "\"",
        "command=a\\\"",
        "command=\"a\\b\"",
        "from=\"192.0.2.1\",command=\"\\\"\"",
    };

    [Theory]
    [MemberData(nameof(Options))]
    public void EscapedQuoteDoesNotEndAnOption(string options)
    {
        SshPublicKey key = SshPublicKey.ParseAuthorizedKey(options + " " + Second + " me");
        Assert.Equal(SshPublicKey.ParseAuthorizedKey(Second).Fingerprint, key.Fingerprint);
        Assert.Equal(options, key.Options);
        Assert.Equal("me", key.Comment);

        string? keygen = ToolRunner.Find("ssh-keygen");
        if (keygen is not null)
        {
            string dir = Directory.CreateTempSubdirectory("ak").FullName;
            File.WriteAllText(Path.Combine(dir, "line"), options + " " + Second + " me\n");
            (int code, string output) = ToolRunner.Run(keygen, dir, "-lf", "line");
            Assert.True(code == 0, output);
            Assert.Contains(key.Fingerprint, output, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData("command=\"a " + Second)]
    [InlineData("command=\"a\\\" " + Second)]
    [InlineData("command=\"a\\\\\" " + Second)]
    [InlineData("command=a\\\"x y\" " + Second)]
    public void LineSshdDoesNotReadIsRefused(string line)
    {
        Assert.Throws<SshParseException>(() => SshPublicKey.ParseAuthorizedKey(line));
        Assert.False(SshPublicKey.TryParseAuthorizedKey(line, out SshPublicKey? key));
        Assert.Null(key);
    }

    [Fact]
    public void QuoteInACommentIsKept() =>
        Assert.Equal("a \"quote", SshPublicKey.ParseAuthorizedKey(Second + " a \"quote").Comment);
}
