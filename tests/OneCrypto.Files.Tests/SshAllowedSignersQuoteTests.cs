using RecursiveAI.OneCrypto.Wire.Ssh;
using Xunit;

namespace RecursiveAI.OneCrypto.Files.Tests;

// ssh-keygen(1) ALLOWED SIGNERS: in an option value \" is a quote and does not end the value; the principals field has no escape.
public class SshAllowedSignersQuoteTests
{
    private const string First = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJfYh1/UdqlpDO0tHQUSR4QehvSYMAHtaUVO1yoSs3A0";
    private const string Second = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f";

    [Fact]
    public void EscapedQuoteDoesNotEndAValue()
    {
        SshAllowedSignersEntry e = SshAllowedSigners.Parse("p namespaces=\"x\\\" " + First + " \\\"\" " + Second).Entries[0];
        Assert.Equal(SshPublicKey.ParseAuthorizedKey(Second), e.Key);
        Assert.Equal(["x\" " + First + " \""], e.Namespaces!);
    }

    [Theory]
    [InlineData("p namespaces=\"a\\\"b\" ", "p", "a\"b")]
    [InlineData("\"p q\" namespaces=\"a,b\",valid-after=\"20200101\" ", "p q", "a")]
    [InlineData("\"p\\\" namespaces=\"a\" ", "p\\", "a")]
    [InlineData("p\\q namespaces=a ", "p\\q", "a")]
    public void HonestLinesAreRead(string start, string principal, string ns)
    {
        SshAllowedSignersEntry e = SshAllowedSigners.Parse(start + Second).Entries[0];
        Assert.Equal(principal, e.Principals[0]);
        Assert.Equal(ns, e.Namespaces![0]);
        Assert.Equal(SshPublicKey.ParseAuthorizedKey(Second), e.Key);
    }

    [Fact]
    public void AQuoteInTheCommentIsAnOrdinaryCharacter()
    {
        SshAllowedSignersEntry e = SshAllowedSigners.Parse("p namespaces=\"a\" " + Second + " Bob's 5\" laptop").Entries[0];
        Assert.Equal("Bob's 5\" laptop", e.Comment);
        Assert.Equal(SshPublicKey.ParseAuthorizedKey(Second), e.Key);
    }

    [Theory]
    [InlineData("p namespaces=\"n\\\" ")]
    [InlineData("p namespaces=a\\\"b ")]
    [InlineData("p namespaces=\"a\"x ")]
    [InlineData("p namespaces=a\"b\" ")]
    [InlineData("p namespaces=\"a\"b\"c\" ")]
    public void LinesSshKeygenRefusesAreRefused(string start) =>
        Assert.Throws<SshParseException>(() => SshAllowedSigners.Parse(start + Second));
}
