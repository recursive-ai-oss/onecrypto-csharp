using System.Text;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Wire.Xml;

namespace RecursiveAI.OneCrypto.AdES.Tests.Xml;

public class XmlSignatureTests
{
    private static readonly byte[] s_doc = Encoding.UTF8.GetBytes("<doc xmlns=\"urn:t\" Id=\"d\"><data Id=\"data\">hello</data></doc>");

    internal static XmlSignRequest Enveloped(XmlTree? doc = null, string uri = "", IReadOnlyList<XmlTransformSpec>? transforms = null) => new()
    {
        Document = doc ?? XmlTree.Parse(s_doc),
        References = [new XmlReferenceSpec { Uri = uri, Transforms = transforms ?? [XmlTransformSpec.EnvelopedSignature, XmlTransformSpec.Canonicalization(C14nMethod.Exclusive)] }],
    };

    internal static XmlVerifyOptions Options(params PublicKeyInfo[] keys) => new() { ReferenceTime = TestPki.Now, Keys = keys };

    [Theory]
    [InlineData("ec")]
    [InlineData("rsa")]
    [InlineData("ed25519")]
    public void EnvelopedSignatureRoundTrips(string kind)
    {
        using TestIdentity id = TestPki.CreateBare(kind);
        byte[] signed = XmlSigner.Sign(Enveloped(), id.Key, null, TestPki.Now);
        XmlTree tree = XmlTree.Parse(signed);
        IReadOnlyList<XmlSignatureReport> reports = XmlSignatureVerifier.VerifyAll(tree, Options(id.PublicKey));
        XmlSignatureReport r = Assert.Single(reports);
        Assert.True(r.IsValid, string.Join("; ", r.Checks.Where(c => c.Status == XmlCheckStatus.Failed).Select(c => c.Reason)));
        Assert.Same(tree.Document, Assert.Single(r.References).Target);
        Assert.True(r.IsCovered(tree.Root.FirstChild("urn:t", "data")!));
    }

    [Fact]
    public void RsaPssSignatureRoundTrips()
    {
        using TestIdentity id = TestPki.CreateBare("rsa");
        XmlSignRequest req = Enveloped();
        XmlSignRequest pss = new() { Document = req.Document, References = req.References, Spec = SignatureSpec.RsaPss(System.Security.Cryptography.HashAlgorithmName.SHA256) };
        byte[] signed = XmlSigner.Sign(pss, id.Key, null, TestPki.Now);
        Assert.Contains("sha256-rsa-MGF1", Encoding.UTF8.GetString(signed), StringComparison.Ordinal);
        Assert.True(XmlSignatureVerifier.VerifyAll(signed, Options(id.PublicKey)).Single().IsValid);
    }

    [Fact]
    public void ChangedContentFailsTheReferenceDigest()
    {
        using TestIdentity id = TestPki.CreateBare("ec");
        string signed = Encoding.UTF8.GetString(XmlSigner.Sign(Enveloped(), id.Key, null, TestPki.Now));
        XmlSignatureReport r = XmlSignatureVerifier.VerifyAll(Encoding.UTF8.GetBytes(signed.Replace("hello", "HELLO", StringComparison.Ordinal)), Options(id.PublicKey)).Single();
        Assert.False(r.IsValid);
        Assert.Equal(XmlCheckStatus.Failed, r.Find("reference-digest")!.Status);
    }

    [Fact]
    public void AnotherKeyDoesNotVerifyAndKeyinfoIsNotConsultedByDefault()
    {
        using TestIdentity id = TestPki.CreateBare("ec");
        using TestIdentity other = TestPki.CreateBare("ec");
        byte[] signed = XmlSigner.Sign(Enveloped(), id.Key, null, TestPki.Now);
        Assert.False(XmlSignatureVerifier.VerifyAll(signed, Options(other.PublicKey)).Single().IsValid);
        XmlSignatureReport none = XmlSignatureVerifier.VerifyAll(signed, Options()).Single();
        Assert.False(none.IsValid);
        Assert.Contains("no key was supplied", none.Find("signature-value")!.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public void KeyinfoCertificateIsUsedOnlyWhenAsked()
    {
        using var root = new RootHolder();
        using TestIdentity leaf = TestPki.CreateLeaf(root.Cert2, root.Key);
        XmlSignRequest r = new() { Document = XmlTree.Parse(s_doc), References = Enveloped().References, KeyInfoCertificates = [leaf.Certificate] };
        byte[] signed = XmlSigner.Sign(r, leaf.Key, null, TestPki.Now);
        Assert.False(XmlSignatureVerifier.VerifyAll(signed, Options()).Single().IsValid);
        XmlSignatureReport viaKeyInfo = XmlSignatureVerifier.VerifyAll(signed, new XmlVerifyOptions { ReferenceTime = TestPki.Now, UseKeyInfoCertificates = true }).Single();
        Assert.True(viaKeyInfo.IsValid);
        Assert.Equal(leaf.Certificate, viaKeyInfo.SignerCertificate);
        Assert.True(XmlSignatureVerifier.VerifyAll(signed, new XmlVerifyOptions { ReferenceTime = TestPki.Now, Certificates = [leaf.Certificate] }).Single().IsValid);
    }

    [Fact]
    public void EnvelopingSignatureCoversItsObject()
    {
        using TestIdentity id = TestPki.CreateBare("ec");
        XmlSignRequest req = new()
        {
            References = [new XmlReferenceSpec { Uri = "#payload", Transforms = [XmlTransformSpec.Canonicalization(C14nMethod.Exclusive)] }],
            Objects = ["<ds:Object Id=\"payload\"><msg xmlns=\"urn:m\">hi</msg></ds:Object>"],
        };
        byte[] signed = XmlSigner.Sign(req, id.Key, null, TestPki.Now);
        XmlTree tree = XmlTree.Parse(signed);
        XmlSignatureReport r = XmlSignatureVerifier.VerifyAll(tree, Options(id.PublicKey)).Single();
        Assert.True(r.IsValid);
        Assert.Equal("payload", r.References[0].Target!.Id);
    }

    [Fact]
    public void DetachedReferenceGoesThroughTheResolverOnly()
    {
        using TestIdentity id = TestPki.CreateBare("ec");
        byte[] payload = Encoding.UTF8.GetBytes("detached payload");
        XmlSignRequest req = new() { References = [new XmlReferenceSpec { Uri = "payload.bin", DetachedData = payload }] };
        byte[] signed = XmlSigner.Sign(req, id.Key, null, TestPki.Now);
        Assert.False(XmlSignatureVerifier.VerifyAll(signed, Options(id.PublicKey)).Single().IsValid);
        string? asked = null;
        XmlVerifyOptions o = new() { ReferenceTime = TestPki.Now, Keys = [id.PublicKey], Resolver = u => { asked = u; return payload; } };
        Assert.True(XmlSignatureVerifier.VerifyAll(signed, o).Single().IsValid);
        Assert.Equal("payload.bin", asked);
        XmlVerifyOptions wrong = new() { ReferenceTime = TestPki.Now, Keys = [id.PublicKey], Resolver = _ => Encoding.UTF8.GetBytes("other") };
        Assert.False(XmlSignatureVerifier.VerifyAll(signed, wrong).Single().IsValid);
    }

    [Fact]
    public void TwoPhaseStateSerialisesAndCompletesElsewhere()
    {
        using TestIdentity id = TestPki.CreateBare("ec");
        XmlPreparedSignature p = XmlSigner.Prepare(Enveloped(), id.PublicKey, null, TestPki.Now);
        XmlPreparedSignature again = XmlPreparedSignature.Decode(p.Encode());
        byte[] value = again.Signature.SignWith(id.Key);
        byte[] signed = again.Complete(value);
        Assert.True(XmlSignatureVerifier.VerifyAll(signed, Options(id.PublicKey)).Single().IsValid);
        Assert.ThrowsAny<Exception>(() => again.Complete(new byte[64]));
    }

    [Fact]
    public void Sha1DigestIsJudgedByPolicyAtTheReferenceTime()
    {
        using TestIdentity id = TestPki.CreateBare("ec");
        XmlSignRequest req = new()
        {
            Document = XmlTree.Parse(s_doc),
            References = [new XmlReferenceSpec { Uri = "", Digest = System.Security.Cryptography.HashAlgorithmName.SHA1, Transforms = [XmlTransformSpec.EnvelopedSignature, XmlTransformSpec.Canonicalization(C14nMethod.Exclusive)] }],
        };
        byte[] signed = XmlSigner.Sign(req, id.Key, CryptoPolicy.Permissive, TestPki.Now);
        XmlSignatureReport old = XmlSignatureVerifier.VerifyAll(signed, new XmlVerifyOptions { ReferenceTime = new DateTimeOffset(2010, 1, 1, 0, 0, 0, TimeSpan.Zero), Keys = [id.PublicKey] }).Single();
        XmlSignatureReport late = XmlSignatureVerifier.VerifyAll(signed, new XmlVerifyOptions { ReferenceTime = new DateTimeOffset(2032, 1, 1, 0, 0, 0, TimeSpan.Zero), Keys = [id.PublicKey] }).Single();
        Assert.True(old.IsValid);
        Assert.False(late.IsValid);
        Assert.Throws<PolicyViolationException>(() => XmlSigner.Sign(req, id.Key, CryptoPolicy.Strict, TestPki.Now));
    }

    private sealed class RootHolder : IDisposable
    {
        public RootHolder() => (_, Cert2, Key) = TestPki.CreateRoot();

        public System.Security.Cryptography.X509Certificates.X509Certificate2 Cert2 { get; }

        public System.Security.Cryptography.RSA Key { get; }

        public void Dispose()
        {
            Key.Dispose();
            Cert2.Dispose();
        }
    }
}
