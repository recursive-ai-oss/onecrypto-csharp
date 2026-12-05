using System.Text;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.AdES.Tests;
using RecursiveAI.OneCrypto.AdES.Xades;
using RecursiveAI.OneCrypto.Wire.Xml;

namespace OneCrypto.Smoke;

/// <summary>
/// XML signatures in an app that has to be trimmed and AOT-compiled: a XAdES B-B signature is made, parsed, canonicalised and verified
/// (XML-DSig layer, then XAdES), a signed value changed afterwards is refused, and a DTD is refused with the typed exception.
/// </summary>
internal static class XadesSmoke
{
    public static bool Run()
    {
        XadesKit kit = XadesKit.Shared;
        using TestIdentity id = kit.Signer();
        byte[] doc = Encoding.UTF8.GetBytes("<invoice xmlns=\"urn:example:invoice\"><total currency=\"EUR\">100.00</total></invoice>");
        byte[] signed = XadesSigner.Sign(XadesSignRequest.Enveloped(XmlTree.Parse(doc)), new XadesSignOptions { SigningTime = kit.Now, SignerCertificate = id.Certificate, Chain = kit.Chain }, id.Key);

        XadesReport good = XadesVerifier.VerifyAll(signed, new XadesVerifyOptions { ReferenceTime = kit.Now.AddHours(1), TrustAnchors = [kit.Anchor], Certificates = kit.Chain }).Single();
        if (!good.Signature.IsValid || good.Level != XadesLevel.Basic || good.Properties?.SigningTime != kit.Now)
        {
            return false;
        }

        XmlSignatureReport plain = XmlSignatureVerifier.VerifyAll(signed, new XmlVerifyOptions { ReferenceTime = kit.Now, Keys = [id.Certificate.PublicKey] }).Single();
        if (!plain.IsValid || plain.References.Count != 2)
        {
            return false;
        }

        string text = Encoding.UTF8.GetString(signed).Replace("100.00", "900.00", StringComparison.Ordinal);
        if (XmlSignatureVerifier.VerifyAll(Encoding.UTF8.GetBytes(text), new XmlVerifyOptions { ReferenceTime = kit.Now, Keys = [id.Certificate.PublicKey] }).Single().IsValid)
        {
            return false;
        }

        return !XmlTree.TryParse(Encoding.UTF8.GetBytes("<!DOCTYPE a [<!ENTITY e \"x\">]><a>&e;</a>"), out _);
    }
}
