using System.Buffers.Binary;
using System.Linq;
using System.Text;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.AdES.Tests;
using RecursiveAI.OneCrypto.AdES.Xades;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.Wire.Xml;

namespace OneCrypto.Fuzz;

/// <summary>
/// The XML parser, the XML-DSig verifier and the XAdES verifier. The input is <c>reference time (8 octets, Unix seconds) | anchor length (2) | anchor
/// certificate | XML</c>. Only a typed result may come out: a document the parser refuses raises <c>XmlSignatureParseException</c> and nothing else, a
/// signature report always has a check list, and a signature that reports valid must have every reference resolved and its digest matching.
/// </summary>
internal static class XadesTarget
{
    public static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 10)
        {
            return;
        }

        long seconds = BinaryPrimitives.ReadInt64BigEndian(data);
        int anchorLength = Math.Min((data[8] << 8) | data[9], data.Length - 10);
        byte[] anchor = data.Slice(10, anchorLength).ToArray();
        byte[] xml = data[(10 + anchorLength)..].ToArray();
        DateTimeOffset reference = seconds is > 0 and < 253402300799 ? DateTimeOffset.FromUnixTimeSeconds(seconds) : new DateTimeOffset(2026, 6, 1, 14, 0, 0, TimeSpan.Zero);
        var anchors = new List<TrustAnchor>();
        if (Certificate.TryParse(anchor, out Certificate? root) && root is not null)
        {
            anchors.Add(TrustAnchor.FromCertificate(root));
        }

        var limits = new XmlLimits();
        if (!XmlTree.TryParse(xml, out XmlTree? tree, limits) || tree is null)
        {
            return;
        }

        IReadOnlyList<XmlSignatureReport> plain = XmlSignatureVerifier.VerifyAll(tree, new XmlVerifyOptions { ReferenceTime = reference, UseKeyInfoCertificates = true });
        foreach (XmlSignatureReport r in plain)
        {
            if (r.Checks.Count == 0)
            {
                throw new InvalidOperationException("a report without checks");
            }

            if (r.IsValid && r.References.Any(static x => !x.Resolved || !x.DigestMatches))
            {
                throw new InvalidOperationException("valid with an unchecked reference");
            }
        }

        IReadOnlyList<XadesReport> reports = XadesVerifier.VerifyAll(tree, new XadesVerifyOptions { ReferenceTime = reference, TrustAnchors = anchors });
        if (reports.Count != plain.Count)
        {
            throw new InvalidOperationException("the XAdES verifier does not cover every signature");
        }

        foreach (XadesReport r in reports)
        {
            if (r.IsValid && !r.Signature.IsValid)
            {
                throw new InvalidOperationException("XAdES valid over an invalid signature");
            }
        }
    }

    public static IEnumerable<byte[]> Seeds()
    {
        XadesKit kit = XadesKit.Shared;
        byte[] root = kit.Root.Certificate.Encoded.ToArray();
        byte[] Wrap(byte[] xml)
        {
            byte[] head = new byte[10];
            BinaryPrimitives.WriteInt64BigEndian(head, kit.Now.AddHours(2).ToUnixTimeSeconds());
            head[8] = (byte)(root.Length >> 8);
            head[9] = (byte)root.Length;
            return [.. head, .. root, .. xml];
        }

        byte[] doc = Encoding.UTF8.GetBytes("<invoice xmlns=\"urn:example:invoice\"><total currency=\"EUR\">100.00</total></invoice>");
        foreach (string kind in new[] { "p256", "rsa", "ed25519" })
        {
            using TestIdentity id = kit.Signer(kind);
            var options = new XadesSignOptions { SigningTime = kit.Now, SignerCertificate = id.Certificate, Chain = kit.Chain };
            byte[] bb = XadesSigner.Sign(XadesSignRequest.Enveloped(XmlTree.Parse(doc)), options, id.Key);
            yield return Wrap(bb);
            if (kind != "p256")
            {
                continue;
            }

            var aug = new XadesAugmentOptions
            {
                Timestamp = kit.Tsa(kit.Now.AddMinutes(5)),
                ValidationData = new XadesValidationData { TrustAnchors = [kit.Anchor], Intermediates = kit.Chain, Revocation = kit.Crls(kit.Now.AddMinutes(10)), ReferenceTime = kit.Now.AddHours(2) },
            };
            foreach (XadesLevel level in new[] { XadesLevel.Timestamped, XadesLevel.LongTerm })
            {
                bb = XadesAugmenter.AugmentAsync(bb, level, aug).AsTask().GetAwaiter().GetResult();
                yield return Wrap(bb);
            }

            yield return Wrap(XadesAugmenter.AugmentAsync(bb, XadesLevel.LongTermArchive, aug).AsTask().GetAwaiter().GetResult());
            yield return Wrap(XadesSigner.Sign(XadesSignRequest.Detached("doc.xml", doc, "text/xml"), options, id.Key));
        }
    }
}
