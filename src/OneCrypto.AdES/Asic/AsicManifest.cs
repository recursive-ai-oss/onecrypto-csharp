using System.Security.Cryptography;
using System.Text;
using System.Xml;

namespace RecursiveAI.OneCrypto.AdES.Asic;

/// <summary>One <c>DataObjectReference</c> of an ASiCManifest (EN 319 162-1 §A.4.2).</summary>
/// <param name="Uri">The reference as written (percent-encoded, relative to the container root).</param>
/// <param name="Name">The entry name it resolves to.</param>
/// <param name="DigestMethod">The ds:DigestMethod Algorithm URI.</param>
/// <param name="Digest">The ds:DigestValue.</param>
/// <param name="MimeType">The MimeType attribute, or null.</param>
/// <param name="Rootfile">The Rootfile attribute (EN 319 162-1 §A.4.2): in an ASiCArchiveManifest, true marks the previous ASiCArchiveManifest, which links the chain (§A.7 point 2 b iv). False when absent.</param>
public sealed record AsicDataObjectReference(string Uri, string Name, string DigestMethod, ReadOnlyMemory<byte> Digest, string? MimeType, bool Rootfile = false);

/// <summary>An ASiCManifest (EN 319 162-1 §A.4): the signature or time-stamp file it points to and the data objects with their digests.</summary>
public sealed class AsicManifest
{
    internal const string Namespace = "http://uri.etsi.org/02918/v1.2.1#";
    internal const string DsNamespace = "http://www.w3.org/2000/09/xmldsig#";

    private AsicManifest(string sigReferenceName, string? sigMimeType, IReadOnlyList<AsicDataObjectReference> references)
    {
        SignatureFile = sigReferenceName;
        SignatureMimeType = sigMimeType;
        DataObjects = references;
    }

    /// <summary>The entry the SigReference names (the CAdES object or the time-stamp token).</summary>
    public string SignatureFile { get; }

    /// <summary>The SigReference's MimeType attribute, or null.</summary>
    public string? SignatureMimeType { get; }

    /// <summary>The data objects, in document order.</summary>
    public IReadOnlyList<AsicDataObjectReference> DataObjects { get; }

    /// <summary>
    /// Reads a manifest. The document may not declare a DTD or entities, no external resource is resolved, and its size is limited; anything else
    /// that does not follow the schema is refused.
    /// </summary>
    /// <param name="xml">The manifest octets, as stored.</param>
    /// <param name="manifest">The manifest.</param>
    /// <param name="error">Why not.</param>
    public static bool TryParse(ReadOnlySpan<byte> xml, out AsicManifest? manifest, out string? error)
    {
        manifest = null;
        error = null;
        try
        {
            var settings = new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null,
                MaxCharactersInDocument = 8L << 20,
                MaxCharactersFromEntities = 0,
                IgnoreComments = true,
                IgnoreProcessingInstructions = true,
                IgnoreWhitespace = true,
            };
            using var stream = new MemoryStream(xml.ToArray(), writable: false);
            using XmlReader r = XmlReader.Create(stream, settings);
            if (!r.Read() || r.MoveToContent() != XmlNodeType.Element || r.LocalName != "ASiCManifest" || r.NamespaceURI != Namespace)
            {
                error = "The root element is not asic:ASiCManifest in " + Namespace + ".";
                return false;
            }

            string? sig = null;
            string? sigMime = null;
            var refs = new List<AsicDataObjectReference>();
            int depth = r.Depth;
            if (!r.IsEmptyElement)
            {
                r.Read();
                while (r.NodeType != XmlNodeType.EndElement || r.Depth > depth)
                {
                    if (r.NodeType != XmlNodeType.Element)
                    {
                        r.Read();
                        continue;
                    }

                    if (r.NamespaceURI == Namespace && r.LocalName == "SigReference")
                    {
                        if (sig is not null)
                        {
                            error = "The manifest has more than one SigReference.";
                            return false;
                        }

                        sig = r.GetAttribute("URI");
                        sigMime = r.GetAttribute("MimeType");
                        r.Skip();
                    }
                    else if (r.NamespaceURI == Namespace && r.LocalName == "DataObjectReference")
                    {
                        if (!ReadReference(r, refs, out error))
                        {
                            return false;
                        }
                    }
                    else
                    {
                        r.Skip();
                    }
                }
            }

            if (sig is null || !TryResolve(sig, out string sigName))
            {
                error = "The SigReference has no usable URI.";
                return false;
            }

            if (refs.Count == 0)
            {
                error = "The manifest references no data object (§A.4.1 point 2).";
                return false;
            }

            manifest = new AsicManifest(sigName, sigMime, refs);
            return true;
        }
        catch (XmlException e)
        {
            error = "The manifest is not well-formed XML: " + e.Message;
            return false;
        }
    }

    private static bool ReadReference(XmlReader r, List<AsicDataObjectReference> refs, out string? error)
    {
        error = null;
        string? uri = r.GetAttribute("URI");
        string? mime = r.GetAttribute("MimeType");
        string? rootfile = r.GetAttribute("Rootfile");
        string? method = null;
        byte[]? digest = null;
        if (!r.IsEmptyElement)
        {
            int depth = r.Depth;
            r.Read();
            while (r.NodeType != XmlNodeType.EndElement || r.Depth > depth)
            {
                if (r.NodeType == XmlNodeType.Element && r.NamespaceURI == DsNamespace && r.LocalName == "DigestMethod")
                {
                    method = r.GetAttribute("Algorithm");
                    r.Skip();
                }
                else if (r.NodeType == XmlNodeType.Element && r.NamespaceURI == DsNamespace && r.LocalName == "DigestValue")
                {
                    string text = r.ReadElementContentAsString();
                    try
                    {
                        digest = Convert.FromBase64String(text.Trim());
                    }
                    catch (FormatException)
                    {
                        error = "A DigestValue is not base64.";
                        return false;
                    }
                }
                else if (r.NodeType == XmlNodeType.Element)
                {
                    r.Skip();
                }
                else
                {
                    r.Read();
                }
            }
        }

        if (uri is null || method is null || digest is null)
        {
            error = "A DataObjectReference needs a URI, a DigestMethod and a DigestValue (§A.4.2).";
            return false;
        }

        if (!TryResolve(uri, out string name))
        {
            error = "A DataObjectReference URI points outside the container or is not a relative reference (§A.6): " + new string(uri.Take(80).ToArray());
            return false;
        }

        bool root = rootfile is not null && (rootfile.Trim() is "true" or "1");
        refs.Add(new AsicDataObjectReference(uri, name, method, digest, mime, root));
        r.Read();
        return true;
    }

    /// <summary>
    /// Resolves a reference to an entry name (§A.6): relative, percent-decoded (RFC 3986), with the container root as base, so <c>document.xml</c> and
    /// <c>/document.xml</c> name the same file. Absolute URIs, queries, fragments and climbing are refused.
    /// </summary>
    internal static bool TryResolve(string uri, out string name)
    {
        name = string.Empty;
        if (uri.Length == 0 || uri.Contains('?') || uri.Contains('#') || uri.Contains('\\'))
        {
            return false;
        }

        int colon = uri.IndexOf(':');
        int slash = uri.IndexOf('/');
        if (colon >= 0 && (slash < 0 || colon < slash))
        {
            return false;
        }

        if (uri.StartsWith("//", StringComparison.Ordinal))
        {
            return false;
        }

        string decoded;
        try
        {
            decoded = Uri.UnescapeDataString(uri);
        }
        catch (UriFormatException)
        {
            return false;
        }

        decoded = decoded.TrimStart('/');
        if (AsicNames.IsUnsafe(decoded.TrimEnd('/')))
        {
            return false;
        }

        name = decoded;
        return true;
    }

    /// <summary>Builds the octets of an ASiCManifest for the data objects, naming the signature or time-stamp file that will cover it.</summary>
    /// <param name="signatureFile">The entry that holds the signature or time-stamp token.</param>
    /// <param name="signatureMimeType">Its media type, or null.</param>
    /// <param name="objects">The data objects with their media types.</param>
    /// <param name="hash">The digest algorithm (default SHA-256).</param>
    public static byte[] Build(string signatureFile, string? signatureMimeType, IEnumerable<AsicEntry> objects, HashAlgorithmName hash = default) =>
        Build(signatureFile, signatureMimeType, objects, null, hash);

    /// <summary>
    /// Builds the octets of an ASiCManifest or, with <paramref name="rootfile"/>, of an ASiCArchiveManifest (§A.7): the one object named there is written with <c>Rootfile="true"</c>.
    /// </summary>
    /// <param name="signatureFile">The entry that holds the signature or time-stamp token.</param>
    /// <param name="signatureMimeType">Its media type, or null.</param>
    /// <param name="objects">The objects with their media types.</param>
    /// <param name="rootfile">The name of the previous ASiCArchiveManifest, or null.</param>
    /// <param name="hash">The digest algorithm (default SHA-256).</param>
    public static byte[] Build(string signatureFile, string? signatureMimeType, IEnumerable<AsicEntry> objects, string? rootfile, HashAlgorithmName hash = default)
    {
        if (hash.Name is null)
        {
            hash = HashAlgorithmName.SHA256;
        }

        var sb = new StringBuilder();
        sb.Append("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"no\"?>\n");
        sb.Append("<asic:ASiCManifest xmlns:asic=\"").Append(Namespace).Append("\" xmlns:ds=\"").Append(DsNamespace).Append("\">\n");
        sb.Append("  <asic:SigReference URI=\"").Append(Escape(Encode(signatureFile))).Append('"');
        if (signatureMimeType is not null)
        {
            sb.Append(" MimeType=\"").Append(Escape(signatureMimeType)).Append('"');
        }

        sb.Append("/>\n");
        foreach (AsicEntry o in objects)
        {
            sb.Append("  <asic:DataObjectReference URI=\"").Append(Escape(Encode(o.Name))).Append('"');
            if (MediaTypes.For(o.Name) is { } mime)
            {
                sb.Append(" MimeType=\"").Append(Escape(mime)).Append('"');
            }

            if (rootfile is not null && string.Equals(rootfile, o.Name, StringComparison.Ordinal))
            {
                sb.Append(" Rootfile=\"true\"");
            }

            sb.Append(">\n    <ds:DigestMethod Algorithm=\"").Append(AsicZip.UriFor(hash)).Append("\"/>\n    <ds:DigestValue>")
                .Append(Convert.ToBase64String(AdesDigest.Hash(hash, o.Content.Span))).Append("</ds:DigestValue>\n  </asic:DataObjectReference>\n");
        }

        sb.Append("</asic:ASiCManifest>\n");
        return Encoding.UTF8.GetBytes(sb.ToString());
    }

    private static string Encode(string name) => string.Join('/', name.Split('/').Select(Uri.EscapeDataString));

    private static string Escape(string s) => s.Replace("&", "&amp;", StringComparison.Ordinal).Replace("\"", "&quot;", StringComparison.Ordinal).Replace("<", "&lt;", StringComparison.Ordinal);
}

/// <summary>The few media types the writer guesses from a file extension; anything else is written without a MimeType (the attribute is optional).</summary>
internal static class MediaTypes
{
    public static bool IsXml(string name) => Path.GetExtension(name).ToLowerInvariant() is ".xml" or ".xhtml" or ".svg" or ".xsd" or ".xsl" or ".xslt";

    public static string? For(string name) => Path.GetExtension(name).ToLowerInvariant() switch
    {
        ".txt" => "text/plain",
        ".xml" => "application/xml",
        ".pdf" => "application/pdf",
        ".json" => "application/json",
        ".html" or ".htm" => "text/html",
        ".png" => "image/png",
        ".jpg" or ".jpeg" => "image/jpeg",
        ".zip" => "application/zip",
        ".p7s" => "application/x-pkcs7-signature",
        ".tst" => "application/vnd.etsi.timestamp-token",
        _ => null,
    };
}
