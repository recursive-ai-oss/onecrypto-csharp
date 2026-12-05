using System.Text;
using RecursiveAI.OneCrypto.AdES.Asic;
using RecursiveAI.OneCrypto.AdES.Xades;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.Tests;

/// <summary>Builds ASiC containers with XAdES signatures the way EN 319 162-1 §6.2.2 describes: one detached signature per data file, all in META-INF/signatures.xml under asic:XAdESSignatures.</summary>
internal static class AsicXadesMaker
{
    internal static async Task<AsicContainer> MakeAsync(bool extended, IReadOnlyList<(string Name, byte[] Data)> files, ISigningKey key, XadesSignOptions sign, XadesLevel level, XadesAugmentOptions? augment)
    {
        var parts = new StringBuilder();
        foreach ((string name, byte[] data) in files)
        {
            byte[] signature = XadesSigner.Sign(XadesSignRequest.Detached(Uri.EscapeDataString(name), data, "application/octet-stream"), sign, key);
            if (level > XadesLevel.Basic)
            {
                XadesAugmentOptions o = new()
                {
                    Timestamp = augment!.Timestamp,
                    ValidationData = augment.ValidationData,
                    Resolver = uri => Uri.UnescapeDataString(uri) == name ? data : null,
                };
                signature = await XadesAugmenter.AugmentAsync(signature, level, o);
            }

            string xml = Encoding.UTF8.GetString(signature);
            int declaration = xml.IndexOf("?>", StringComparison.Ordinal);
            parts.Append(xml.StartsWith("<?xml", StringComparison.Ordinal) ? xml[(declaration + 2)..] : xml);
        }

        // SignedInfo uses exclusive canonicalisation, so the wrapper element does not change what was signed.
        string signatures = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<asic:XAdESSignatures xmlns:asic=\"http://uri.etsi.org/02918/v1.2.1#\">" + parts + "</asic:XAdESSignatures>";
        var entries = new List<AsicEntry> { new("mimetype", Encoding.ASCII.GetBytes(extended ? AsicContainer.ExtendedMimeType : AsicContainer.SimpleMimeType)) };
        entries.AddRange(files.Select(static f => new AsicEntry(f.Name, f.Data)));
        if (extended)
        {
            // EN 319 162-1: an ASiC-E container with XAdES signatures carries the OpenDocument manifest of its files.
            string listed = string.Concat(files.Select(static f => "<manifest:file-entry manifest:full-path=\"" + f.Name + "\" manifest:media-type=\"application/octet-stream\"/>"));
            string manifest = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><manifest:manifest xmlns:manifest=\"urn:oasis:names:tc:opendocument:xmlns:manifest:1.0\" manifest:version=\"1.2\">"
                + "<manifest:file-entry manifest:full-path=\"/\" manifest:media-type=\"" + AsicContainer.ExtendedMimeType + "\"/>" + listed + "</manifest:manifest>";
            entries.Add(new AsicEntry("META-INF/manifest.xml", Encoding.UTF8.GetBytes(manifest)));
        }

        entries.Add(new AsicEntry("META-INF/signatures.xml", Encoding.UTF8.GetBytes(signatures)));
        return new AsicContainer(entries);
    }
}
