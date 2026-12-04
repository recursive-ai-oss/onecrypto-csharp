using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace RecursiveAI.OneCrypto.Scanning;

/// <summary>Options for the CycloneDX writer.</summary>
public sealed class CbomOptions
{
    /// <summary>The tool name recorded in the BOM's metadata. Default <c>onecrypto scan</c>.</summary>
    public string ToolName { get; init; } = "onecrypto scan";

    /// <summary>The tool version recorded in the BOM's metadata. Default: the library's assembly version.</summary>
    public string? ToolVersion { get; init; }

    /// <summary>Indent the JSON. Default true.</summary>
    public bool Indented { get; init; } = true;
}

/// <summary>
/// Writes an <see cref="InventoryReport"/> as a CycloneDX 1.6 JSON document (ECMA-424): one <c>cryptographic-asset</c> component per algorithm, certificate, key,
/// signature, ciphertext and protocol, <c>cryptoProperties</c> filled from what the scan read, the file location as evidence, and dependencies linking
/// certificates to their keys and keys to their algorithms. The output is deterministic for a given report: the serial number is derived from the content.
/// </summary>
public static class CbomWriter
{
    /// <summary>Writes the BOM to <paramref name="output"/> as UTF-8 JSON.</summary>
    public static void Write(InventoryReport report, Stream output, CbomOptions? options = null)
    {
        byte[] json = ToUtf8(report, options);
        output.Write(json);
    }

    /// <summary>The BOM as a JSON string.</summary>
    public static string ToJson(InventoryReport report, CbomOptions? options = null) => Encoding.UTF8.GetString(ToUtf8(report, options));

    private static byte[] ToUtf8(InventoryReport report, CbomOptions? options)
    {
        options ??= new CbomOptions();
        // Components first, into a buffer: the serial number is a hash of them.
        using var body = new MemoryStream();
        var refs = new Refs();
        var dependencies = new SortedDictionary<string, SortedSet<string>>(StringComparer.Ordinal);
        using (var w = new Utf8JsonWriter(body))
        {
            w.WriteStartArray();
            var findings = report.Findings.GroupBy(f => f.AssetId).ToDictionary(g => g.Key, g => g.First());
            foreach (CryptoAsset a in report.Assets)
            {
                WriteAsset(w, a, report, findings.GetValueOrDefault(a.Id), refs, dependencies);
            }

            foreach (AlgorithmUse u in refs.Algorithms.Values)
            {
                WriteAlgorithm(w, u, Refs.AlgorithmRef(u));
            }

            w.WriteEndArray();
        }

        byte[] components = body.ToArray();
        byte[] digest = SHA256.HashData(components);
        byte[] g = digest[..16];
        g[6] = (byte)((g[6] & 0x0F) | 0x50);
        g[8] = (byte)((g[8] & 0x3F) | 0x80);
        string serial = "urn:uuid:" + new Guid(g, bigEndian: true).ToString("D");

        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms, new JsonWriterOptions { Indented = options.Indented }))
        {
            w.WriteStartObject();
            w.WriteString("$schema", "http://cyclonedx.org/schema/bom-1.6.schema.json");
            w.WriteString("bomFormat", "CycloneDX");
            w.WriteString("specVersion", "1.6");
            w.WriteString("serialNumber", serial);
            w.WriteNumber("version", 1);
            w.WriteStartObject("metadata");
            w.WriteString("timestamp", report.ReferenceTime.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture));
            w.WriteStartObject("tools");
            w.WriteStartArray("components");
            w.WriteStartObject();
            w.WriteString("type", "application");
            w.WriteString("name", options.ToolName);
            w.WriteString("version", options.ToolVersion ?? typeof(CbomWriter).Assembly.GetName().Version?.ToString() ?? "0");
            w.WriteEndObject();
            w.WriteEndArray();
            w.WriteEndObject();
            w.WriteEndObject();
            w.WritePropertyName("components");
            using (JsonDocument doc = JsonDocument.Parse(components))
            {
                doc.RootElement.WriteTo(w);
            }

            w.WriteStartArray("dependencies");
            foreach (KeyValuePair<string, SortedSet<string>> d in dependencies)
            {
                w.WriteStartObject();
                w.WriteString("ref", d.Key);
                w.WriteStartArray("dependsOn");
                foreach (string to in d.Value)
                {
                    w.WriteStringValue(to);
                }

                w.WriteEndArray();
                w.WriteEndObject();
            }

            w.WriteEndArray();
            w.WriteEndObject();
        }

        return ms.ToArray();
    }

    private sealed class Refs
    {
        public SortedDictionary<string, AlgorithmUse> Algorithms { get; } = new(StringComparer.Ordinal);

        public static string AlgorithmRef(AlgorithmUse u) => "crypto/algorithm/" + Slug(u.Key + (u.Oid is { } o && IsOid(o) ? "@" + o : string.Empty));

        public string Register(AlgorithmUse u)
        {
            string r = AlgorithmRef(u);
            Algorithms.TryAdd(r, u);
            return r;
        }
    }

    private static string Slug(string s)
    {
        var sb = new StringBuilder(s.Length);
        foreach (char c in s)
        {
            sb.Append(char.IsAsciiLetterOrDigit(c) || c is '-' or '.' or '_' or '@' or '+' ? c : '-');
        }

        return sb.ToString();
    }

    private static bool IsOid(string s) => s.Length > 3 && s.All(c => char.IsAsciiDigit(c) || c == '.') && s.Contains('.', StringComparison.Ordinal);

    private static void AddDep(SortedDictionary<string, SortedSet<string>> deps, string from, string to)
    {
        if (!deps.TryGetValue(from, out SortedSet<string>? set))
        {
            deps[from] = set = new SortedSet<string>(StringComparer.Ordinal);
        }

        set.Add(to);
    }

    private static string VerdictName(PqVerdict v) => v switch
    {
        PqVerdict.QuantumVulnerable => "quantum-vulnerable",
        PqVerdict.Hybrid => "hybrid",
        PqVerdict.PostQuantum => "post-quantum",
        PqVerdict.SymmetricOk => "symmetric-ok",
        PqVerdict.Weak => "weak",
        _ => "unknown",
    };

    private static PqVerdict Worst(IEnumerable<AlgorithmUse> algs)
    {
        // Weak is the worst, then quantum-vulnerable; hybrid and post-quantum count as better than classical.
        int Rank(PqVerdict v) => v switch { PqVerdict.Weak => 5, PqVerdict.QuantumVulnerable => 4, PqVerdict.Unknown => 3, PqVerdict.Hybrid => 2, PqVerdict.PostQuantum => 1, _ => 0 };
        return algs.Select(a => a.Verdict).OrderByDescending(Rank).FirstOrDefault(PqVerdict.Unknown);
    }

    private static void WriteAsset(Utf8JsonWriter w, CryptoAsset a, InventoryReport report, Finding? finding, Refs refs, SortedDictionary<string, SortedSet<string>> deps)
    {
        string bomRef = "crypto/" + (a.Kind == AssetKind.Certificate ? "certificate" : a.Kind == AssetKind.Endpoint ? "protocol" : "material") + "/" + a.Id;
        w.WriteStartObject();
        w.WriteString("type", "cryptographic-asset");
        w.WriteString("bom-ref", bomRef);
        w.WriteString("name", a.Name.Length == 0 ? a.Format : a.Name);
        w.WriteStartObject("cryptoProperties");
        switch (a.Kind)
        {
            case AssetKind.Certificate:
                w.WriteString("assetType", "certificate");
                w.WriteStartObject("certificateProperties");
                if (a.Properties.TryGetValue("subject", out string? subject))
                {
                    w.WriteString("subjectName", subject);
                }

                if (a.Properties.TryGetValue("issuer", out string? issuer))
                {
                    w.WriteString("issuerName", issuer);
                }

                if (a.NotBefore is DateTimeOffset nb)
                {
                    w.WriteString("notValidBefore", Time(nb));
                }

                if (a.NotAfter is DateTimeOffset na)
                {
                    w.WriteString("notValidAfter", Time(na));
                }

                AlgorithmUse? sig = a.Algorithms.FirstOrDefault(x => x.Role == AlgorithmRole.Signature && a.Algorithms.IndexOf(x) > 0);
                if (sig is not null)
                {
                    string r = refs.Register(sig);
                    w.WriteString("signatureAlgorithmRef", r);
                    AddDep(deps, bomRef, r);
                }

                if (a.Algorithms.Count > 0)
                {
                    string keyRef = "crypto/key/" + a.Id + "-public";
                    w.WriteString("subjectPublicKeyRef", keyRef);
                    AddDep(deps, bomRef, keyRef);
                }

                w.WriteString("certificateFormat", a.Format.StartsWith("ssh", StringComparison.Ordinal) ? "OpenSSH" : "X.509");
                w.WriteEndObject();
                break;
            case AssetKind.Endpoint:
                w.WriteString("assetType", "protocol");
                w.WriteStartObject("protocolProperties");
                w.WriteString("type", "tls");
                if (a.Properties.TryGetValue("protocol", out string? proto))
                {
                    w.WriteString("version", proto.Replace("Tls13", "1.3", StringComparison.Ordinal).Replace("Tls12", "1.2", StringComparison.Ordinal).Replace("Tls11", "1.1", StringComparison.Ordinal).Replace("Tls", "TLS ", StringComparison.Ordinal));
                }

                if (a.Properties.TryGetValue("cipherSuite", out string? suite))
                {
                    w.WriteStartArray("cipherSuites");
                    w.WriteStartObject();
                    w.WriteString("name", suite);
                    w.WriteStartArray("algorithms");
                    foreach (AlgorithmUse u in a.Algorithms)
                    {
                        string r = refs.Register(u);
                        w.WriteStringValue(r);
                        AddDep(deps, bomRef, r);
                    }

                    w.WriteEndArray();
                    w.WriteEndObject();
                    w.WriteEndArray();
                }
                else
                {
                    foreach (AlgorithmUse u in a.Algorithms)
                    {
                        AddDep(deps, bomRef, refs.Register(u));
                    }
                }

                w.WriteEndObject();
                break;
            default:
                w.WriteString("assetType", "related-crypto-material");
                w.WriteStartObject("relatedCryptoMaterialProperties");
                w.WriteString("type", MaterialType(a));
                if (a.Algorithms.Count > 0)
                {
                    string r = refs.Register(a.Algorithms[0]);
                    w.WriteString("algorithmRef", r);
                    AddDep(deps, bomRef, r);
                    if (a.Algorithms[0].KeySizeBits is int bits)
                    {
                        w.WriteNumber("size", bits);
                    }
                }

                if (a.NotBefore is DateTimeOffset created)
                {
                    w.WriteString("creationDate", Time(created));
                }

                if (a.NotAfter is DateTimeOffset expires)
                {
                    w.WriteString("expirationDate", Time(expires));
                }

                w.WriteString("format", a.Format);
                if (a.Properties.TryGetValue("protection", out string? prot) && prot != "none")
                {
                    w.WriteStartObject("securedBy");
                    w.WriteString("mechanism", prot);
                    w.WriteEndObject();
                }

                w.WriteEndObject();
                break;
        }

        w.WriteEndObject();

        // Every other algorithm of the asset is a dependency (hashes, ciphers, KDFs).
        foreach (AlgorithmUse u in a.Algorithms)
        {
            AddDep(deps, bomRef, refs.Register(u));
        }

        foreach (string d in a.DependsOn)
        {
            CryptoAsset? target = report.Assets.FirstOrDefault(x => x.Id == d);
            if (target is not null)
            {
                AddDep(deps, bomRef, "crypto/" + (target.Kind == AssetKind.Certificate ? "certificate" : target.Kind == AssetKind.Endpoint ? "protocol" : "material") + "/" + target.Id);
            }
        }

        w.WriteStartObject("evidence");
        w.WriteStartArray("occurrences");
        w.WriteStartObject();
        w.WriteString("location", a.Location.ToString());
        if (a.Location.Line is int line)
        {
            w.WriteNumber("line", line);
        }

        if (a.Location.Offset is long off && off <= int.MaxValue)
        {
            w.WriteNumber("offset", (int)off);
        }

        w.WriteEndObject();
        w.WriteEndArray();
        w.WriteEndObject();

        w.WriteStartArray("properties");
        Prop(w, "onecrypto:asset-id", a.Id);
        Prop(w, "onecrypto:format", a.Format);
        Prop(w, "onecrypto:verdict", VerdictName(Worst(a.Algorithms)));
        if (finding is not null)
        {
            Prop(w, "onecrypto:finding", finding.Id);
            Prop(w, "onecrypto:severity", finding.Severity.ToString().ToLowerInvariant());
            Prop(w, "onecrypto:fix", finding.Command);
        }

        foreach (KeyValuePair<string, string> p in a.Properties)
        {
            Prop(w, "onecrypto:" + p.Key, p.Value);
        }

        w.WriteEndArray();
        w.WriteEndObject();

        // A certificate carries its public key as a component of its own, so that key inventories and the dependency graph can follow it.
        if (a.Kind == AssetKind.Certificate && a.Algorithms.Count > 0)
        {
            string keyRef = "crypto/key/" + a.Id + "-public";
            string algRef = refs.Register(a.Algorithms[0]);
            AddDep(deps, keyRef, algRef);
            w.WriteStartObject();
            w.WriteString("type", "cryptographic-asset");
            w.WriteString("bom-ref", keyRef);
            w.WriteString("name", "public key of " + (a.Name.Length == 0 ? a.Id : a.Name));
            w.WriteStartObject("cryptoProperties");
            w.WriteString("assetType", "related-crypto-material");
            w.WriteStartObject("relatedCryptoMaterialProperties");
            w.WriteString("type", "public-key");
            w.WriteString("algorithmRef", algRef);
            if (a.Algorithms[0].KeySizeBits is int bits)
            {
                w.WriteNumber("size", bits);
            }

            w.WriteString("format", "SubjectPublicKeyInfo");
            w.WriteEndObject();
            w.WriteEndObject();
            w.WriteEndObject();
        }
    }

    private static string MaterialType(CryptoAsset a) => a.Kind switch
    {
        AssetKind.PrivateKey => "private-key",
        AssetKind.PublicKey => "public-key",
        AssetKind.Signature => "signature",
        AssetKind.EncryptedData => "ciphertext",
        AssetKind.Timestamp => "token",
        AssetKind.KeyStore => "other",
        _ => "other",
    };

    private static string Time(DateTimeOffset t) => t.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture);

    private static void Prop(Utf8JsonWriter w, string name, string value)
    {
        w.WriteStartObject();
        w.WriteString("name", name);
        w.WriteString("value", value);
        w.WriteEndObject();
    }

    private static void WriteAlgorithm(Utf8JsonWriter w, AlgorithmUse u, string bomRef)
    {
        w.WriteStartObject();
        w.WriteString("type", "cryptographic-asset");
        w.WriteString("bom-ref", bomRef);
        w.WriteString("name", u.Name);
        w.WriteStartObject("cryptoProperties");
        w.WriteString("assetType", "algorithm");
        w.WriteStartObject("algorithmProperties");
        string primitive = Primitive(u);
        w.WriteString("primitive", primitive);
        string? set = u.ParameterSet ?? (u.KeySizeBits is int b ? b.ToString(System.Globalization.CultureInfo.InvariantCulture) : null);
        if (set is not null)
        {
            w.WriteString("parameterSetIdentifier", set);
        }

        if (u.Curve is not null)
        {
            w.WriteString("curve", u.Curve);
        }

        string? mode = Mode(u.Name);
        if (mode is not null)
        {
            w.WriteString("mode", mode);
        }

        w.WriteStartArray("cryptoFunctions");
        foreach (string f in Functions(primitive))
        {
            w.WriteStringValue(f);
        }

        w.WriteEndArray();
        if (AlgorithmCatalog.ClassicalLevel(u) is int cl)
        {
            w.WriteNumber("classicalSecurityLevel", cl);
        }

        if (AlgorithmCatalog.NistQuantumLevel(u.ParameterSet ?? u.Name) is int ql)
        {
            w.WriteNumber("nistQuantumSecurityLevel", ql);
        }
        else if (u.Verdict is PqVerdict.QuantumVulnerable or PqVerdict.Weak)
        {
            w.WriteNumber("nistQuantumSecurityLevel", 0);
        }

        w.WriteEndObject();
        if (u.Oid is { } oid && IsOid(oid))
        {
            w.WriteString("oid", oid);
        }

        w.WriteEndObject();
        w.WriteStartArray("properties");
        Prop(w, "onecrypto:verdict", VerdictName(u.Verdict));
        if (u.Note is not null)
        {
            Prop(w, "onecrypto:note", u.Note);
        }

        w.WriteEndArray();
        w.WriteEndObject();
    }

    private static string Primitive(AlgorithmUse u)
    {
        string n = u.Name.ToUpperInvariant();
        return u.Role switch
        {
            AlgorithmRole.Hash => "hash",
            AlgorithmRole.Mac => "mac",
            AlgorithmRole.KeyDerivation => "kdf",
            AlgorithmRole.KeyWrap => "other",
            AlgorithmRole.SymmetricEncryption => n.Contains("GCM", StringComparison.Ordinal) || n.Contains("CCM", StringComparison.Ordinal) || n.Contains("POLY1305", StringComparison.Ordinal) || n.Contains("OCB", StringComparison.Ordinal) || n.Contains("EAX", StringComparison.Ordinal) ? "ae" : n.Contains("RC4", StringComparison.Ordinal) ? "stream-cipher" : "block-cipher",
            AlgorithmRole.PublicKeyEncryption => "pke",
            AlgorithmRole.Signature => "signature",
            AlgorithmRole.KeyEstablishment => n.Contains("KEM", StringComparison.Ordinal) || n.Contains("KYBER", StringComparison.Ordinal) ? "kem" : "key-agree",
            _ => n.StartsWith("RSA", StringComparison.Ordinal) ? "pke" : "signature",
        };
    }

    private static IEnumerable<string> Functions(string primitive) => primitive switch
    {
        "signature" => ["sign", "verify"],
        "hash" => ["digest"],
        "mac" => ["tag"],
        "kdf" => ["keyderive"],
        "kem" => ["encapsulate", "decapsulate"],
        "pke" or "block-cipher" or "stream-cipher" or "ae" => ["encrypt", "decrypt"],
        "key-agree" => ["keygen"],
        _ => ["other"],
    };

    private static string? Mode(string name)
    {
        string n = name.ToUpperInvariant();
        return n.EndsWith("-CBC", StringComparison.Ordinal) ? "cbc" : n.EndsWith("-GCM", StringComparison.Ordinal) ? "gcm" : n.EndsWith("-CCM", StringComparison.Ordinal) ? "ccm" : n.EndsWith("-CTR", StringComparison.Ordinal) ? "ctr" : n.EndsWith("-ECB", StringComparison.Ordinal) ? "ecb" : null;
    }
}
