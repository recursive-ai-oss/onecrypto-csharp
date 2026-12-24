using System.Collections.Immutable;
using System.Globalization;
using System.Xml;
using System.Xml.Linq;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.TrustedLists;

/// <summary>Reads a Trusted List (ETSI TS 119 612 §5, Commission Implementing Decision (EU) 2015/1505) without checking its signature. The XML reader prohibits DTDs and external entities and never resolves anything; size and count limits are on by default.</summary>
public static class TrustedListParser
{
    // A published list nests about a dozen elements; the bound is the one the XML signature layer applies to the same document.
    private const int MaxDepth = 128;

    /// <summary>Parses a list.</summary>
    /// <param name="xml">The XML octets as published.</param>
    /// <param name="limits">Limits, or null for the defaults.</param>
    /// <returns>The parsed list.</returns>
    /// <exception cref="TrustedListParseException">The document is not a Trusted List or exceeds a limit: the size in <paramref name="limits"/>, its counts, or 128 levels of nested elements.</exception>
    public static TrustedList Parse(ReadOnlyMemory<byte> xml, TrustedListLimits? limits = null)
    {
        limits ??= TrustedListLimits.Default;
        if (xml.Length > limits.MaxBytes)
        {
            throw new TrustedListParseException("The Trusted List is larger than the limit.");
        }

        XDocument doc;
        try
        {
            var settings = new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null,
                MaxCharactersFromEntities = 0,
                MaxCharactersInDocument = limits.MaxBytes * 2L,
                IgnoreComments = true,
            };
            using var ms = new MemoryStream(xml.ToArray(), writable: false);

            // The depth is checked on a forward-only pass, before any tree is built.
            using (var scan = XmlReader.Create(ms, settings))
            {
                while (scan.Read())
                {
                    if (scan.NodeType == XmlNodeType.Element && scan.Depth >= MaxDepth)
                    {
                        throw new TrustedListParseException("Elements nest deeper than the limit of " + MaxDepth.ToString(CultureInfo.InvariantCulture) + ".");
                    }
                }
            }

            ms.Position = 0;
            using var reader = XmlReader.Create(ms, settings);
            doc = XDocument.Load(reader, LoadOptions.None);
        }
        catch (XmlException e)
        {
            throw new TrustedListParseException("The document is not well-formed XML: " + e.Message, e);
        }

        XElement root = doc.Root ?? throw new TrustedListParseException("The document is empty.");
        if (root.Name.LocalName != "TrustServiceStatusList")
        {
            throw new TrustedListParseException("The root element is " + root.Name.LocalName + ", not TrustServiceStatusList.");
        }

        var warnings = new List<string>();
        XElement info = Child(root, "SchemeInformation") ?? throw new TrustedListParseException("The list has no SchemeInformation.");
        var list = new TrustedList(xml)
        {
            Version = IntOf(info, "TSLVersionIdentifier"),
            SequenceNumber = IntOf(info, "TSLSequenceNumber"),
            TslType = TextOf(info, "TSLType"),
            Territory = TextOf(info, "SchemeTerritory"),
            OperatorName = NameOf(Child(info, "SchemeOperatorName")),
            IssueTime = Time(TextOf(info, "ListIssueDateTime")) ?? throw new TrustedListParseException("The list has no ListIssueDateTime."),
            NextUpdate = Time(TextOf(Child(info, "NextUpdate"), "dateTime")),
        };

        var pointers = new List<OtherTrustedListPointer>();
        if (Child(info, "PointersToOtherTSL") is { } ptrs)
        {
            foreach (XElement p in ptrs.Elements().Where(static e => e.Name.LocalName == "OtherTSLPointer"))
            {
                pointers.Add(ReadPointer(p, limits, warnings));
            }
        }

        list.Pointers = [.. pointers];

        var providers = new List<TrustServiceProvider>();
        int services = 0;
        if (Child(root, "TrustServiceProviderList") is { } tspList)
        {
            foreach (XElement tsp in tspList.Elements().Where(static e => e.Name.LocalName == "TrustServiceProvider"))
            {
                XElement? tspInfo = Child(tsp, "TSPInformation");
                var svcs = new List<TrustService>();
                if (Child(tsp, "TSPServices") is { } tspServices)
                {
                    foreach (XElement svc in tspServices.Elements().Where(static e => e.Name.LocalName == "TSPService"))
                    {
                        if (++services > limits.MaxServices)
                        {
                            throw new TrustedListParseException("The list has more services than the limit.");
                        }

                        XElement? current = Child(svc, "ServiceInformation");
                        if (current is null)
                        {
                            warnings.Add("A TSPService has no ServiceInformation and was skipped.");
                            continue;
                        }

                        var history = new List<TrustServiceState>();
                        if (Child(svc, "ServiceHistory") is { } h)
                        {
                            foreach (XElement inst in h.Elements().Where(static e => e.Name.LocalName == "ServiceHistoryInstance"))
                            {
                                if (history.Count >= limits.MaxHistory)
                                {
                                    throw new TrustedListParseException("A service has more history instances than the limit.");
                                }

                                history.Add(ReadState(inst, limits, warnings));
                            }
                        }

                        svcs.Add(new TrustService { Current = ReadState(current, limits, warnings), History = [.. history] });
                    }
                }

                providers.Add(new TrustServiceProvider
                {
                    Name = NameOf(Child(tspInfo, "TSPName")),
                    TradeNames = [.. (Child(tspInfo, "TSPTradeName")?.Elements() ?? []).Where(static e => e.Name.LocalName == "Name").Select(static e => e.Value.Trim())],
                    Services = [.. svcs],
                });
            }
        }

        list.Providers = [.. providers];
        list.Warnings = [.. warnings];
        return list;
    }

    /// <summary>Parses a list, reporting failure as <c>false</c>.</summary>
    /// <param name="xml">The XML octets.</param>
    /// <param name="list">The parsed list, or null.</param>
    /// <param name="limits">Limits, or null for the defaults.</param>
    public static bool TryParse(ReadOnlyMemory<byte> xml, out TrustedList? list, TrustedListLimits? limits = null)
    {
        try
        {
            list = Parse(xml, limits);
            return true;
        }
        catch (TrustedListParseException)
        {
            list = null;
            return false;
        }
    }

    private static OtherTrustedListPointer ReadPointer(XElement p, TrustedListLimits limits, List<string> warnings)
    {
        var certs = new List<Certificate>();
        foreach (XElement id in Descendants(Child(p, "ServiceDigitalIdentities"), "X509Certificate"))
        {
            if (certs.Count < limits.MaxCertificatesPerService && TryCertificate(id.Value, out Certificate? c))
            {
                certs.Add(c!);
            }
            else
            {
                warnings.Add("A signing certificate in a list pointer could not be read.");
            }
        }

        XElement? other = Child(Child(p, "AdditionalInformation"), "OtherInformation");
        string Find(string name) => Child(p, "AdditionalInformation")?.Elements().Select(static o => o.Elements().FirstOrDefault()).Where(e => e is not null && e.Name.LocalName == name).Select(static e => e!.Value.Trim()).FirstOrDefault() ?? string.Empty;
        _ = other;
        return new OtherTrustedListPointer
        {
            Location = TextOf(p, "TSLLocation"),
            SigningCertificates = [.. certs],
            Territory = Find("SchemeTerritory"),
            TslType = Find("TSLType"),
            MimeType = Find("MimeType"),
            OperatorName = Child(p, "AdditionalInformation")?.Elements().Select(static o => o.Elements().FirstOrDefault(static e => e.Name.LocalName == "SchemeOperatorName")).Where(static e => e is not null).Select(static e => NameOf(e)).FirstOrDefault() ?? string.Empty,
        };
    }

    private static TrustServiceState ReadState(XElement e, TrustedListLimits limits, List<string> warnings)
    {
        var certs = new List<Certificate>();
        var names = new List<string>();
        var skis = new List<ReadOnlyMemory<byte>>();
        foreach (XElement id in Child(e, "ServiceDigitalIdentity")?.Elements().Where(static x => x.Name.LocalName == "DigitalId") ?? [])
        {
            foreach (XElement v in id.Elements())
            {
                switch (v.Name.LocalName)
                {
                    case "X509Certificate":
                        if (certs.Count < limits.MaxCertificatesPerService && TryCertificate(v.Value, out Certificate? c))
                        {
                            certs.Add(c!);
                        }
                        else
                        {
                            warnings.Add("A service certificate could not be read.");
                        }

                        break;
                    case "X509SubjectName":
                        names.Add(v.Value.Trim());
                        break;
                    case "X509SKI":
                        if (TryBase64(v.Value, out byte[]? ski))
                        {
                            skis.Add(ski!);
                        }

                        break;
                }
            }
        }

        var asi = new List<string>();
        var quals = new List<QualificationElement>();
        DateTimeOffset? expiredInfo = null;
        foreach (XElement ext in Child(e, "ServiceInformationExtensions")?.Elements().Where(static x => x.Name.LocalName == "Extension") ?? [])
        {
            foreach (XElement x in ext.Elements())
            {
                switch (x.Name.LocalName)
                {
                    case "AdditionalServiceInformation":
                        asi.AddRange(x.Elements().Where(static u => u.Name.LocalName == "URI").Select(static u => u.Value.Trim()));
                        break;
                    case "Qualifications":
                        foreach (XElement q in x.Elements().Where(static u => u.Name.LocalName == "QualificationElement"))
                        {
                            quals.Add(new QualificationElement
                            {
                                Qualifiers = [.. Descendants(Child(q, "Qualifiers"), "Qualifier").Select(static u => (string?)u.Attribute("uri") ?? string.Empty)],
                                Criteria = ReadCriteria(Child(q, "CriteriaList"), limits, 0),
                                IsCritical = string.Equals(((string?)ext.Attribute("Critical"))?.Trim(), "true", StringComparison.OrdinalIgnoreCase),
                            });
                        }

                        break;
                    case "ExpiredCertsRevocationInfo":
                        expiredInfo = Time(x.Value);
                        break;
                }
            }
        }

        return new TrustServiceState
        {
            ServiceType = TextOf(e, "ServiceTypeIdentifier"),
            Name = NameOf(Child(e, "ServiceName")),
            Certificates = [.. certs],
            SubjectNames = [.. names],
            SubjectKeyIdentifiers = [.. skis],
            Status = TextOf(e, "ServiceStatus"),
            StatusStartingTime = Time(TextOf(e, "StatusStartingTime")) ?? DateTimeOffset.MaxValue,
            AdditionalServiceInformation = [.. asi],
            Qualifications = [.. quals],
            ExpiredCertsRevocationInfo = expiredInfo,
        };
    }

    private static QualificationCriteria ReadCriteria(XElement? c, TrustedListLimits limits, int depth)
    {
        if (c is null)
        {
            return new QualificationCriteria();
        }

        if (depth > limits.MaxCriteriaDepth)
        {
            throw new TrustedListParseException("Qualification criteria are nested deeper than the limit.");
        }

        var keyUsages = new List<QualificationCriteria>();
        var policySets = new List<QualificationCriteria>();
        var nested = new List<QualificationCriteria>();
        bool unsupported = false;

        // An assertion we do not know says nothing about how the criteria combine, so none of them is evaluated.
        string? assert = (string?)c.Attribute("assert");
        if (assert is not (null or "all" or "atLeastOne" or "none"))
        {
            return new QualificationCriteria { HasUnsupportedCriteria = true };
        }

        foreach (XElement x in c.Elements())
        {
            switch (x.Name.LocalName)
            {
                case "KeyUsage":
                    var bits = new List<KeyValuePair<string, bool>>();
                    bool known = true;
                    foreach (XElement bit in x.Elements().Where(static b => b.Name.LocalName == "KeyUsageBit"))
                    {
                        string name = (string?)bit.Attribute("name") ?? string.Empty;
                        known &= name is "digitalSignature" or "nonRepudiation" or "contentCommitment" or "keyEncipherment" or "dataEncipherment" or "keyAgreement" or "keyCertSign" or "crlSign" or "encipherOnly" or "decipherOnly";
                        bits.Add(new(name, string.Equals(bit.Value.Trim(), "true", StringComparison.OrdinalIgnoreCase)));
                    }

                    // An element naming a bit we do not know is not evaluated at all: the other bits alone are not what the list asks.
                    if (!known)
                    {
                        unsupported = true;
                    }
                    else if (bits.Count > 0)
                    {
                        keyUsages.Add(new QualificationCriteria { KeyUsage = [.. bits] });
                    }

                    break;
                case "PolicySet":
                    ImmutableArray<string> set = [.. Descendants(x, "Identifier").Select(static id => id.Value.Trim()).Select(static v => v.StartsWith("urn:oid:", StringComparison.OrdinalIgnoreCase) ? v[8..] : v)];

                    // A set names at least one identifier; an empty one says nothing that could be met.
                    if (set.IsEmpty)
                    {
                        unsupported = true;
                    }
                    else
                    {
                        policySets.Add(new QualificationCriteria { PolicySets = set });
                    }

                    break;
                case "otherCriteriaList" when x.HasElements:
                    foreach (XElement other in x.Elements())
                    {
                        ImmutableArray<string> ids = [.. Descendants(other, "Identifier").Select(static id => id.Value.Trim()).Select(static v => v.StartsWith("urn:oid:", StringComparison.OrdinalIgnoreCase) ? v[8..] : v)];
                        if (other.Name.LocalName == "ExtendedKeyUsage" && !ids.IsEmpty)
                        {
                            nested.Add(new QualificationCriteria { KeyPurposes = ids });
                        }
                        else if (other.Name.LocalName == "CertSubjectDNAttribute" && !ids.IsEmpty)
                        {
                            nested.Add(new QualificationCriteria { SubjectAttributes = ids });
                        }
                        else
                        {
                            unsupported = true;
                        }
                    }

                    break;
                case "CriteriaList":
                    nested.Add(ReadCriteria(x, limits, depth + 1));
                    break;
                case "Description":
                    break;
                default:
                    // otherCriteriaList (TS 119 612 §5.5.9.2.2.3) and anything else that is not read above.
                    unsupported = true;
                    break;
            }
        }

        CriteriaAssertion a = assert switch
        {
            "atLeastOne" => CriteriaAssertion.AtLeastOne,
            "none" => CriteriaAssertion.None,
            _ => CriteriaAssertion.All,
        };
        // TS 119 612 §5.5.9.2.2: each KeyUsage and each PolicySet element is an assertion of its own. One of a kind is held by the list itself, more as nested lists.
        ImmutableArray<string> policies = policySets.Count == 1 ? policySets[0].PolicySets : [];
        if (policySets.Count > 1)
        {
            nested.AddRange(policySets);
        }

        ImmutableArray<KeyValuePair<string, bool>> ku = keyUsages.Count == 1 ? keyUsages[0].KeyUsage : [];
        if (keyUsages.Count > 1)
        {
            nested.AddRange(keyUsages);
        }

        return new QualificationCriteria { Assertion = a, KeyUsage = ku, PolicySets = policies, Nested = [.. nested], HasUnsupportedCriteria = unsupported };
    }

    private static XElement? Child(XElement? e, string local) => e?.Elements().FirstOrDefault(x => x.Name.LocalName == local);

    private static IEnumerable<XElement> Descendants(XElement? e, string local) => e?.Descendants().Where(x => x.Name.LocalName == local) ?? [];

    private static string TextOf(XElement? e, string local) => Child(e, local)?.Value.Trim() ?? string.Empty;

    private static int IntOf(XElement? e, string local) => int.TryParse(TextOf(e, local), NumberStyles.Integer, CultureInfo.InvariantCulture, out int v) ? v : 0;

    // The English name when the list gives one, else the first.
    private static string NameOf(XElement? e)
    {
        if (e is null)
        {
            return string.Empty;
        }

        XNamespace xml = XNamespace.Xml;
        XElement[] names = [.. e.Elements().Where(static x => x.Name.LocalName == "Name")];
        XElement? en = names.FirstOrDefault(x => string.Equals((string?)x.Attribute(xml + "lang"), "en", StringComparison.OrdinalIgnoreCase)) ?? names.FirstOrDefault();
        return en?.Value.Trim() ?? string.Empty;
    }

    private static DateTimeOffset? Time(string text) =>
        DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out DateTimeOffset t) ? t : null;

    private static bool TryBase64(string text, out byte[]? bytes)
    {
        try
        {
            bytes = Convert.FromBase64String(text.Trim());
            return true;
        }
        catch (FormatException)
        {
            bytes = null;
            return false;
        }
    }

    private static bool TryCertificate(string text, out Certificate? certificate)
    {
        certificate = null;
        return TryBase64(text, out byte[]? der) && Certificate.TryParse(der, out certificate);
    }
}
