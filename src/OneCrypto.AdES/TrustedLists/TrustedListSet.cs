using System.Collections.Immutable;
using RecursiveAI.OneCrypto.AdES.Validation;
using RecursiveAI.OneCrypto.Validation;
using RecursiveAI.OneCrypto.X509;

namespace RecursiveAI.OneCrypto.AdES.TrustedLists;

/// <summary>How a Trusted List's signature was judged.</summary>
public enum TrustedListSignatureStatus
{
    /// <summary>The signature verifies with one of the trusted signing certificates.</summary>
    Valid,

    /// <summary>The list is signed and the signature does not verify, or the signer is not one of the trusted certificates.</summary>
    Invalid,

    /// <summary>No verifier was available or the signature could not be examined. The list is not used unless the options say so.</summary>
    NotVerified,
}

/// <summary>The answer of an XML signature check on a Trusted List.</summary>
/// <param name="Status">The status.</param>
/// <param name="Reason">Why, in plain words.</param>
/// <param name="Signer">The certificate the signature verified with, when it did.</param>
public sealed record TrustedListSignatureResult(TrustedListSignatureStatus Status, string Reason, Certificate? Signer = null);

/// <summary>Checks the enveloped XAdES signature of a Trusted List (TS 119 612 §5.7) against the certificates the caller trusts for it. Implemented with the XML signature layer; a caller may supply its own.</summary>
public interface ITrustedListSignatureVerifier
{
    /// <summary>Verifies the list's signature.</summary>
    /// <param name="xml">The list octets as received. The signature must cover the whole document (a single reference with the empty URI and the enveloped-signature transform).</param>
    /// <param name="trustedSigners">The certificates a signature may verify with; the signing certificate must be one of them.</param>
    TrustedListSignatureResult Verify(ReadOnlyMemory<byte> xml, IReadOnlyList<Certificate> trustedSigners);
}

/// <summary>The verifier used until an XML signature layer is supplied: it verifies nothing, so lists are reported <see cref="TrustedListSignatureStatus.NotVerified"/> and, by default, not used.</summary>
public sealed class UnavailableTrustedListSignatureVerifier : ITrustedListSignatureVerifier
{
    /// <inheritdoc/>
    public TrustedListSignatureResult Verify(ReadOnlyMemory<byte> xml, IReadOnlyList<Certificate> trustedSigners) =>
        new(TrustedListSignatureStatus.NotVerified, "No XML signature verifier is available for Trusted Lists.");
}

/// <summary>Choices for building a <see cref="TrustedListSet"/>.</summary>
public sealed class TrustedListOptions
{
    /// <summary>The certificates the list of lists is signed with, as published in the Official Journal of the European Union. Required: the list of lists is only as trustworthy as these.</summary>
    public required IReadOnlyList<Certificate> ListOfListsSigners { get; init; }

    /// <summary>The signature verifier. The default verifies nothing.</summary>
    public ITrustedListSignatureVerifier Verifier { get; init; } = new UnavailableTrustedListSignatureVerifier();

    /// <summary>When true (the default) a list whose signature is not <see cref="TrustedListSignatureStatus.Valid"/> contributes nothing. Set false only to inspect lists.</summary>
    public bool RequireValidSignatures { get; init; } = true;

    /// <summary>Territories to load (<c>LU</c>, <c>EE</c>); null loads every pointer.</summary>
    public IReadOnlyCollection<string>? Territories { get; init; }

    /// <summary>Parse limits.</summary>
    public TrustedListLimits Limits { get; init; } = TrustedListLimits.Default;

    /// <summary>The most member lists fetched or loaded (default 64; the EU has 27 member states plus EEA states). Each list beyond it appears in
    /// <see cref="TrustedListSet.MemberLists"/> as not used, with the reason.</summary>
    public int MaxLists { get; init; } = 64;
}

/// <summary>One list of a set with the verdict on its signature.</summary>
/// <param name="Source">The pointer that named it (null for the list of lists itself).</param>
/// <param name="List">The parsed list, or null when it did not parse.</param>
/// <param name="Signature">The signature verdict.</param>
/// <param name="Used">True when the list contributes to trust decisions.</param>
/// <param name="Problem">Why a list was not used.</param>
public sealed record TrustedListEntry(OtherTrustedListPointer? Source, TrustedList? List, TrustedListSignatureResult Signature, bool Used, string? Problem);

/// <summary>The EU list of lists and the member state lists it points to, with their signature verdicts. It reads no clock and fetches nothing itself: <see cref="Load"/> takes the octets, <see cref="LoadAsync"/> takes a fetch function the caller supplies (a guarded transport).</summary>
public sealed class TrustedListSet
{
    private readonly ImmutableArray<TrustedListEntry> _entries;

    private TrustedListSet(TrustedListEntry lotl, ImmutableArray<TrustedListEntry> entries, TrustedListOptions options)
    {
        ListOfLists = lotl;
        _entries = entries;
        Options = options;
    }

    /// <summary>The list of lists.</summary>
    public TrustedListEntry ListOfLists { get; }

    // TS 119 615 PRO-4.1.4-13: a list of lists past its NextUpdate is not used.
    internal bool IsExpiredAt(DateTimeOffset at) => ListOfLists.List?.NextUpdate is { } due && due < at;

    internal DateTimeOffset? LoadedAt => (Options.Verifier as TrustedListXmlSignatureVerifier)?.ReferenceTime;

    /// <summary>The member state lists, in pointer order.</summary>
    public IReadOnlyList<TrustedListEntry> MemberLists => _entries;

    /// <summary>The options it was built with.</summary>
    public TrustedListOptions Options { get; }

    /// <summary>Builds a set from octets already in hand.</summary>
    /// <param name="listOfLists">The list of lists as published.</param>
    /// <param name="memberLists">The member state lists by the location the pointer names; a pointer with no entry is reported as missing.</param>
    /// <param name="options">The options.</param>
    /// <exception cref="TrustedListParseException">The list of lists does not parse.</exception>
    public static TrustedListSet Load(ReadOnlyMemory<byte> listOfLists, IReadOnlyDictionary<string, ReadOnlyMemory<byte>> memberLists, TrustedListOptions options)
    {
        ArgumentNullException.ThrowIfNull(memberLists);
        ArgumentNullException.ThrowIfNull(options);
        return Build(listOfLists, options, location => memberLists.TryGetValue(location, out ReadOnlyMemory<byte> b) ? b : null);
    }

    /// <summary>Builds a set by fetching the list of lists and the member lists through a function the caller supplies.</summary>
    /// <param name="fetch">Returns the body for a URL, or null when it cannot be obtained. The set only asks for http and https URLs; address guards, size and redirect limits belong to the transport behind it.</param>
    /// <param name="listOfListsUrl">The list of lists URL (<c>https://ec.europa.eu/tools/lotl/eu-lotl.xml</c>).</param>
    /// <param name="options">The options.</param>
    /// <param name="cancellationToken">Cancels the fetches.</param>
    public static async ValueTask<TrustedListSet> LoadAsync(Func<Uri, CancellationToken, ValueTask<byte[]?>> fetch, Uri listOfListsUrl, TrustedListOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(fetch);
        ArgumentNullException.ThrowIfNull(listOfListsUrl);
        ArgumentNullException.ThrowIfNull(options);
        byte[] lotl = await fetch(RequireHttp(listOfListsUrl), cancellationToken).ConfigureAwait(false)
            ?? throw new TrustedListParseException("The list of lists could not be fetched.");
        var fetched = new Dictionary<string, ReadOnlyMemory<byte>>(StringComparer.Ordinal);
        TrustedList parsed = TrustedListParser.Parse(lotl, options.Limits);
        int n = 0;
        foreach (OtherTrustedListPointer p in parsed.Pointers)
        {
            if (!Wanted(p, options) || ++n > options.MaxLists || !Uri.TryCreate(p.Location, UriKind.Absolute, out Uri? u) || u.Scheme is not ("http" or "https"))
            {
                continue;
            }

            byte[]? body = await fetch(u, cancellationToken).ConfigureAwait(false);
            if (body is not null)
            {
                fetched[p.Location] = body;
            }
        }

        return Build(lotl, options, location => fetched.TryGetValue(location, out ReadOnlyMemory<byte> b) ? b : null);
    }

    private static Uri RequireHttp(Uri u) => u.Scheme is "http" or "https" ? u : throw new ArgumentException("Only http and https locations are fetched.", nameof(u));

    private static bool Wanted(OtherTrustedListPointer p, TrustedListOptions o) =>
        p.MimeType.Contains("tsl+xml", StringComparison.OrdinalIgnoreCase)
        && (o.Territories is null || o.Territories.Contains(p.Territory, StringComparer.OrdinalIgnoreCase));

    private static TrustedListSet Build(ReadOnlyMemory<byte> lotlBytes, TrustedListOptions options, Func<string, ReadOnlyMemory<byte>?> member)
    {
        TrustedList lotl = TrustedListParser.Parse(lotlBytes, options.Limits);
        TrustedListSignatureResult lotlSig = options.Verifier.Verify(lotlBytes, options.ListOfListsSigners);
        bool lotlOk = lotlSig.Status == TrustedListSignatureStatus.Valid;
        bool lotlUsed = lotlOk || (!options.RequireValidSignatures && lotlSig.Status == TrustedListSignatureStatus.NotVerified);
        string? problem = lotlUsed ? null : "The list of lists signature is " + lotlSig.Status + ": " + lotlSig.Reason;
        // TS 119 615 PRO-4.1.4-13: processing stops at an expired list of lists, so neither it nor the lists it points to are used.
        bool expired = options.Verifier is TrustedListXmlSignatureVerifier verifier && lotl.NextUpdate is { } due && due < verifier.ReferenceTime;
        if (expired)
        {
            lotlOk = lotlUsed = false;
            problem = "LOTL_NEXTUPDATE_PASSED: the list of lists was due to be replaced on " + lotl.NextUpdate!.Value.ToString("u", System.Globalization.CultureInfo.InvariantCulture) + ".";
        }

        var top = new TrustedListEntry(null, lotl, lotlSig, lotlUsed, problem);

        var entries = ImmutableArray.CreateBuilder<TrustedListEntry>();
        int n = 0;
        foreach (OtherTrustedListPointer p in lotl.Pointers)
        {
            if (!Wanted(p, options))
            {
                continue;
            }

            if (++n > options.MaxLists)
            {
                string over = "The list was left out: more lists than TrustedListOptions.MaxLists (" + options.MaxLists.ToString(System.Globalization.CultureInfo.InvariantCulture) + ").";
                entries.Add(new TrustedListEntry(p, null, new(TrustedListSignatureStatus.NotVerified, over), false, over));
                continue;
            }

            ReadOnlyMemory<byte>? bytes = member(p.Location);
            if (bytes is null)
            {
                entries.Add(new TrustedListEntry(p, null, new(TrustedListSignatureStatus.NotVerified, "The list was not supplied."), false, "The list was not supplied."));
                continue;
            }

            if (!TrustedListParser.TryParse(bytes.Value, out TrustedList? list, options.Limits) || list is null)
            {
                entries.Add(new TrustedListEntry(p, null, new(TrustedListSignatureStatus.NotVerified, "The list does not parse."), false, "The list does not parse."));
                continue;
            }

            // The member list's signers are the certificates the list of lists names for it, and only a verified list of lists may name them.
            TrustedListSignatureResult sig = lotlOk
                ? options.Verifier.Verify(bytes.Value, p.SigningCertificates)
                : new(TrustedListSignatureStatus.NotVerified, "The list of lists is not verified, so its pointers are not trusted.");
            bool used = !expired && (sig.Status == TrustedListSignatureStatus.Valid || (!options.RequireValidSignatures && sig.Status == TrustedListSignatureStatus.NotVerified));
            entries.Add(new TrustedListEntry(p, list, sig, used, used ? null : expired ? "The list of lists has expired." : "The signature is " + sig.Status + ": " + sig.Reason));
        }

        return new TrustedListSet(top, entries.ToImmutable(), options);
    }

    /// <summary>The lists that contribute to trust decisions.</summary>
    public IEnumerable<TrustedList> UsedLists => _entries.Where(static e => e.Used && e.List is not null).Select(static e => e.List!);

    /// <summary>Services whose digital identity names the CA that issued <paramref name="certificate"/> (or the certificate itself), with the territory of their list. Matching is by the service's certificate (it verifies the certificate's signature, or equals it), else by subject name and key identifier.</summary>
    /// <param name="certificate">The certificate.</param>
    public IEnumerable<(string Territory, TrustServiceProvider Provider, TrustService Service)> FindServices(Certificate certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        foreach (TrustedListEntry e in _entries)
        {
            if (!e.Used || e.List is not { } list)
            {
                continue;
            }

            foreach (var (provider, service) in list.Services)
            {
                if (Names(service, certificate))
                {
                    yield return (list.Territory, provider, service);
                }
            }
        }
    }

    // Every state of the service is considered: a certificate issued while an earlier state was in force still belongs to the service.
    private static bool Names(TrustService service, Certificate cert)
    {
        foreach (TrustServiceState s in service.History.Prepend(service.Current))
        {
            foreach (Certificate c in s.Certificates)
            {
                if (c.Equals(cert) || (c.Subject.Matches(cert.Issuer) && cert.VerifySignature(c).IsValid))
                {
                    return true;
                }
            }

            if (s.Certificates.Length == 0)
            {
                bool nameMatch = s.SubjectNames.Any(n => DistinguishedName.TryFromString(n, out DistinguishedName? dn) && dn is not null && dn.Matches(cert.Issuer));
                bool skiMatch = cert.AuthorityKeyIdentifier?.KeyIdentifier is { Length: > 0 } aki && s.SubjectKeyIdentifiers.Any(k => k.Span.SequenceEqual(aki.Span));
                if (nameMatch && (skiMatch || s.SubjectKeyIdentifiers.Length == 0))
                {
                    return true;
                }
            }
        }

        return false;
    }
}

/// <summary>Trust anchors from the services of a <see cref="TrustedListSet"/>: the certificates of the chosen service types that were in a trusted status at the instant asked about, so a CA that has since been withdrawn is an anchor for signatures from before it was.</summary>
public sealed class TrustedListTrustSource : ITrustSource
{
    private readonly TrustedListSet _set;
    private readonly IReadOnlyCollection<string> _serviceTypes;

    /// <summary>Creates a trust source.</summary>
    /// <param name="set">The lists.</param>
    /// <param name="serviceTypes">The service types to take anchors from; null takes qualified CA and qualified time-stamping services.</param>
    public TrustedListTrustSource(TrustedListSet set, IReadOnlyCollection<string>? serviceTypes = null)
    {
        ArgumentNullException.ThrowIfNull(set);
        _set = set;
        _serviceTypes = serviceTypes ?? [TrustedListUris.CaQc, TrustedListUris.QualifiedTimeStamp];
    }

    /// <inheritdoc/>
    public string Name => "EU Trusted Lists";

    /// <inheritdoc/>
    public IReadOnlyList<TrustAnchor> GetAnchors(DateTimeOffset at)
    {
        var anchors = new List<TrustAnchor>();
        if (_set.IsExpiredAt(at))
        {
            return anchors;
        }

        foreach (TrustedList list in _set.UsedLists)
        {
            foreach (var (_, service) in list.Services)
            {
                TrustServiceState? s = service.StateAt(at);
                if (s is null || !_serviceTypes.Contains(s.ServiceType) || !s.IsGranted)
                {
                    continue;
                }

                foreach (Certificate c in s.Certificates)
                {
                    anchors.Add(TrustAnchor.FromCertificate(c));
                }
            }
        }

        return anchors;
    }
}

/// <summary>Anchors from certificate files the caller supplies (the Microsoft, Mozilla or Adobe root programme exports, or the caller's own). Nothing is fetched or bundled; the caller owns the programme's terms.</summary>
public static class FileTrustSource
{
    /// <summary>Reads PEM or DER certificates from octets already loaded.</summary>
    /// <param name="name">The name for reports (<c>Mozilla roots</c>).</param>
    /// <param name="pemBundleOrDer">A PEM bundle, or one DER certificate.</param>
    /// <returns>A source holding every certificate that parsed.</returns>
    public static StaticTrustSource FromPemOrDer(string name, ReadOnlySpan<byte> pemBundleOrDer)
    {
        var certs = new List<Certificate>();
        string text = System.Text.Encoding.ASCII.GetString(pemBundleOrDer);
        if (text.Contains("-----BEGIN CERTIFICATE-----", StringComparison.Ordinal))
        {
            const string Begin = "-----BEGIN CERTIFICATE-----";
            const string End = "-----END CERTIFICATE-----";
            int i = 0;
            while ((i = text.IndexOf(Begin, i, StringComparison.Ordinal)) >= 0)
            {
                int j = text.IndexOf(End, i, StringComparison.Ordinal);
                if (j < 0)
                {
                    break;
                }

                if (Certificate.TryParse(Convert.FromBase64String(string.Concat(text[(i + Begin.Length)..j].Where(static ch => !char.IsWhiteSpace(ch)))), out Certificate? c) && c is not null)
                {
                    certs.Add(c);
                }

                i = j + End.Length;
            }
        }
        else if (Certificate.TryParse(pemBundleOrDer.ToArray(), out Certificate? one) && one is not null)
        {
            certs.Add(one);
        }

        return StaticTrustSource.FromCertificates(name, certs);
    }
}

/// <summary>Combines trust sources: the union of their anchors.</summary>
public sealed class CompositeTrustSource : ITrustSource
{
    private readonly IReadOnlyList<ITrustSource> _sources;

    /// <summary>Creates the union.</summary>
    /// <param name="sources">The sources.</param>
    public CompositeTrustSource(params ITrustSource[] sources)
    {
        ArgumentNullException.ThrowIfNull(sources);
        _sources = sources;
    }

    /// <inheritdoc/>
    public string Name => string.Join(" + ", _sources.Select(static s => s.Name));

    /// <inheritdoc/>
    public IReadOnlyList<TrustAnchor> GetAnchors(DateTimeOffset at) => [.. _sources.SelectMany(s => s.GetAnchors(at))];
}
