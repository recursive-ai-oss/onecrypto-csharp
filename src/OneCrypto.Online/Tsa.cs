using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Wire.Cms;
using RecursiveAI.OneCrypto.Online;
using RecursiveAI.OneCrypto.Policy;
using RecursiveAI.OneCrypto.Tsp;
using RecursiveAI.OneCrypto.Validation;

namespace RecursiveAI.OneCrypto;

/// <summary>
/// The happy path for RFC 3161 time-stamps: ask an authority to time-stamp a file, and check a token against the file. Asking is the only call here that touches
/// the network, and it is the one called <c>StampAsync</c>; checking reads bytes only.
/// The hash comes from the <see cref="CryptoPolicy"/> (SHA-256 under <c>Standard</c>, SHA-384 under <c>Cnsa2</c>), never from a parameter.
/// Drop to <see cref="TsaClient"/>, <see cref="TimeStampRequest"/> and <see cref="TimeStampVerifier"/> to choose the hash, the policy OID, the transport or the headers.
/// </summary>
public static class Tsa
{
    private static readonly Lazy<Fetcher> DefaultFetcher = new(static () => new Fetcher());

    /// <summary>
    /// Asks the time-stamp authority at <paramref name="authority"/> to time-stamp <paramref name="data"/>, and checks the answer against the request and against the
    /// trust anchors you name. Nothing else is fetched.
    /// </summary>
    /// <param name="data">The data to time-stamp. Only its hash is sent.</param>
    /// <param name="authority">The authority's <c>http</c> or <c>https</c> URL. The network guard refuses loopback, link-local and private addresses unless the fetcher allows them.</param>
    /// <param name="trusted">The time-stamp authority's trust anchors (its root certificate). Empty leaves the authority's trust unevaluated and the report says so.</param>
    /// <param name="fetcher">The transport, cache and limits; a default HTTP fetcher when null. Pass one made with a recording transport to replay a fixture.</param>
    /// <param name="policy">Judges the authority's algorithms and chooses the hash; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock used to choose a hash the policy allows; the system clock when null.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <returns>The outcome (granted, rejected, unreachable, malformed ...), the request, the response and the verification report. <see cref="TimestampResult.Token"/> holds the token when granted.</returns>
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    public static ValueTask<TimestampResult> StampAsync(ReadOnlyMemory<byte> data, Uri authority, IEnumerable<Certificate>? trusted = null, Fetcher? fetcher = null, CryptoPolicy? policy = null, TimeProvider? time = null, CancellationToken cancellationToken = default)
    {
        policy ??= CryptoPolicy.Standard;
        HashAlgorithmName hash = HashFor(policy, time);
        return Client(fetcher).StampAsync(authority, data, hash, Options(trusted, policy), cancellationToken);
    }

    /// <summary>Time-stamps the contents of a stream (read once, in constant memory): only its hash is sent. See <see cref="StampAsync(ReadOnlyMemory{byte}, Uri, IEnumerable{Certificate}?, Fetcher?, CryptoPolicy?, TimeProvider?, CancellationToken)"/>.</summary>
    /// <param name="data">The data to time-stamp, read to the end.</param>
    /// <param name="authority">The authority's <c>http</c> or <c>https</c> URL.</param>
    /// <param name="trusted">The time-stamp authority's trust anchors.</param>
    /// <param name="fetcher">The transport, cache and limits; a default HTTP fetcher when null.</param>
    /// <param name="policy">Judges the authority's algorithms and chooses the hash; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="time">The clock used to choose a hash the policy allows; the system clock when null.</param>
    /// <param name="cancellationToken">Cancels the read and the request.</param>
    /// <returns>The outcome and report.</returns>
    public static async ValueTask<TimestampResult> StampAsync(Stream data, Uri authority, IEnumerable<Certificate>? trusted = null, Fetcher? fetcher = null, CryptoPolicy? policy = null, TimeProvider? time = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(data);
        policy ??= CryptoPolicy.Standard;
        HashAlgorithmName hash = HashFor(policy, time);
        byte[] digest = await HashStreamAsync(hash, data, cancellationToken).ConfigureAwait(false);
        return await Client(fetcher).StampDigestAsync(authority, digest, hash, Options(trusted, policy), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Checks that <paramref name="token"/> is a time-stamp over exactly <paramref name="data"/>: the token's signature and certificate, the imprint against the
    /// hash of the data, and (with <paramref name="trusted"/>) the authority's chain at the time the token states. Reads bytes only.
    /// </summary>
    /// <param name="token">The token (a <c>TimeStampToken</c>, or a whole <c>TimeStampResp</c>) as stored or returned by <see cref="StampAsync(ReadOnlyMemory{byte}, Uri, IEnumerable{Certificate}?, Fetcher?, CryptoPolicy?, TimeProvider?, CancellationToken)"/>.</param>
    /// <param name="data">The data that was time-stamped, byte for byte.</param>
    /// <param name="trusted">The authority's trust anchors. Empty leaves the authority's trust unevaluated and the report says so.</param>
    /// <param name="policy">Judges the token's algorithms as of the time the token states; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <returns>One check per rule. <see cref="TimeStampReport.Outcome"/> is <see cref="VerificationOutcome.Valid"/> only when none failed and, if <paramref name="trusted"/> was given, the authority's certificate is settled as unrevoked; this call has no revocation source, so with anchors the outcome is <see cref="VerificationOutcome.RevocationUnknown"/>; give <see cref="TimeStampVerifyOptions.Revocation"/> to the layer below to settle it. <see cref="TimeStampReport.GenTime"/> is the time the token states.</returns>
    /// <exception cref="TimeStampParseException">The input is neither a token nor a response that holds one.</exception>
    public static TimeStampReport Verify(ReadOnlyMemory<byte> token, ReadOnlySpan<byte> data, IEnumerable<Certificate>? trusted = null, CryptoPolicy? policy = null)
    {
        (TstInfo info, HashAlgorithmName hash) = Read(token);
        return VerifyImprint(token, info, hash, HashData(hash, data), trusted, policy);
    }

    /// <summary>Checks a token against a stream (read once, in constant memory). See <see cref="Verify(ReadOnlyMemory{byte}, ReadOnlySpan{byte}, IEnumerable{Certificate}?, CryptoPolicy?)"/>.</summary>
    /// <param name="token">The token or response.</param>
    /// <param name="data">The data that was time-stamped, read to the end.</param>
    /// <param name="trusted">The authority's trust anchors.</param>
    /// <param name="policy">Judges the token's algorithms; <see cref="CryptoPolicy.Standard"/> when null.</param>
    /// <param name="cancellationToken">Cancels the read.</param>
    /// <returns>One check per rule.</returns>
    /// <exception cref="TimeStampParseException">The input is neither a token nor a response that holds one.</exception>
    public static async ValueTask<TimeStampReport> VerifyAsync(ReadOnlyMemory<byte> token, Stream data, IEnumerable<Certificate>? trusted = null, CryptoPolicy? policy = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(data);
        (TstInfo info, HashAlgorithmName hash) = Read(token);
        byte[] digest = await HashStreamAsync(hash, data, cancellationToken).ConfigureAwait(false);
        return VerifyImprint(token, info, hash, digest, trusted, policy);
    }

    // RFC 3161 §2.4.2: the token is checked against a request carrying the imprint of the data and the nonce the token echoes, so a token for other data fails on the imprint.
    private static TimeStampReport VerifyImprint(ReadOnlyMemory<byte> token, TstInfo info, HashAlgorithmName hash, byte[] digest, IEnumerable<Certificate>? trusted, CryptoPolicy? policy)
    {
        TimeStampRequest request = TimeStampRequest.Create(new TimeStampRequestOptions
        {
            Hash = hash,
            MessageImprint = digest,
            Nonce = info.HasNonce ? info.Nonce : default,
            Policy = info.Policy.Length == 0 ? null : info.Policy,
        });
        return TimeStampVerifier.Verify(request, token, VerifyOptions(trusted, policy ?? CryptoPolicy.Standard));
    }

    private static (TstInfo Info, HashAlgorithmName Hash) Read(ReadOnlyMemory<byte> token)
    {
        ReadOnlyMemory<byte> bare = token;
        if (!SignedData.TryParse(token, out SignedData? sd) && TimeStampResponse.TryParse(token, out TimeStampResponse? resp) && resp is not null && !resp.TokenEncoded.IsEmpty)
        {
            bare = resp.TokenEncoded;
            sd = SignedData.TryParse(bare, out SignedData? inner) ? inner : null;
        }

        if (sd is null || sd.EncapsulatedContentType != CmsOids.TstInfo || !sd.HasEncapsulatedContent)
        {
            throw new TimeStampParseException("TimeStampToken", "The input is not a time-stamp token or a response that holds one.");
        }

        TstInfo info = TstInfo.FromSignedData(sd);
        if (!DigestNames.TryGetHashAlgorithmName(info.HashAlgorithm.Oid, out HashAlgorithmName hash))
        {
            throw new TimeStampParseException("TSTInfo", "The token's message imprint uses a hash this library does not know.");
        }

        return (info, hash);
    }

    private static HashAlgorithmName HashFor(CryptoPolicy policy, TimeProvider? time)
    {
        DateTimeOffset now = (time ?? TimeProvider.System).GetUtcNow();
        foreach (HashAlgorithmName h in new[] { HashAlgorithmName.SHA256, HashAlgorithmName.SHA384, HashAlgorithmName.SHA512 })
        {
            if (policy.CheckHash(h, CryptoUse.Sign, now).Verdict != PolicyVerdict.Rejected)
            {
                return h;
            }
        }

        throw new PolicyViolationException(new Policy.PolicyReport([policy.CheckHash(HashAlgorithmName.SHA256, CryptoUse.Sign, now)]));
    }

    private static TsaClient Client(Fetcher? fetcher) => new(fetcher ?? DefaultFetcher.Value);

    private static TimestampRequestOptions Options(IEnumerable<Certificate>? trusted, CryptoPolicy policy) => new() { Verify = VerifyOptions(trusted, policy) };

    private static TimeStampVerifyOptions VerifyOptions(IEnumerable<Certificate>? trusted, CryptoPolicy policy) => new()
    {
        Policy = policy,
        TrustAnchors = [.. (trusted ?? []).Select(TrustAnchor.FromCertificate)],
    };

    private static byte[] HashData(HashAlgorithmName hash, ReadOnlySpan<byte> data)
    {
        using IncrementalHash h = IncrementalHash.CreateHash(hash);
        h.AppendData(data);
        return h.GetHashAndReset();
    }

    private static async ValueTask<byte[]> HashStreamAsync(HashAlgorithmName hash, Stream data, CancellationToken cancellationToken)
    {
        using IncrementalHash h = IncrementalHash.CreateHash(hash);
        byte[] buffer = new byte[81920];
        int n;
        while ((n = await data.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
        {
            h.AppendData(buffer, 0, n);
        }

        return h.GetHashAndReset();
    }
}
