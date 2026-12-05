using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Issuance;
using RecursiveAI.OneCrypto.Online;
using RecursiveAI.OneCrypto.X509;

namespace OneCrypto.Online.Tests.Enrollment;

/// <summary>
/// An ACME server in a few hundred lines, enough to hold the client to RFC 8555: it checks every JWS (algorithm, <c>url</c>, nonce, <c>kid</c> or <c>jwk</c>, signature),
/// refuses replayed nonces, and walks an order through pending, ready, processing and valid. Nothing here touches a network.
/// </summary>
internal sealed class FakeAcmeServer : ITransport
{
    public const string Base = "https://acme.test";

    private readonly CertificateAuthority _ca;
    private readonly Certificate _caCert;
    private readonly HashSet<string> _nonces = [];
    private readonly Dictionary<string, JsonElement> _accountKeys = [];
    private readonly List<(string Name, bool Valid)> _log = [];
    private int _nonceCounter;
    private int _badNonceBudget;
    private readonly Dictionary<string, string> _authzState = [];
    private readonly Dictionary<string, string> _orderStatus = [];
    private readonly Dictionary<string, string[]> _orderNames = [];
    private byte[]? _issued;
    private int _eabCount;

    public FakeAcmeServer(bool eabRequired = false, bool renewalInfo = true)
    {
        EabRequired = eabRequired;
        RenewalInfoOffered = renewalInfo;
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        _ca = CertificateAuthority.CreateRoot(DistinguishedName.Parse("CN=Fake ACME Root"), X509Signer.FromECDsa(key), World.T0.AddDays(-1), TimeSpan.FromDays(3650));
        _caCert = _ca.Certificate;
    }

    public bool EabRequired { get; }

    public bool RenewalInfoOffered { get; }

    public static readonly byte[] EabKey = RandomNumberGenerator.GetBytes(32);

    public const string EabKid = "kid-1";

    public List<string> Payloads { get; } = [];

    public List<string> Urls { get; } = [];

    public Certificate Root => _caCert;

    public int AuthzPollsBeforeValid { get; set; } = 1;

    public bool RejectChallenge { get; set; }

    /// <summary>When set, every authorization names this identifier instead of the order's: a server that does not answer for what was asked.</summary>
    public string? AuthorizationIdentifierOverride { get; set; }

    public bool OfferAlternate { get; set; }

    public bool RevocationWithCertKeyOnly { get; set; }

    public string? LastRevokedReason { get; private set; }

    public bool Revoked { get; private set; }

    public Certificate? LastIssued { get; private set; }

    public string? KeyChangeInnerJwk { get; private set; }

    public void FailNextNonces(int count) => _badNonceBudget = count;

    public ValueTask<TransportResponse> SendAsync(TransportRequest request, CancellationToken cancellationToken)
    {
        Reply r = Handle(request);
        var headers = r.Headers.Select(static h => new KeyValuePair<string, string>(h.Name, h.Value)).ToList();
        return ValueTask.FromResult(new TransportResponse(r.Status, headers, new MemoryStream(r.Body)));
    }

    private string NewNonce()
    {
        string n = Base64Url(BitConverter.GetBytes(++_nonceCounter).Concat(RandomNumberGenerator.GetBytes(10)).ToArray());
        _nonces.Add(n);
        return n;
    }

    private static string Base64Url(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static byte[] FromB64(string s)
    {
        s = s.Replace('-', '+').Replace('_', '/');
        return Convert.FromBase64String(s.PadRight(s.Length + ((4 - (s.Length % 4)) % 4), '='));
    }

    private Reply Json(int status, string json, params (string, string)[] extra) =>
        new(status, Encoding.UTF8.GetBytes(json), [("Content-Type", "application/json"), ("Replay-Nonce", NewNonce()), .. extra]);

    private Reply Problem(int status, string type, string detail) =>
        new(status, Encoding.UTF8.GetBytes($"{{\"type\":\"urn:ietf:params:acme:error:{type}\",\"detail\":\"{detail}\",\"status\":{status}}}"), ("Content-Type", "application/problem+json"), ("Replay-Nonce", NewNonce()));

    private Reply Handle(TransportRequest req)
    {
        string path = req.Uri.AbsolutePath;
        Urls.Add(req.Method + " " + req.Uri.AbsoluteUri);
        if (req.Method == "GET")
        {
            return path switch
            {
                "/directory" => Json(200, Directory()),
                "/nonce" => new Reply(204, [], ("Replay-Nonce", NewNonce())),
                _ when path.StartsWith("/ari/", StringComparison.Ordinal) => RenewalInfoOffered ? Json(200, "{\"suggestedWindow\":{\"start\":\"2026-07-01T00:00:00Z\",\"end\":\"2026-07-02T00:00:00Z\"}}", ("Retry-After", "21600")) : Reply.Code(404),
                _ => Reply.Code(404),
            };
        }

        using JsonDocument jws = JsonDocument.Parse(req.Body);
        string protectedB64 = jws.RootElement.GetProperty("protected").GetString()!;
        string payloadB64 = jws.RootElement.GetProperty("payload").GetString()!;
        string sigB64 = jws.RootElement.GetProperty("signature").GetString()!;
        using JsonDocument header = JsonDocument.Parse(FromB64(protectedB64));
        JsonElement h = header.RootElement;
        if (h.GetProperty("url").GetString() != req.Uri.AbsoluteUri)
        {
            return Problem(401, "unauthorized", "url mismatch");
        }

        if (!_nonces.Remove(h.GetProperty("nonce").GetString() ?? string.Empty) || _badNonceBudget-- > 0)
        {
            return Problem(400, "badNonce", "bad nonce");
        }

        JsonElement jwk;
        if (h.TryGetProperty("jwk", out JsonElement j))
        {
            jwk = j.Clone();
        }
        else if (h.TryGetProperty("kid", out JsonElement kid) && _accountKeys.TryGetValue(kid.GetString()!, out JsonElement known))
        {
            jwk = known;
        }
        else
        {
            return Problem(401, "accountDoesNotExist", "unknown kid");
        }

        if (!VerifyJws(h.GetProperty("alg").GetString()!, jwk, Encoding.ASCII.GetBytes(protectedB64 + "." + payloadB64), FromB64(sigB64)))
        {
            return Problem(403, "malformed", "bad signature");
        }

        string payload = payloadB64.Length == 0 ? string.Empty : Encoding.UTF8.GetString(FromB64(payloadB64));
        Payloads.Add(payload);
        bool hasKid = h.TryGetProperty("kid", out JsonElement kidEl);
        string account = hasKid ? kidEl.GetString()! : string.Empty;
        if (path == "/revoke" && !hasKid)
        {
            return Revoke(payload, jwk);
        }

        if (path != "/new-acct" && !hasKid)
        {
            return Problem(400, "malformed", "kid required");
        }

        switch (path)
        {
            case "/new-acct":
                return NewAccount(payload, jwk);
            case "/acct/1":
                return payload.Contains("deactivated", StringComparison.Ordinal) ? Json(200, "{\"status\":\"deactivated\"}") : Json(200, "{\"status\":\"valid\",\"contact\":[\"mailto:a@example.org\"],\"orders\":\"" + Base + "/orders\"}");
            case "/new-order":
                return NewOrder(payload);
            case "/key-change":
                return KeyChange(payload, jwk, account);
            case "/revoke":
                return Revoke(payload, jwk);
        }

        if (path.StartsWith("/authz/", StringComparison.Ordinal))
        {
            return Authz(path);
        }

        if (path.StartsWith("/chall/", StringComparison.Ordinal))
        {
            string id = path[7..];
            _authzState[id] = RejectChallenge ? "bad" : "processing:" + AuthzPollsBeforeValid;
            return Json(200, $"{{\"type\":\"http-01\",\"url\":\"{Base}{path}\",\"status\":\"processing\",\"token\":\"{Token(id, 'h')}\"}}");
        }

        if (path.StartsWith("/order/", StringComparison.Ordinal))
        {
            return path.EndsWith("/finalize", StringComparison.Ordinal) ? Finalize(path, payload) : Order(path);
        }

        if (path.StartsWith("/cert/", StringComparison.Ordinal))
        {
            return CertificateReply(path);
        }

        return Reply.Code(404);
    }

    private string Directory() =>
        "{\"newNonce\":\"" + Base + "/nonce\",\"newAccount\":\"" + Base + "/new-acct\",\"newOrder\":\"" + Base + "/new-order\",\"revokeCert\":\"" + Base + "/revoke\",\"keyChange\":\"" + Base + "/key-change\""
        + (RenewalInfoOffered ? ",\"renewalInfo\":\"" + Base + "/ari/\"" : string.Empty)
        + ",\"meta\":{\"termsOfService\":\"" + Base + "/terms\",\"externalAccountRequired\":" + (EabRequired ? "true" : "false") + ",\"caaIdentities\":[\"acme.test\"]}}";

    private static string Token(string id, char kind) => Base64Url(Encoding.ASCII.GetBytes("token-" + kind + "-" + id + "-0123456789abcdef"));

    private Reply NewAccount(string payload, JsonElement jwk)
    {
        using JsonDocument p = JsonDocument.Parse(payload);
        if (EabRequired)
        {
            if (!p.RootElement.TryGetProperty("externalAccountBinding", out JsonElement eab))
            {
                return Problem(403, "externalAccountRequired", "binding required");
            }

            string pb = eab.GetProperty("protected").GetString()!;
            string pl = eab.GetProperty("payload").GetString()!;
            using JsonDocument eh = JsonDocument.Parse(FromB64(pb));
            bool ok = eh.RootElement.GetProperty("alg").GetString() == "HS256"
                && eh.RootElement.GetProperty("kid").GetString() == EabKid
                && eh.RootElement.GetProperty("url").GetString() == Base + "/new-acct"
                && !eh.RootElement.TryGetProperty("nonce", out _)
                && CryptographicOperations.FixedTimeEquals(HMACSHA256.HashData(EabKey, Encoding.ASCII.GetBytes(pb + "." + pl)), FromB64(eab.GetProperty("signature").GetString()!))
                && JsonSerializer.Serialize(JsonDocument.Parse(FromB64(pl)).RootElement) == JsonSerializer.Serialize(jwk);
            if (!ok)
            {
                return Problem(403, "unauthorized", "bad binding");
            }

            _eabCount++;
        }

        if (p.RootElement.TryGetProperty("onlyReturnExisting", out JsonElement only) && only.GetBoolean() && !_accountKeys.ContainsValue(jwk))
        {
            return Problem(400, "accountDoesNotExist", "no such account");
        }

        string url = Base + "/acct/1";
        _accountKeys[url] = jwk;
        return Json(201, "{\"status\":\"valid\",\"termsOfServiceAgreed\":" + (p.RootElement.TryGetProperty("termsOfServiceAgreed", out _) ? "true" : "false") + "}", ("Location", url));
    }

    public int EabBindings => _eabCount;

    private Reply NewOrder(string payload)
    {
        using JsonDocument p = JsonDocument.Parse(payload);
        string[] names = [.. p.RootElement.GetProperty("identifiers").EnumerateArray().Select(static e => e.GetProperty("value").GetString()!)];
        _orderNames["1"] = names;
        _orderStatus["1"] = "pending";
        for (int i = 0; i < names.Length; i++)
        {
            _authzState[(i + 1).ToString()] = "pending";
        }

        return Json(201, OrderJson(), ("Location", Base + "/order/1"));
    }

    private string OrderJson()
    {
        string[] names = _orderNames["1"];
        bool allValid = names.Select((_, i) => _authzState[(i + 1).ToString()]).All(static s => s == "valid");
        if (_orderStatus["1"] == "pending" && allValid)
        {
            _orderStatus["1"] = "ready";
        }

        string authz = string.Join(",", names.Select((_, i) => $"\"{Base}/authz/{i + 1}\""));
        string ids = string.Join(",", names.Select(static n => $"{{\"type\":\"dns\",\"value\":\"{n}\"}}"));
        string cert = _orderStatus["1"] == "valid" ? $",\"certificate\":\"{Base}/cert/1\"" : string.Empty;
        return $"{{\"status\":\"{_orderStatus["1"]}\",\"expires\":\"2027-01-01T00:00:00Z\",\"identifiers\":[{ids}],\"authorizations\":[{authz}],\"finalize\":\"{Base}/order/1/finalize\"{cert}}}";
    }

    private Reply Order(string path) => Json(200, OrderJson());

    private Reply Authz(string path)
    {
        string id = path[7..];
        string state = _authzState[id];
        string status;
        if (state.StartsWith("processing:", StringComparison.Ordinal))
        {
            int left = int.Parse(state[11..]);
            if (left <= 0)
            {
                _authzState[id] = "valid";
                status = "valid";
            }
            else
            {
                _authzState[id] = "processing:" + (left - 1);
                status = "pending";
            }
        }
        else
        {
            status = state == "bad" ? "invalid" : state;
        }

        string name = _orderNames["1"][int.Parse(id) - 1];
        bool wild = name.StartsWith('*');
        string bare = AuthorizationIdentifierOverride ?? (wild ? name[2..] : name);
        string error = status == "invalid" ? ",\"error\":{\"type\":\"urn:ietf:params:acme:error:unauthorized\",\"detail\":\"no such token\"}" : string.Empty;
        string chall = $"[{{\"type\":\"http-01\",\"url\":\"{Base}/chall/{id}\",\"status\":\"{status}\",\"token\":\"{Token(id, 'h')}\"{error}}},{{\"type\":\"dns-01\",\"url\":\"{Base}/chall/{id}\",\"status\":\"{status}\",\"token\":\"{Token(id, 'd')}\"}},{{\"type\":\"tls-alpn-01\",\"url\":\"{Base}/chall/{id}\",\"status\":\"{status}\",\"token\":\"{Token(id, 't')}\"}}]";
        return Json(200, $"{{\"status\":\"{status}\",\"identifier\":{{\"type\":\"dns\",\"value\":\"{bare}\"}},\"challenges\":{chall}{(wild ? ",\"wildcard\":true" : string.Empty)}}}", ("Retry-After", "0"));
    }

    private Reply Finalize(string path, string payload)
    {
        using JsonDocument p = JsonDocument.Parse(payload);
        byte[] csrDer = FromB64(p.RootElement.GetProperty("csr").GetString()!);
        CertificateSigningRequest csr = CertificateSigningRequest.Parse(csrDer);
        if (!csr.Subject.IsEmpty || csr.RequestedExtensions.Count > 0)
        {
            // fall through: any CSR with a valid self-signature is accepted
        }

        Certificate cert = _ca.Issue(csr, new CertificateIssueOptions
        {
            Profile = CertificateProfile.TlsServer,
            NotBefore = World.T0,
            Validity = TimeSpan.FromDays(90),
            SubjectAlternativeNames = [.. _orderNames["1"].Select(static n => GeneralName.Dns(n))],
        });
        LastIssued = cert;
        _issued = cert.Encoded.ToArray();
        _orderStatus["1"] = "valid";
        return Json(200, OrderJson(), ("Location", Base + "/order/1"));
    }

    private Reply CertificateReply(string path)
    {
        if (path == "/cert/alt")
        {
            return new Reply(200, Encoding.ASCII.GetBytes(PemChain("ALT")), ("Content-Type", "application/pem-certificate-chain"), ("Replay-Nonce", NewNonce()));
        }

        var extra = new List<(string, string)> { ("Content-Type", "application/pem-certificate-chain"), ("Replay-Nonce", NewNonce()) };
        if (OfferAlternate)
        {
            extra.Add(("Link", $"<{Base}/cert/alt>;rel=\"alternate\""));
            extra.Add(("Link", $"<{Base}/directory>;rel=\"index\""));
        }

        return new Reply(200, Encoding.ASCII.GetBytes(PemChain("MAIN")), [.. extra]);
    }

    private string PemChain(string label) => RecursiveAI.OneCrypto.Certificate.Parse(_issued!).ToPem() + _caCert.ToPem();

    private Reply KeyChange(string outer, JsonElement oldJwk, string account)
    {
        using JsonDocument inner = JsonDocument.Parse(outer);
        string pb = inner.RootElement.GetProperty("protected").GetString()!;
        string pl = inner.RootElement.GetProperty("payload").GetString()!;
        using JsonDocument ih = JsonDocument.Parse(FromB64(pb));
        if (ih.RootElement.TryGetProperty("nonce", out _) || ih.RootElement.TryGetProperty("kid", out _) || ih.RootElement.GetProperty("url").GetString() != Base + "/key-change")
        {
            return Problem(400, "malformed", "inner header");
        }

        JsonElement newJwk = ih.RootElement.GetProperty("jwk");
        if (!VerifyJws(ih.RootElement.GetProperty("alg").GetString()!, newJwk, Encoding.ASCII.GetBytes(pb + "." + pl), FromB64(inner.RootElement.GetProperty("signature").GetString()!)))
        {
            return Problem(400, "malformed", "inner signature");
        }

        using JsonDocument body = JsonDocument.Parse(FromB64(pl));
        if (body.RootElement.GetProperty("account").GetString() != account || JsonSerializer.Serialize(body.RootElement.GetProperty("oldKey")) != JsonSerializer.Serialize(oldJwk))
        {
            return Problem(400, "malformed", "inner payload");
        }

        KeyChangeInnerJwk = JsonSerializer.Serialize(newJwk);
        _accountKeys[account] = newJwk.Clone();
        return Json(200, "{\"status\":\"valid\"}");
    }

    private Reply Revoke(string payload, JsonElement signer)
    {
        using JsonDocument p = JsonDocument.Parse(payload);
        byte[] der = FromB64(p.RootElement.GetProperty("certificate").GetString()!);
        Certificate c = RecursiveAI.OneCrypto.Certificate.Parse(der);
        if (!c.Encoded.Span.SequenceEqual(_issued))
        {
            return Problem(404, "malformed", "unknown certificate");
        }

        LastRevokedReason = p.RootElement.TryGetProperty("reason", out JsonElement r) ? r.GetInt32().ToString() : null;
        Revoked = true;
        return Json(200, string.Empty);
    }

    private static bool VerifyJws(string alg, JsonElement jwk, byte[] signingInput, byte[] signature)
    {
        switch (alg)
        {
            case "ES256":
                {
                    using var ec = ECDsa.Create(new ECParameters
                    {
                        Curve = ECCurve.NamedCurves.nistP256,
                        Q = new ECPoint { X = FromB64(jwk.GetProperty("x").GetString()!), Y = FromB64(jwk.GetProperty("y").GetString()!) },
                    });
                    return ec.VerifyData(signingInput, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
                }

            case "ES384":
                {
                    using var ec = ECDsa.Create(new ECParameters
                    {
                        Curve = ECCurve.NamedCurves.nistP384,
                        Q = new ECPoint { X = FromB64(jwk.GetProperty("x").GetString()!), Y = FromB64(jwk.GetProperty("y").GetString()!) },
                    });
                    return ec.VerifyData(signingInput, signature, HashAlgorithmName.SHA384, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
                }

            case "RS256":
                {
                    using var rsa = RSA.Create(new RSAParameters { Modulus = FromB64(jwk.GetProperty("n").GetString()!), Exponent = FromB64(jwk.GetProperty("e").GetString()!) });
                    return rsa.VerifyData(signingInput, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                }

            case "EdDSA":
                return RecursiveAI.OneCrypto.Primitives.Ed25519.Verify(FromB64(jwk.GetProperty("x").GetString()!), signingInput, signature);
            default:
                return false;
        }
    }
}
