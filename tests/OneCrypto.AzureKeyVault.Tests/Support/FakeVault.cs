using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Azure.Core;
using Azure.Core.Pipeline;

namespace OneCrypto.AzureKeyVault.Tests;

/// <summary>
/// A Key Vault look-alike behind the SDK's own pipeline: sign-in challenge, the key document, sign and decrypt, with the service's JSON shapes and
/// error documents. The private keys are ordinary platform keys that live in the test. Failures can be queued to answer the next requests.
/// </summary>
public sealed class FakeVault : HttpPipelineTransport
{
    private readonly Dictionary<string, Entry> _keys = [];
    private readonly List<(string? Suffix, Exchange Answer)> _next = [];
    private readonly HttpPipelineTransport _factory = new HttpClientTransport();

    private sealed record Entry(string Version, AsymmetricAlgorithm Key, string[]? Ops);

    public Uri VaultUri { get; } = new($"https://{Scrubber.AliasHost}/");

    /// <summary>The requests that got past the sign-in challenge, as <c>METHOD path</c>.</summary>
    public List<string> Calls { get; } = [];

    /// <summary>The request bodies of those calls, in the same order.</summary>
    public List<string?> Bodies { get; } = [];

    /// <summary>When set, every signature the vault makes has a flipped bit.</summary>
    public bool CorruptSignatures { get; set; }

    public RSA AddRsa(string name, int bits, params string[] ops)
    {
        var rsa = RSA.Create(bits);
        _keys[name] = new Entry(Guid.NewGuid().ToString("N"), rsa, ops.Length == 0 ? null : ops);
        return rsa;
    }

    public ECDsa AddEc(string name, ECCurve curve, params string[] ops)
    {
        var ec = ECDsa.Create(curve);
        _keys[name] = new Entry(Guid.NewGuid().ToString("N"), ec, ops.Length == 0 ? null : ops);
        return ec;
    }

    public Uri KeyUri(string name) => new($"{VaultUri.GetLeftPart(UriPartial.Authority)}/keys/{name}");

    /// <summary>The next requests for this operation (<c>sign</c>, <c>decrypt</c>) are answered with this error instead of the normal answer.</summary>
    public void FailNext(string operation, int status, string code, string? retryAfter = null, int times = 1)
    {
        for (int i = 0; i < times; i++)
        {
            var e = new Exchange { Status = status, Body = $"{{\"error\":{{\"code\":\"{code}\",\"message\":\"simulated\"}}}}" };
            e.Headers["Content-Type"] = "application/json";
            if (retryAfter is not null)
            {
                e.Headers["Retry-After"] = retryAfter;
            }

            _next.Add(("/" + operation, e));
        }
    }

    /// <summary>Makes the key under <paramref name="from"/> answer to the name <paramref name="to"/>, keeping the version the caller already knows.</summary>
    public void Rename(string from, string to, string keepVersionOf)
    {
        Entry moved = _keys[from];
        _keys[to] = moved with { Version = _keys[keepVersionOf].Version };
    }

    /// <summary>The next request that passes the challenge is answered with this document.</summary>
    public void Inject(Exchange answer, string? operation = null) => _next.Add((operation is null ? null : "/" + operation, answer));

    public override Request CreateRequest() => _factory.CreateRequest();

    public override void Process(HttpMessage message)
    {
        string path = message.Request.Uri.Path;
        if (!message.Request.Headers.TryGetValue("Authorization", out _))
        {
            var challenge = new Exchange { Status = 401 };
            challenge.Headers["WWW-Authenticate"] = "Bearer authorization=\"https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000\", resource=\"https://vault.azure.net\"";
            message.Response = new ReplayResponse(challenge);
            return;
        }

        string? body = null;
        if (message.Request.Content is { } content)
        {
            using var ms = new MemoryStream();
            content.WriteTo(ms, CancellationToken.None);
            body = Encoding.UTF8.GetString(ms.ToArray());
        }

        Calls.Add($"{message.Request.Method.Method} {path}");
        Bodies.Add(body);
        int at = _next.FindIndex(n => n.Suffix is null || path.EndsWith(n.Suffix, StringComparison.Ordinal));
        if (at >= 0)
        {
            Exchange injected = _next[at].Answer;
            _next.RemoveAt(at);
            message.Response = new ReplayResponse(injected);
            return;
        }

        message.Response = new ReplayResponse(Route(message.Request.Method.Method, path, body));
    }

    public override ValueTask ProcessAsync(HttpMessage message)
    {
        Process(message);
        return ValueTask.CompletedTask;
    }

    private static Exchange Json(int status, JsonNode node)
    {
        var e = new Exchange { Status = status, Body = node.ToJsonString() };
        e.Headers["Content-Type"] = "application/json; charset=utf-8";
        return e;
    }

    private static Exchange Error(int status, string code, string message) => Json(status, new JsonObject { ["error"] = new JsonObject { ["code"] = code, ["message"] = message } });

    private static string B64(ReadOnlySpan<byte> b) => Base64Url.EncodeToString(b);

    private Exchange Route(string method, string path, string? body)
    {
        string[] parts = path.Trim('/').Split('/');
        if (parts.Length < 2 || parts[0] != "keys" || !_keys.TryGetValue(parts[1], out Entry? entry) || (parts.Length > 2 && parts[2] != entry.Version))
        {
            return Error(404, "KeyNotFound", "A key with this name or version was not found in this key vault.");
        }

        string kid = $"https://{Scrubber.AliasHost}/keys/{parts[1]}/{entry.Version}";
        if (method == "GET" && parts.Length <= 3)
        {
            return Json(200, new JsonObject
            {
                ["key"] = Jwk(kid, entry),
                ["attributes"] = new JsonObject { ["enabled"] = true, ["created"] = 1700000000, ["updated"] = 1700000000, ["recoveryLevel"] = "Recoverable+Purgeable" },
            });
        }

        if (method != "POST" || parts.Length != 4 || body is null)
        {
            return Error(400, "BadParameter", "Unsupported request.");
        }

        JsonNode req = JsonNode.Parse(body)!;
        string alg = (string)req["alg"]!;
        byte[] value = Base64Url.DecodeFromChars((string)req["value"]!);
        string op = parts[3];
        if (entry.Ops is { } ops && !ops.Contains(op, StringComparer.Ordinal))
        {
            return Error(403, "Forbidden", $"Operation {op} is not permitted on this key.");
        }

        try
        {
            byte[] result = op switch
            {
                "sign" => Sign(entry.Key, alg, value),
                "decrypt" => Decrypt(entry.Key, alg, value),
                _ => throw new CryptographicException("unsupported operation"),
            };
            return Json(200, new JsonObject { ["kid"] = kid, ["value"] = B64(result) });
        }
        catch (CryptographicException e)
        {
            return Error(400, "BadParameter", e.Message);
        }
    }

    private byte[] Sign(AsymmetricAlgorithm key, string alg, byte[] digest)
    {
        byte[] sig;
        if (key is RSA rsa)
        {
            (HashAlgorithmName h, RSASignaturePadding p) = alg switch
            {
                "RS256" => (HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
                "RS384" => (HashAlgorithmName.SHA384, RSASignaturePadding.Pkcs1),
                "RS512" => (HashAlgorithmName.SHA512, RSASignaturePadding.Pkcs1),
                "PS256" => (HashAlgorithmName.SHA256, RSASignaturePadding.Pss),
                "PS384" => (HashAlgorithmName.SHA384, RSASignaturePadding.Pss),
                "PS512" => (HashAlgorithmName.SHA512, RSASignaturePadding.Pss),
                _ => throw new CryptographicException("Algorithm " + alg + " is not supported for this key type."),
            };
            sig = rsa.SignHash(digest, h, p);
        }
        else
        {
            var ec = (ECDsa)key;
            int want = alg switch
            {
                "ES256" or "ES256K" => 32,
                "ES384" => 48,
                "ES512" => 64,
                _ => throw new CryptographicException("Algorithm " + alg + " is not supported for this key type."),
            };
            int curveBits = ec.KeySize;
            if (digest.Length != want || (alg == "ES256" && curveBits != 256) || (alg == "ES384" && curveBits != 384) || (alg == "ES512" && curveBits != 521))
            {
                throw new CryptographicException("The digest length or curve does not match the algorithm.");
            }

            sig = ec.SignHash(digest, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }

        if (CorruptSignatures)
        {
            sig[^1] ^= 1;
        }

        return sig;
    }

    private static byte[] Decrypt(AsymmetricAlgorithm key, string alg, byte[] ciphertext)
    {
        if (key is not RSA rsa)
        {
            throw new CryptographicException("Decrypt is not supported for this key type.");
        }

        RSAEncryptionPadding p = alg switch
        {
            "RSA-OAEP" => RSAEncryptionPadding.OaepSHA1,
            "RSA-OAEP-256" => RSAEncryptionPadding.OaepSHA256,
            "RSA1_5" => RSAEncryptionPadding.Pkcs1,
            _ => throw new CryptographicException("Algorithm " + alg + " is not supported for this key type."),
        };
        return rsa.Decrypt(ciphertext, p);
    }

    private static JsonObject Jwk(string kid, Entry entry)
    {
        JsonArray ops = entry.Ops is null ? ["encrypt", "decrypt", "sign", "verify", "wrapKey", "unwrapKey"] : new JsonArray([.. entry.Ops.Select(static o => (JsonNode?)JsonValue.Create(o))]);
        if (entry.Key is RSA rsa)
        {
            RSAParameters p = rsa.ExportParameters(false);
            return new JsonObject { ["kid"] = kid, ["kty"] = "RSA", ["key_ops"] = ops, ["n"] = B64(p.Modulus!), ["e"] = B64(p.Exponent!) };
        }

        var ec = (ECDsa)entry.Key;
        ECParameters q = ec.ExportParameters(false);
        string crv = ec.KeySize switch { 256 => "P-256", 384 => "P-384", _ => "P-521" };
        return new JsonObject { ["kid"] = kid, ["kty"] = "EC", ["key_ops"] = ops, ["crv"] = crv, ["x"] = B64(q.Q.X!), ["y"] = B64(q.Q.Y!) };
    }
}
