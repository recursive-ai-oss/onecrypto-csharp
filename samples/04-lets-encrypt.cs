#:project ../src/OneCrypto.Online/OneCrypto.Online.csproj

// Task 4: get a certificate from Let's Encrypt. Usage: dotnet run samples/04-lets-encrypt.cs -- <name> <email> [production]
// It answers the http-01 challenge itself on port 80, so run it on the machine the name points to (it needs permission to listen on port 80).
// Without the third argument it talks to Let's Encrypt staging, whose certificates no browser trusts and whose rate limits are generous.
using System.Net;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Online.Enrollment;

var challenges = new Dictionary<string, string>();
using var listener = new HttpListener();
listener.Prefixes.Add("http://*:80/.well-known/acme-challenge/");
listener.Start();
_ = Task.Run(async () =>
{
    while (listener.IsListening)
    {
        HttpListenerContext c = await listener.GetContextAsync();
        string body = challenges.GetValueOrDefault(c.Request.Url!.AbsolutePath, string.Empty);
        byte[] bytes = System.Text.Encoding.ASCII.GetBytes(body);
        c.Response.StatusCode = body.Length > 0 ? 200 : 404;
        await c.Response.OutputStream.WriteAsync(bytes);
        c.Response.Close();
    }
});

Uri ca = args.Length > 2 ? Acme.LetsEncrypt : Acme.LetsEncryptStaging;
using AcmeIssuedCertificate cert = await Acme.GetCertificateAsync(
    ca, [args[0]],
    AcmeChallengeResponder.Http01(
        (s, _) => { challenges[s.HttpPath] = s.HttpBody; return ValueTask.CompletedTask; },
        (s, _) => { challenges.Remove(s.HttpPath); return ValueTask.CompletedTask; }),
    contactEmail: args[1], agreeToTerms: true);

File.WriteAllText("chain.pem", cert.CertificatePem);
File.WriteAllText("key.pem", cert.PrivateKeyPem);
Console.WriteLine($"{cert.KeyAlgorithm} certificate for {args[0]} written to chain.pem and key.pem");
