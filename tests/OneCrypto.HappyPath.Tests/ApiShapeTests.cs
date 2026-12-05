using System.Reflection;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.OpenPgp;
using RecursiveAI.OneCrypto.Pdf;

namespace OneCrypto.HappyPath.Tests;

/// <summary>The two rules of the happy path: every entry point is a thin wrapper (proved per entry point in the other test classes) and none takes an algorithm.</summary>
public class ApiShapeTests
{
    private static readonly Type[] EntryPoints = [typeof(Cms), typeof(Pki), typeof(Tsa), typeof(Pgp), typeof(PdfDocumentSigning), typeof(Crypto)];

    private static readonly Type[] AlgorithmTypes =
    [
        typeof(HashAlgorithmName), typeof(SignatureSpec), typeof(DecryptionSpec), typeof(KeyTransportScheme), typeof(SignatureKind), typeof(DecryptionKind),
        typeof(RecursiveAI.OneCrypto.OpenPgp.Packets.SymmetricAlgorithm), typeof(RecursiveAI.OneCrypto.OpenPgp.Packets.AeadAlgorithm), typeof(RecursiveAI.OneCrypto.OpenPgp.Packets.PgpHashAlgorithm),
    ];

    [Fact]
    public void NoEntryPointTakesAnAlgorithm()
    {
        var offenders = new List<string>();
        foreach (Type t in EntryPoints)
        {
            foreach (MethodInfo m in t.GetMethods(BindingFlags.Public | BindingFlags.Static | BindingFlags.DeclaredOnly))
            {
                if (IsHidden(m))
                {
                    continue;
                }

                foreach (ParameterInfo p in m.GetParameters())
                {
                    string name = p.Name ?? string.Empty;
                    bool byType = AlgorithmTypes.Contains(Nullable.GetUnderlyingType(p.ParameterType) ?? p.ParameterType);
                    bool byName = name.Contains("algorithm", StringComparison.OrdinalIgnoreCase) || name.Contains("cipher", StringComparison.OrdinalIgnoreCase)
                        || name.Equals("hash", StringComparison.OrdinalIgnoreCase) || name.Contains("oid", StringComparison.OrdinalIgnoreCase) || name.Contains("scheme", StringComparison.OrdinalIgnoreCase);
                    if (byType || byName)
                    {
                        offenders.Add($"{t.Name}.{m.Name}({name})");
                    }
                }
            }
        }

        Assert.Empty(offenders);
    }

    // Members kept only for source and binary compatibility are hidden from IntelliSense and are not part of the happy path.
    private static bool IsHidden(MethodInfo m) =>
        m.GetCustomAttribute<System.ComponentModel.EditorBrowsableAttribute>()?.State == System.ComponentModel.EditorBrowsableState.Never;

    [Fact]
    public void TheKeyProfileOverloadIsHiddenFromTheHappyPath()
    {
        MethodInfo profile = typeof(Pgp).GetMethod(nameof(Pgp.GenerateKey), [typeof(string), typeof(PgpKeyProfile), typeof(string), typeof(TimeProvider)])!;
        Assert.True(IsHidden(profile));

        // Every other public overload stays visible.
        foreach (MethodInfo m in typeof(Pgp).GetMethods(BindingFlags.Public | BindingFlags.Static).Where(static m => m.Name == nameof(Pgp.GenerateKey) && m != null))
        {
            Assert.Equal(m.GetParameters().Any(static p => p.ParameterType == typeof(PgpKeyProfile)), IsHidden(m));
        }
    }

    [Fact]
    public void EveryEntryPointTakesAPolicyAndAClockWhereItNeedsOne()
    {
        // Calls that judge an algorithm take a CryptoPolicy; calls that ask a validity question take a TimeProvider. Both are optional and default to Standard and the system clock.
        foreach (MethodInfo m in typeof(Cms).GetMethods(BindingFlags.Public | BindingFlags.Static).Where(static m => m.Name is "Sign" or "SignDetached" or "Verify" or "VerifyDetached" or "Encrypt" or "Decrypt"))
        {
            ParameterInfo? policy = m.GetParameters().FirstOrDefault(static p => p.ParameterType == typeof(RecursiveAI.OneCrypto.Policy.CryptoPolicy));
            Assert.True(policy is { IsOptional: true }, m.ToString());
        }

        foreach (MethodInfo m in typeof(Pki).GetMethods(BindingFlags.Public | BindingFlags.Static))
        {
            Assert.Contains(m.GetParameters(), static p => p.ParameterType == typeof(TimeProvider) && p.IsOptional);
        }
    }
}
