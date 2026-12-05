using RecursiveAI.OneCrypto.AdES.Asic;
using RecursiveAI.OneCrypto.AdES.Xades;
using RecursiveAI.OneCrypto.Keys;

namespace RecursiveAI.OneCrypto.AdES.Tests;

/// <summary>Builds ASiC containers with XAdES signatures through the library's own writer (EN 319 162-1 §6.2.2).</summary>
internal static class AsicXadesMaker
{
    internal static async Task<AsicContainer> MakeAsync(bool extended, IReadOnlyList<(string Name, byte[] Data)> files, ISigningKey key, XadesSignOptions sign, XadesLevel level, XadesAugmentOptions? augment) =>
        extended
            ? await AsicXadesSigner.SignExtendedAsync([.. files.Select(static f => new AsicEntry(f.Name, f.Data))], sign, key, level, augment)
            : await AsicXadesSigner.SignSimpleAsync(files[0].Name, files[0].Data, sign, key, level, augment);
}
