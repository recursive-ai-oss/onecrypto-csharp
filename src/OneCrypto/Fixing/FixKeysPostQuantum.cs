using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Pkcs;
using RecursiveAI.OneCrypto.Primitives;

namespace RecursiveAI.OneCrypto.Fixing;

// The fixes make post-quantum keys with the library's own implementations on every platform; this file is the only place they touch the key objects.
internal static partial class FixKeys
{
    private static partial FixKey? GeneratePostQuantum(FixTarget target)
    {
        switch (target.Kind)
        {
            case FixTargetKind.MlDsa44 or FixTargetKind.MlDsa65 or FixTargetKind.MlDsa87:
            {
                MlDsaParameterSet set = target.Kind switch { FixTargetKind.MlDsa44 => MlDsaParameterSet.MlDsa44, FixTargetKind.MlDsa65 => MlDsaParameterSet.MlDsa65, _ => MlDsaParameterSet.MlDsa87 };
                MlDsaPrivateKey k = MlDsaPrivateKey.Generate(set);
                PrivateKeyInfo info = PrivateKeyInfo.FromMlDsaPrivateKey(k);
                return new FixKey(target, info, info.GetPublicKey(), PrivateKey.FromMlDsaPrivateKey(k, ownsKey: true), null);
            }

            case FixTargetKind.MlKem512 or FixTargetKind.MlKem768 or FixTargetKind.MlKem1024:
            {
                MlKemSet set = target.Kind switch { FixTargetKind.MlKem512 => MlKemSet.MlKem512, FixTargetKind.MlKem768 => MlKemSet.MlKem768, _ => MlKemSet.MlKem1024 };
                MlKemDecapsulationKey k = MlKemDecapsulationKey.Generate(set);
                PrivateKeyInfo info = PrivateKeyInfo.FromMlKemDecapsulationKey(k);
                return new FixKey(target, info, info.GetPublicKey(), null, PrivateKey.FromMlKemDecapsulationKey(k, ownsKey: true));
            }

            case FixTargetKind.CompositeMlDsa65Ed25519:
            {
                CompositeMlDsaPrivateKey k = CompositeMlDsaPrivateKey.Generate(CompositeMlDsaSet.MlDsa65Ed25519);
                PrivateKeyInfo info = PrivateKeyInfo.FromCompositeMlDsaPrivateKey(k);
                return new FixKey(target, info, info.GetPublicKey(), PrivateKey.FromCompositeMlDsa(k, ownsKey: true), null);
            }

            case FixTargetKind.X25519MlKem768 or FixTargetKind.X448MlKem1024:
            {
                CompositeMlKemSet set = target.Kind == FixTargetKind.X25519MlKem768 ? CompositeMlKemSet.MlKem768X25519 : CompositeMlKemSet.MlKem1024X448;
                CompositeMlKemPrivateKey k = CompositeMlKemPrivateKey.Generate(set);
                PrivateKeyInfo info = PrivateKeyInfo.FromCompositeMlKemPrivateKey(k);
                return new FixKey(target, info, info.GetPublicKey(), null, PrivateKey.FromCompositeMlKem(k, ownsKey: true));
            }

            default:
                return null;
        }
    }
}
