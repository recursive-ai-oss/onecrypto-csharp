using System.Runtime.InteropServices;
using System.Security.Cryptography;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneCrypto.Pkcs;

namespace RecursiveAI.OneCrypto.Fixing;

// This file is the only place the fixes touch the post-quantum key objects, so moving them to another implementation changes this file alone.
#pragma warning disable SYSLIB5006 // The platform marks these experimental; kept to this file.
internal static partial class FixKeys
{
    private static partial FixKey? GeneratePostQuantum(FixTarget target)
    {
        switch (target.Kind)
        {
            case FixTargetKind.MlDsa44 or FixTargetKind.MlDsa65 or FixTargetKind.MlDsa87:
            {
                MLDsaAlgorithm a = target.Kind switch { FixTargetKind.MlDsa44 => MLDsaAlgorithm.MLDsa44, FixTargetKind.MlDsa65 => MLDsaAlgorithm.MLDsa65, _ => MLDsaAlgorithm.MLDsa87 };
                if (!MLDsa.IsSupported)
                {
                    throw new AlgorithmNotSupportedException(target.Name, RuntimeInformation.OSDescription, "the platform has no implementation");
                }

                MLDsa k = MLDsa.GenerateKey(a);
                PrivateKeyInfo info = PrivateKeyInfo.FromMLDsa(k);
                return new FixKey(target, info, info.GetPublicKey(), PrivateKey.FromMLDsa(k, ownsKey: true), null);
            }

            case FixTargetKind.MlKem512 or FixTargetKind.MlKem768 or FixTargetKind.MlKem1024:
            {
                MLKemAlgorithm a = target.Kind switch { FixTargetKind.MlKem512 => MLKemAlgorithm.MLKem512, FixTargetKind.MlKem768 => MLKemAlgorithm.MLKem768, _ => MLKemAlgorithm.MLKem1024 };
                if (!MLKem.IsSupported)
                {
                    throw new AlgorithmNotSupportedException(target.Name, RuntimeInformation.OSDescription, "the platform has no implementation");
                }

                MLKem k = MLKem.GenerateKey(a);
                PrivateKeyInfo info = PrivateKeyInfo.FromMLKem(k);
                return new FixKey(target, info, info.GetPublicKey(), null, PrivateKey.FromMLKem(k, ownsKey: true));
            }

            default:
                return null;
        }
    }
}
