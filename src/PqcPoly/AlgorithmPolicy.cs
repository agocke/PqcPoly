using System.Security.Cryptography;

namespace PqcPoly;

/// <summary>
/// The parameter sets PqcPoly allows, on every platform and backend: those NSA advisory PP-26-4956
/// (December 2026) doesn't flag. That's the CNSA 2.0 algorithms ML-DSA-87 and ML-KEM-1024, and
/// Composite ML-DSA pairing ML-DSA-87 with ECDSA on P-384 or P-521.
/// </summary>
internal static class AlgorithmPolicy
{
    public static bool IsAllowed(MLDsaAlgorithm algorithm) => algorithm == MLDsaAlgorithm.MLDsa87;

    public static bool IsAllowed(MLKemAlgorithm algorithm) => algorithm == MLKemAlgorithm.MLKem1024;

    public static bool IsAllowed(CompositeMLDsaAlgorithm algorithm) =>
        algorithm == CompositeMLDsaAlgorithm.MLDsa87WithECDsaP384
        || algorithm == CompositeMLDsaAlgorithm.MLDsa87WithECDsaP521;

    public static void ThrowIfNotAllowed(MLDsaAlgorithm algorithm)
    {
        ArgumentNullException.ThrowIfNull(algorithm);
        if (!IsAllowed(algorithm))
        {
            throw NotAllowed(algorithm.Name);
        }
    }

    public static void ThrowIfNotAllowed(MLKemAlgorithm algorithm)
    {
        ArgumentNullException.ThrowIfNull(algorithm);
        if (!IsAllowed(algorithm))
        {
            throw NotAllowed(algorithm.Name);
        }
    }

    public static void ThrowIfNotAllowed(CompositeMLDsaAlgorithm algorithm)
    {
        ArgumentNullException.ThrowIfNull(algorithm);
        if (!IsAllowed(algorithm))
        {
            throw NotAllowed(algorithm.Name);
        }
    }

    /// <summary>Returns <paramref name="key"/> if its algorithm is allowed, else disposes it and throws.</summary>
    public static MLDsa Allowed(MLDsa key)
    {
        if (!IsAllowed(key.Algorithm))
        {
            key.Dispose();
            throw NotAllowed(key.Algorithm.Name);
        }
        return key;
    }

    /// <inheritdoc cref="Allowed(MLDsa)"/>
    public static MLKem Allowed(MLKem key)
    {
        if (!IsAllowed(key.Algorithm))
        {
            key.Dispose();
            throw NotAllowed(key.Algorithm.Name);
        }
        return key;
    }

    /// <inheritdoc cref="Allowed(MLDsa)"/>
    public static CompositeMLDsa Allowed(CompositeMLDsa key)
    {
        if (!IsAllowed(key.Algorithm))
        {
            key.Dispose();
            throw NotAllowed(key.Algorithm.Name);
        }
        return key;
    }

    private static PlatformNotSupportedException NotAllowed(string name) =>
        new(
            $"PqcPoly doesn't support {name}. It supports only ML-DSA-87, ML-KEM-1024, and Composite "
                + "ML-DSA-87 with ECDSA P-384 or P-521, following NSA advisory PP-26-4956."
        );
}
