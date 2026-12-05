using System.Security.Cryptography;

namespace PqcPoly;

/// <summary>
/// Creates <see cref="MLDsa"/> keys on any platform that has ML-DSA. Where .NET supports ML-DSA
/// (<see cref="MLDsa.IsSupported"/>), each method calls the matching static method on
/// <see cref="MLDsa"/>. Otherwise, on macOS 26 or later, it returns an <see cref="MLDsa"/> backed by
/// CryptoKit, which supports ML-DSA-65 and ML-DSA-87. Anywhere else, every method throws
/// <see cref="PlatformNotSupportedException"/>.
/// </summary>
/// <remarks>
/// The returned keys are ordinary <see cref="MLDsa"/> instances: sign, verify, and export through
/// the <see cref="MLDsa"/> API. CryptoKit-backed keys don't support HashML-DSA, external mu, or the
/// expanded private key format.
/// </remarks>
public static class PlatformMLDsa
{
    /// <summary>Whether ML-DSA is available on this platform.</summary>
    public static bool IsSupported => MLDsa.IsSupported || CryptoKit.IsSupported;

    /// <summary>Whether this platform supports the given ML-DSA parameter set.</summary>
    public static bool IsAlgorithmSupported(MLDsaAlgorithm algorithm) =>
        MLDsa.IsSupported || (CryptoKit.IsSupported && CryptoKitMLDsa.Supports(algorithm));

    /// <inheritdoc cref="MLDsa.GenerateKey(MLDsaAlgorithm)"/>
    public static MLDsa GenerateKey(MLDsaAlgorithm algorithm)
    {
        if (MLDsa.IsSupported)
        {
            return MLDsa.GenerateKey(algorithm);
        }
        CryptoKit.ThrowIfUnsupported();
        return CryptoKitMLDsa.Generate(algorithm);
    }

    /// <inheritdoc cref="MLDsa.ImportMLDsaPublicKey(MLDsaAlgorithm, ReadOnlySpan{byte})"/>
    public static MLDsa ImportMLDsaPublicKey(MLDsaAlgorithm algorithm, ReadOnlySpan<byte> source)
    {
        if (MLDsa.IsSupported)
        {
            return MLDsa.ImportMLDsaPublicKey(algorithm, source);
        }
        CryptoKit.ThrowIfUnsupported();
        return CryptoKitMLDsa.FromPublicKey(algorithm, source);
    }

    /// <inheritdoc cref="MLDsa.ImportMLDsaPrivateSeed(MLDsaAlgorithm, ReadOnlySpan{byte})"/>
    public static MLDsa ImportMLDsaPrivateSeed(MLDsaAlgorithm algorithm, ReadOnlySpan<byte> source)
    {
        if (MLDsa.IsSupported)
        {
            return MLDsa.ImportMLDsaPrivateSeed(algorithm, source);
        }
        CryptoKit.ThrowIfUnsupported();
        return CryptoKitMLDsa.FromSeed(algorithm, source);
    }

    /// <inheritdoc cref="MLDsa.ImportMLDsaPrivateKey(MLDsaAlgorithm, ReadOnlySpan{byte})"/>
    /// <exception cref="PlatformNotSupportedException">The key would be backed by CryptoKit, which can't import expanded private keys.</exception>
    public static MLDsa ImportMLDsaPrivateKey(MLDsaAlgorithm algorithm, ReadOnlySpan<byte> source)
    {
        if (MLDsa.IsSupported)
        {
            return MLDsa.ImportMLDsaPrivateKey(algorithm, source);
        }
        CryptoKit.ThrowIfUnsupported();
        throw new PlatformNotSupportedException(
            "CryptoKit can't import expanded ML-DSA private keys. Import the seed instead."
        );
    }

    /// <inheritdoc cref="MLDsa.ImportSubjectPublicKeyInfo(ReadOnlySpan{byte})"/>
    public static MLDsa ImportSubjectPublicKeyInfo(ReadOnlySpan<byte> source)
    {
        if (MLDsa.IsSupported)
        {
            return MLDsa.ImportSubjectPublicKeyInfo(source);
        }
        CryptoKit.ThrowIfUnsupported();
        var (oid, publicKey) = KeyFormats.ReadSubjectPublicKeyInfo(source);
        var algorithm = KeyFormats.MLDsaAlgorithmFromOid(oid);
        if (publicKey.Length != algorithm.PublicKeySizeInBytes)
        {
            throw new CryptographicException("The public key has the wrong length.");
        }
        return CryptoKitMLDsa.FromPublicKey(algorithm, publicKey);
    }

    /// <inheritdoc cref="MLDsa.ImportPkcs8PrivateKey(ReadOnlySpan{byte})"/>
    /// <remarks>CryptoKit-backed keys require the private key to include the seed.</remarks>
    public static MLDsa ImportPkcs8PrivateKey(ReadOnlySpan<byte> source)
    {
        if (MLDsa.IsSupported)
        {
            return MLDsa.ImportPkcs8PrivateKey(source);
        }
        CryptoKit.ThrowIfUnsupported();
        using var key = KeyFormats.ReadPkcs8(source);
        return CryptoKitMLDsa.FromPkcs8(key);
    }

    /// <inheritdoc cref="MLDsa.ImportFromPem(ReadOnlySpan{char})"/>
    /// <remarks>Encrypted private keys are only supported where .NET supports ML-DSA.</remarks>
    public static MLDsa ImportFromPem(ReadOnlySpan<char> source)
    {
        if (MLDsa.IsSupported)
        {
            return MLDsa.ImportFromPem(source);
        }
        CryptoKit.ThrowIfUnsupported();
        var (label, der) = KeyFormats.ReadPem(source);
        try
        {
            return label == KeyFormats.PublicKeyLabel
                ? ImportSubjectPublicKeyInfo(der)
                : ImportPkcs8PrivateKey(der);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(der);
        }
    }
}
