using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;

namespace PqcPoly;

/// <summary>
/// Creates <see cref="MLDsa"/> keys on any platform that has ML-DSA. Where .NET supports ML-DSA
/// (<see cref="MLDsa.IsSupported"/>), each method calls the matching static method on
/// <see cref="MLDsa"/>. Otherwise, on macOS 26 or later, it returns an <see cref="MLDsa"/> backed by
/// CryptoKit. Anywhere else, every method throws <see cref="PlatformNotSupportedException"/>.
/// <para>
/// On every platform, only ML-DSA-87 is supported, following NSA advisory PP-26-4956: other
/// parameter sets throw <see cref="PlatformNotSupportedException"/>, even where .NET supports them.
/// </para>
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
        AlgorithmPolicy.IsAllowed(algorithm) && IsSupported;

    /// <inheritdoc cref="MLDsa.GenerateKey(MLDsaAlgorithm)"/>
    public static MLDsa GenerateKey(MLDsaAlgorithm algorithm)
    {
        AlgorithmPolicy.ThrowIfNotAllowed(algorithm);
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
        AlgorithmPolicy.ThrowIfNotAllowed(algorithm);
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
        AlgorithmPolicy.ThrowIfNotAllowed(algorithm);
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
        AlgorithmPolicy.ThrowIfNotAllowed(algorithm);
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
#if !NET11_0_OR_GREATER
    // Experimental in .NET 10, like the MLDsa method it mirrors; stable from .NET 11.
    [Experimental("SYSLIB5006", UrlFormat = "https://aka.ms/dotnet-warnings/{0}")]
#endif
    public static MLDsa ImportSubjectPublicKeyInfo(ReadOnlySpan<byte> source)
    {
        if (MLDsa.IsSupported)
        {
            return AlgorithmPolicy.Allowed(MLDsa.ImportSubjectPublicKeyInfo(source));
        }
        CryptoKit.ThrowIfUnsupported();
        var (oid, publicKey) = KeyFormats.ReadSubjectPublicKeyInfo(source);
        var algorithm = KeyFormats.MLDsaAlgorithmFromOid(oid);
        AlgorithmPolicy.ThrowIfNotAllowed(algorithm);
        if (publicKey.Length != algorithm.PublicKeySizeInBytes)
        {
            throw new CryptographicException("The public key has the wrong length.");
        }
        return CryptoKitMLDsa.FromPublicKey(algorithm, publicKey);
    }

    /// <inheritdoc cref="MLDsa.ImportPkcs8PrivateKey(ReadOnlySpan{byte})"/>
    /// <remarks>CryptoKit-backed keys require the private key to include the seed.</remarks>
#if !NET11_0_OR_GREATER
    // Experimental in .NET 10, like the MLDsa method it mirrors; stable from .NET 11.
    [Experimental("SYSLIB5006", UrlFormat = "https://aka.ms/dotnet-warnings/{0}")]
#endif
    public static MLDsa ImportPkcs8PrivateKey(ReadOnlySpan<byte> source)
    {
        if (MLDsa.IsSupported)
        {
            return AlgorithmPolicy.Allowed(MLDsa.ImportPkcs8PrivateKey(source));
        }
        CryptoKit.ThrowIfUnsupported();
        using var key = KeyFormats.ReadPkcs8(source);
        var algorithm = KeyFormats.MLDsaAlgorithmFromOid(key.Oid);
        AlgorithmPolicy.ThrowIfNotAllowed(algorithm);
        return CryptoKitMLDsa.FromPkcs8(algorithm, key.PrivateKey);
    }

    /// <inheritdoc cref="MLDsa.ImportFromPem(ReadOnlySpan{char})"/>
    /// <remarks>Encrypted private keys are only supported where .NET supports ML-DSA.</remarks>
#if !NET11_0_OR_GREATER
    // Experimental in .NET 10, like the MLDsa method it mirrors; stable from .NET 11.
    [Experimental("SYSLIB5006", UrlFormat = "https://aka.ms/dotnet-warnings/{0}")]
#endif
    public static MLDsa ImportFromPem(ReadOnlySpan<char> source)
    {
        if (MLDsa.IsSupported)
        {
            return AlgorithmPolicy.Allowed(MLDsa.ImportFromPem(source));
        }
        CryptoKit.ThrowIfUnsupported();
        var (label, der) = KeyFormats.ReadPem(source);
        using (der)
        {
            return label == KeyFormats.PublicKeyLabel
                ? ImportSubjectPublicKeyInfo(der.Span)
                : ImportPkcs8PrivateKey(der.Span);
        }
    }
}
