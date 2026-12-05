using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;

namespace PqcPoly;

/// <summary>
/// Creates <see cref="MLKem"/> keys on any platform that has ML-KEM. Where .NET supports ML-KEM
/// (<see cref="MLKem.IsSupported"/>), each method calls the matching static method on
/// <see cref="MLKem"/>. Otherwise, on macOS 26 or later, it returns an <see cref="MLKem"/> backed by
/// CryptoKit. Anywhere else, every method throws <see cref="PlatformNotSupportedException"/>.
/// <para>
/// On every platform, only ML-KEM-1024 is supported, following NSA advisory PP-26-4956: other
/// parameter sets throw <see cref="PlatformNotSupportedException"/>, even where .NET supports them.
/// </para>
/// </summary>
/// <remarks>
/// The returned keys are ordinary <see cref="MLKem"/> instances: encapsulate, decapsulate, and
/// export through the <see cref="MLKem"/> API. CryptoKit-backed keys don't support the expanded
/// decapsulation key format.
/// </remarks>
public static class PlatformMLKem
{
    /// <summary>Whether ML-KEM is available on this platform.</summary>
    public static bool IsSupported => MLKem.IsSupported || CryptoKit.IsSupported;

    /// <summary>Whether this platform supports the given ML-KEM parameter set.</summary>
    public static bool IsAlgorithmSupported(MLKemAlgorithm algorithm) =>
        AlgorithmPolicy.IsAllowed(algorithm) && IsSupported;

    /// <inheritdoc cref="MLKem.GenerateKey(MLKemAlgorithm)"/>
    public static MLKem GenerateKey(MLKemAlgorithm algorithm)
    {
        AlgorithmPolicy.ThrowIfNotAllowed(algorithm);
        if (MLKem.IsSupported)
        {
            return MLKem.GenerateKey(algorithm);
        }
        CryptoKit.ThrowIfUnsupported();
        return CryptoKitMLKem.Generate(algorithm);
    }

    /// <inheritdoc cref="MLKem.ImportEncapsulationKey(MLKemAlgorithm, ReadOnlySpan{byte})"/>
    public static MLKem ImportEncapsulationKey(MLKemAlgorithm algorithm, ReadOnlySpan<byte> source)
    {
        AlgorithmPolicy.ThrowIfNotAllowed(algorithm);
        if (MLKem.IsSupported)
        {
            return MLKem.ImportEncapsulationKey(algorithm, source);
        }
        CryptoKit.ThrowIfUnsupported();
        return CryptoKitMLKem.FromPublicKey(algorithm, source);
    }

    /// <inheritdoc cref="MLKem.ImportPrivateSeed(MLKemAlgorithm, ReadOnlySpan{byte})"/>
    public static MLKem ImportPrivateSeed(MLKemAlgorithm algorithm, ReadOnlySpan<byte> source)
    {
        AlgorithmPolicy.ThrowIfNotAllowed(algorithm);
        if (MLKem.IsSupported)
        {
            return MLKem.ImportPrivateSeed(algorithm, source);
        }
        CryptoKit.ThrowIfUnsupported();
        return CryptoKitMLKem.FromSeed(algorithm, source);
    }

    /// <inheritdoc cref="MLKem.ImportDecapsulationKey(MLKemAlgorithm, ReadOnlySpan{byte})"/>
    /// <exception cref="PlatformNotSupportedException">The key would be backed by CryptoKit, which can't import expanded decapsulation keys.</exception>
    public static MLKem ImportDecapsulationKey(MLKemAlgorithm algorithm, ReadOnlySpan<byte> source)
    {
        AlgorithmPolicy.ThrowIfNotAllowed(algorithm);
        if (MLKem.IsSupported)
        {
            return MLKem.ImportDecapsulationKey(algorithm, source);
        }
        CryptoKit.ThrowIfUnsupported();
        throw new PlatformNotSupportedException(
            "CryptoKit can't import expanded ML-KEM decapsulation keys. Import the seed instead."
        );
    }

    /// <inheritdoc cref="MLKem.ImportSubjectPublicKeyInfo(ReadOnlySpan{byte})"/>
#if !NET11_0_OR_GREATER
    // Experimental in .NET 10, like the MLKem method it mirrors; stable from .NET 11.
    [Experimental("SYSLIB5006", UrlFormat = "https://aka.ms/dotnet-warnings/{0}")]
#endif
    public static MLKem ImportSubjectPublicKeyInfo(ReadOnlySpan<byte> source)
    {
        if (MLKem.IsSupported)
        {
            return AlgorithmPolicy.Allowed(MLKem.ImportSubjectPublicKeyInfo(source));
        }
        CryptoKit.ThrowIfUnsupported();
        var (oid, publicKey) = KeyFormats.ReadSubjectPublicKeyInfo(source);
        var algorithm = KeyFormats.MLKemAlgorithmFromOid(oid);
        AlgorithmPolicy.ThrowIfNotAllowed(algorithm);
        if (publicKey.Length != algorithm.EncapsulationKeySizeInBytes)
        {
            throw new CryptographicException("The public key has the wrong length.");
        }
        return CryptoKitMLKem.FromPublicKey(algorithm, publicKey);
    }

    /// <inheritdoc cref="MLKem.ImportPkcs8PrivateKey(ReadOnlySpan{byte})"/>
    /// <remarks>CryptoKit-backed keys require the private key to include the seed.</remarks>
#if !NET11_0_OR_GREATER
    // Experimental in .NET 10, like the MLKem method it mirrors; stable from .NET 11.
    [Experimental("SYSLIB5006", UrlFormat = "https://aka.ms/dotnet-warnings/{0}")]
#endif
    public static MLKem ImportPkcs8PrivateKey(ReadOnlySpan<byte> source)
    {
        if (MLKem.IsSupported)
        {
            return AlgorithmPolicy.Allowed(MLKem.ImportPkcs8PrivateKey(source));
        }
        CryptoKit.ThrowIfUnsupported();
        using var key = KeyFormats.ReadPkcs8(source);
        var algorithm = KeyFormats.MLKemAlgorithmFromOid(key.Oid);
        AlgorithmPolicy.ThrowIfNotAllowed(algorithm);
        return CryptoKitMLKem.FromPkcs8(algorithm, key.PrivateKey);
    }

    /// <inheritdoc cref="MLKem.ImportFromPem(ReadOnlySpan{char})"/>
    /// <remarks>Encrypted private keys are only supported where .NET supports ML-KEM.</remarks>
#if !NET11_0_OR_GREATER
    // Experimental in .NET 10, like the MLKem method it mirrors; stable from .NET 11.
    [Experimental("SYSLIB5006", UrlFormat = "https://aka.ms/dotnet-warnings/{0}")]
#endif
    public static MLKem ImportFromPem(ReadOnlySpan<char> source)
    {
        if (MLKem.IsSupported)
        {
            return AlgorithmPolicy.Allowed(MLKem.ImportFromPem(source));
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
