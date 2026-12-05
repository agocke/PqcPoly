using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;

namespace PqcPoly;

/// <summary>
/// Creates <see cref="CompositeMLDsa"/> keys on any platform that has ML-DSA. Where .NET supports
/// Composite ML-DSA (<see cref="CompositeMLDsa.IsSupported"/>), each method calls the matching
/// static method on <see cref="CompositeMLDsa"/>. Otherwise, where <see cref="PlatformMLDsa"/>
/// supports ML-DSA (including macOS 26 or later through CryptoKit), it returns a
/// <see cref="CompositeMLDsa"/> built from a <see cref="PlatformMLDsa"/> key and an
/// <see cref="ECDsa"/> key, with the same encodings as .NET's. Anywhere else, every method throws
/// <see cref="PlatformNotSupportedException"/>.
/// <para>
/// On every platform, only <see cref="CompositeMLDsaAlgorithm.MLDsa87WithECDsaP384"/> and
/// <see cref="CompositeMLDsaAlgorithm.MLDsa87WithECDsaP521"/> are supported, following NSA advisory
/// PP-26-4956: other algorithms throw <see cref="PlatformNotSupportedException"/>, even where .NET
/// supports them. Where .NET supports Composite ML-DSA but not one of these, that one is unsupported
/// too: on .NET 11, .NET uses Windows' CNG, which doesn't support
/// <see cref="CompositeMLDsaAlgorithm.MLDsa87WithECDsaP521"/>.
/// </para>
/// </summary>
/// <remarks>
/// <see cref="CompositeMLDsa"/> is experimental in .NET (SYSLIB5006), and so is this class.
/// Encrypted PKCS#8 keys are only supported where .NET supports Composite ML-DSA.
/// </remarks>
[Experimental("SYSLIB5006", UrlFormat = "https://aka.ms/dotnet-warnings/{0}")]
public static class PlatformCompositeMLDsa
{
    /// <summary>Whether Composite ML-DSA is available on this platform.</summary>
    public static bool IsSupported => CompositeMLDsa.IsSupported || PlatformMLDsa.IsSupported;

    /// <summary>Whether this platform supports the given Composite ML-DSA algorithm.</summary>
    public static bool IsAlgorithmSupported(CompositeMLDsaAlgorithm algorithm) =>
        AlgorithmPolicy.IsAllowed(algorithm)
        && (
            CompositeMLDsa.IsSupported
                ? CompositeMLDsa.IsAlgorithmSupported(algorithm)
                : PlatformMLDsa.IsSupported
        );

    /// <inheritdoc cref="CompositeMLDsa.GenerateKey(CompositeMLDsaAlgorithm)"/>
    public static CompositeMLDsa GenerateKey(CompositeMLDsaAlgorithm algorithm)
    {
        AlgorithmPolicy.ThrowIfNotAllowed(algorithm);
        if (CompositeMLDsa.IsSupported)
        {
            return CompositeMLDsa.GenerateKey(algorithm);
        }
        ThrowIfUnsupported();
        return ManagedCompositeMLDsa.Generate(algorithm);
    }

    /// <inheritdoc cref="CompositeMLDsa.ImportCompositeMLDsaPublicKey(CompositeMLDsaAlgorithm, ReadOnlySpan{byte})"/>
    public static CompositeMLDsa ImportCompositeMLDsaPublicKey(
        CompositeMLDsaAlgorithm algorithm,
        ReadOnlySpan<byte> source
    )
    {
        AlgorithmPolicy.ThrowIfNotAllowed(algorithm);
        if (CompositeMLDsa.IsSupported)
        {
            return CompositeMLDsa.ImportCompositeMLDsaPublicKey(algorithm, source);
        }
        ThrowIfUnsupported();
        return ManagedCompositeMLDsa.FromPublicKey(algorithm, source);
    }

    /// <inheritdoc cref="CompositeMLDsa.ImportCompositeMLDsaPrivateKey(CompositeMLDsaAlgorithm, ReadOnlySpan{byte})"/>
    public static CompositeMLDsa ImportCompositeMLDsaPrivateKey(
        CompositeMLDsaAlgorithm algorithm,
        ReadOnlySpan<byte> source
    )
    {
        AlgorithmPolicy.ThrowIfNotAllowed(algorithm);
        if (CompositeMLDsa.IsSupported)
        {
            return CompositeMLDsa.ImportCompositeMLDsaPrivateKey(algorithm, source);
        }
        ThrowIfUnsupported();
        return ManagedCompositeMLDsa.FromPrivateKey(algorithm, source);
    }

    /// <inheritdoc cref="CompositeMLDsa.ImportSubjectPublicKeyInfo(ReadOnlySpan{byte})"/>
    public static CompositeMLDsa ImportSubjectPublicKeyInfo(ReadOnlySpan<byte> source)
    {
        if (CompositeMLDsa.IsSupported)
        {
            return AlgorithmPolicy.Allowed(CompositeMLDsa.ImportSubjectPublicKeyInfo(source));
        }
        ThrowIfUnsupported();
        return ManagedCompositeMLDsa.FromSubjectPublicKeyInfo(source);
    }

    /// <inheritdoc cref="CompositeMLDsa.ImportPkcs8PrivateKey(ReadOnlySpan{byte})"/>
    public static CompositeMLDsa ImportPkcs8PrivateKey(ReadOnlySpan<byte> source)
    {
        if (CompositeMLDsa.IsSupported)
        {
            return AlgorithmPolicy.Allowed(CompositeMLDsa.ImportPkcs8PrivateKey(source));
        }
        ThrowIfUnsupported();
        return ManagedCompositeMLDsa.FromPkcs8(source);
    }

    /// <inheritdoc cref="CompositeMLDsa.ImportFromPem(ReadOnlySpan{char})"/>
    public static CompositeMLDsa ImportFromPem(ReadOnlySpan<char> source)
    {
        if (CompositeMLDsa.IsSupported)
        {
            return AlgorithmPolicy.Allowed(CompositeMLDsa.ImportFromPem(source));
        }
        ThrowIfUnsupported();
        var (label, der) = KeyFormats.ReadPem(source);
        using (der)
        {
            return label == KeyFormats.PublicKeyLabel
                ? ManagedCompositeMLDsa.FromSubjectPublicKeyInfo(der.Span)
                : ManagedCompositeMLDsa.FromPkcs8(der.Span);
        }
    }

    private static void ThrowIfUnsupported()
    {
        if (!PlatformMLDsa.IsSupported)
        {
            throw new PlatformNotSupportedException(
                "Composite ML-DSA requires ML-DSA: Windows with ML-DSA support in CNG, Linux with OpenSSL 3.5 or later, or macOS 26 or later."
            );
        }
    }
}
