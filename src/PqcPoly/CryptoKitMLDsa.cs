using System.Security.Cryptography;

namespace PqcPoly;

/// <summary>
/// An <see cref="MLDsa"/> backed by CryptoKit. CryptoKit supports ML-DSA-65 and ML-DSA-87, pure
/// signing with a context, and keys held as their 32-byte seed. It has no HashML-DSA, external mu,
/// or expanded private keys, so those operations throw <see cref="PlatformNotSupportedException"/>.
/// </summary>
internal sealed class CryptoKitMLDsa : MLDsa
{
    private readonly int _alg;
    private readonly byte[] _publicKey;
    private readonly byte[]? _seed;

    private CryptoKitMLDsa(MLDsaAlgorithm algorithm, byte[] publicKey, byte[]? seed)
        : base(algorithm)
    {
        _alg = AlgorithmId(algorithm);
        _publicKey = publicKey;
        _seed = seed;
    }

    public static bool Supports(MLDsaAlgorithm algorithm) =>
        algorithm == MLDsaAlgorithm.MLDsa65 || algorithm == MLDsaAlgorithm.MLDsa87;

    public static CryptoKitMLDsa Generate(MLDsaAlgorithm algorithm)
    {
        int alg = AlgorithmId(algorithm);
        var seed = new byte[algorithm.PrivateSeedSizeInBytes];
        var publicKey = new byte[algorithm.PublicKeySizeInBytes];
        CryptoKit.Check(
            CryptoKit.MLDsaGenerate(alg, seed, seed.Length, publicKey, publicKey.Length)
        );
        return new CryptoKitMLDsa(algorithm, publicKey, seed);
    }

    public static CryptoKitMLDsa FromSeed(MLDsaAlgorithm algorithm, ReadOnlySpan<byte> seed)
    {
        int alg = AlgorithmId(algorithm);
        CheckLength(seed, algorithm.PrivateSeedSizeInBytes, "private seed");
        var publicKey = new byte[algorithm.PublicKeySizeInBytes];
        CryptoKit.Check(
            CryptoKit.MLDsaPublicKey(alg, seed, seed.Length, publicKey, publicKey.Length)
        );
        return new CryptoKitMLDsa(algorithm, publicKey, seed.ToArray());
    }

    public static CryptoKitMLDsa FromPublicKey(
        MLDsaAlgorithm algorithm,
        ReadOnlySpan<byte> publicKey
    )
    {
        CheckLength(publicKey, algorithm.PublicKeySizeInBytes, "public key");
        return new CryptoKitMLDsa(algorithm, publicKey.ToArray(), null);
    }

    /// <summary>
    /// Imports a PKCS#8 key. CryptoKit needs the seed. When the key also carries the expanded form,
    /// its leading rho must match the public key derived from the seed.
    /// </summary>
    public static CryptoKitMLDsa FromPkcs8(KeyFormats.PrivateKey key)
    {
        var algorithm = KeyFormats.MLDsaAlgorithmFromOid(key.Oid);
        if (key.Seed is null)
        {
            throw new PlatformNotSupportedException(
                "CryptoKit can only import ML-DSA private keys that include the seed."
            );
        }
        if (key.Seed.Length != algorithm.PrivateSeedSizeInBytes)
        {
            throw new CryptographicException("The private key's seed has the wrong length.");
        }
        var result = FromSeed(algorithm, key.Seed);
        // An expanded private key begins with rho, as does the public key (FIPS 204, Algorithms
        // 22 and 24). The rest of it can't be checked without CryptoKit's expanded key.
        bool expandedMatches =
            key.ExpandedKey is not { } expanded
            || (
                expanded.Length == algorithm.PrivateKeySizeInBytes
                && expanded.AsSpan(0, 32).SequenceEqual(result._publicKey.AsSpan(0, 32))
            );
        bool publicKeyMatches =
            key.PublicKey is not { } publicKey
            || publicKey.AsSpan().SequenceEqual(result._publicKey);
        if (!expandedMatches || !publicKeyMatches)
        {
            result.Dispose();
            throw new CryptographicException(
                "The ML-DSA private key's seed doesn't match its expanded key or public key."
            );
        }
        return result;
    }

    protected override void SignDataCore(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> context,
        Span<byte> destination
    )
    {
        var seed = RequireSeed();
        CryptoKit.Check(
            CryptoKit.MLDsaSign(
                _alg,
                seed,
                seed.Length,
                data,
                data.Length,
                context,
                context.Length,
                destination,
                destination.Length
            )
        );
    }

    protected override bool VerifyDataCore(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> context,
        ReadOnlySpan<byte> signature
    ) =>
        CryptoKit.Check(
            CryptoKit.MLDsaVerify(
                _alg,
                _publicKey,
                _publicKey.Length,
                data,
                data.Length,
                context,
                context.Length,
                signature,
                signature.Length
            )
        );

    protected override void ExportMLDsaPublicKeyCore(Span<byte> destination) =>
        _publicKey.CopyTo(destination);

    protected override void ExportMLDsaPrivateSeedCore(Span<byte> destination) =>
        RequireSeed().CopyTo(destination);

    protected override bool TryExportPkcs8PrivateKeyCore(
        Span<byte> destination,
        out int bytesWritten
    ) =>
        KeyFormats.TryWritePkcs8Seed(
            KeyFormats.Oid(Algorithm),
            RequireSeed(),
            destination,
            out bytesWritten
        );

    protected override void ExportMLDsaPrivateKeyCore(Span<byte> destination) =>
        throw new PlatformNotSupportedException(
            "CryptoKit can't export the expanded ML-DSA private key. Export the seed instead."
        );

    protected override void SignPreHashCore(
        ReadOnlySpan<byte> hash,
        ReadOnlySpan<byte> context,
        string hashAlgorithmOid,
        Span<byte> destination
    ) => throw new PlatformNotSupportedException("CryptoKit doesn't support HashML-DSA.");

    protected override bool VerifyPreHashCore(
        ReadOnlySpan<byte> hash,
        ReadOnlySpan<byte> context,
        string hashAlgorithmOid,
        ReadOnlySpan<byte> signature
    ) => throw new PlatformNotSupportedException("CryptoKit doesn't support HashML-DSA.");

    protected override void SignMuCore(ReadOnlySpan<byte> externalMu, Span<byte> destination) =>
        throw new PlatformNotSupportedException("CryptoKit doesn't support external mu.");

    protected override bool VerifyMuCore(
        ReadOnlySpan<byte> externalMu,
        ReadOnlySpan<byte> signature
    ) => throw new PlatformNotSupportedException("CryptoKit doesn't support external mu.");

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            CryptographicOperations.ZeroMemory(_seed);
        }
        base.Dispose(disposing);
    }

    private byte[] RequireSeed() =>
        _seed ?? throw new CryptographicException("The key has no private key.");

    private static int AlgorithmId(MLDsaAlgorithm algorithm)
    {
        ArgumentNullException.ThrowIfNull(algorithm);
        CryptoKit.ThrowIfUnsupported();
        return algorithm == MLDsaAlgorithm.MLDsa65 ? 65
            : algorithm == MLDsaAlgorithm.MLDsa87 ? 87
            : throw new PlatformNotSupportedException(
                $"CryptoKit doesn't support {algorithm.Name}."
            );
    }

    /// <summary>Like the BCL, raw key imports throw ArgumentException for a wrong length.</summary>
    private static void CheckLength(ReadOnlySpan<byte> value, int expected, string name)
    {
        if (value.Length != expected)
        {
            throw new ArgumentException(
                $"The {name} must be {expected} bytes, but is {value.Length}.",
                "source"
            );
        }
    }
}
