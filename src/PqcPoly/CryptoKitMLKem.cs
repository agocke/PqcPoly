using System.Security.Cryptography;

namespace PqcPoly;

/// <summary>
/// An <see cref="MLKem"/> backed by CryptoKit. CryptoKit supports ML-KEM-768 and ML-KEM-1024, with
/// private keys held as their 64-byte seed (d || z). It can't import or export the expanded
/// decapsulation key, so those operations throw <see cref="PlatformNotSupportedException"/>.
/// </summary>
internal sealed class CryptoKitMLKem : MLKem
{
    private readonly int _alg;
    private readonly byte[] _publicKey;
    private readonly byte[]? _seed;

    private CryptoKitMLKem(MLKemAlgorithm algorithm, byte[] publicKey, byte[]? seed)
        : base(algorithm)
    {
        _alg = AlgorithmId(algorithm);
        _publicKey = publicKey;
        _seed = seed;
    }

    public static bool Supports(MLKemAlgorithm algorithm) =>
        algorithm == MLKemAlgorithm.MLKem768 || algorithm == MLKemAlgorithm.MLKem1024;

    public static CryptoKitMLKem Generate(MLKemAlgorithm algorithm)
    {
        int alg = AlgorithmId(algorithm);
        var seed = new byte[algorithm.PrivateSeedSizeInBytes];
        var publicKey = new byte[algorithm.EncapsulationKeySizeInBytes];
        CryptoKit.Check(
            CryptoKit.MLKemGenerate(alg, seed, seed.Length, publicKey, publicKey.Length)
        );
        return new CryptoKitMLKem(algorithm, publicKey, seed);
    }

    public static CryptoKitMLKem FromSeed(MLKemAlgorithm algorithm, ReadOnlySpan<byte> seed)
    {
        int alg = AlgorithmId(algorithm);
        CheckLength(seed, algorithm.PrivateSeedSizeInBytes, "private seed");
        var publicKey = new byte[algorithm.EncapsulationKeySizeInBytes];
        CryptoKit.Check(
            CryptoKit.MLKemPublicKey(alg, seed, seed.Length, publicKey, publicKey.Length)
        );
        return new CryptoKitMLKem(algorithm, publicKey, seed.ToArray());
    }

    /// <summary>
    /// Imports an encapsulation key, applying the FIPS 203 (section 7.2) type and modulus checks.
    /// CryptoKit only checks the length, so the modulus check is done here.
    /// </summary>
    public static CryptoKitMLKem FromPublicKey(
        MLKemAlgorithm algorithm,
        ReadOnlySpan<byte> publicKey
    )
    {
        AlgorithmId(algorithm);
        CheckLength(publicKey, algorithm.EncapsulationKeySizeInBytes, "encapsulation key");
        if (!CoefficientsAreReduced(publicKey[..^32]))
        {
            throw new CryptographicException("The ML-KEM encapsulation key is invalid.");
        }
        return new CryptoKitMLKem(algorithm, publicKey.ToArray(), null);
    }

    /// <summary>
    /// The modulus check: <c>ByteEncode12(ByteDecode12(t))</c> must equal <c>t</c>, which holds
    /// exactly when every 12-bit coefficient is less than q = 3329.
    /// </summary>
    private static bool CoefficientsAreReduced(ReadOnlySpan<byte> t)
    {
        const int q = 3329;
        for (int i = 0; i < t.Length; i += 3)
        {
            int c0 = t[i] | ((t[i + 1] & 0x0F) << 8);
            int c1 = (t[i + 1] >> 4) | (t[i + 2] << 4);
            if (c0 >= q || c1 >= q)
            {
                return false;
            }
        }
        return true;
    }

    /// <summary>
    /// Imports a PKCS#8 key. CryptoKit needs the seed. When the key also carries the expanded form,
    /// the encapsulation key and z inside it must match the seed.
    /// </summary>
    public static CryptoKitMLKem FromPkcs8(KeyFormats.PrivateKey key)
    {
        var algorithm = KeyFormats.MLKemAlgorithmFromOid(key.Oid);
        if (key.Seed is null)
        {
            throw new PlatformNotSupportedException(
                "CryptoKit can only import ML-KEM private keys that include the seed."
            );
        }
        if (key.Seed.Length != algorithm.PrivateSeedSizeInBytes)
        {
            throw new CryptographicException("The private key's seed has the wrong length.");
        }
        var result = FromSeed(algorithm, key.Seed);
        // dk = dk_pke || ek || H(ek) || z (FIPS 203, Algorithm 16), and the seed is d || z. The ek
        // and z parts are checked against the seed; dk_pke can't be without CryptoKit's dk.
        int ekLength = result._publicKey.Length;
        bool expandedMatches =
            key.ExpandedKey is not { } expanded
            || (
                expanded.Length == algorithm.DecapsulationKeySizeInBytes
                && expanded
                    .AsSpan(expanded.Length - ekLength - 64, ekLength)
                    .SequenceEqual(result._publicKey)
                && expanded.AsSpan(^32).SequenceEqual(key.Seed.AsSpan(32))
            );
        bool publicKeyMatches =
            key.PublicKey is not { } publicKey
            || publicKey.AsSpan().SequenceEqual(result._publicKey);
        if (!expandedMatches || !publicKeyMatches)
        {
            result.Dispose();
            throw new CryptographicException(
                "The ML-KEM private key's seed doesn't match its expanded key or public key."
            );
        }
        return result;
    }

    protected override void EncapsulateCore(Span<byte> ciphertext, Span<byte> sharedSecret) =>
        CryptoKit.Check(
            CryptoKit.MLKemEncapsulate(
                _alg,
                _publicKey,
                _publicKey.Length,
                ciphertext,
                ciphertext.Length,
                sharedSecret,
                sharedSecret.Length
            )
        );

    protected override void DecapsulateCore(ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret)
    {
        var seed = RequireSeed();
        CryptoKit.Check(
            CryptoKit.MLKemDecapsulate(
                _alg,
                seed,
                seed.Length,
                ciphertext,
                ciphertext.Length,
                sharedSecret,
                sharedSecret.Length
            )
        );
    }

    protected override void ExportEncapsulationKeyCore(Span<byte> destination) =>
        _publicKey.CopyTo(destination);

    protected override void ExportPrivateSeedCore(Span<byte> destination) =>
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

    protected override void ExportDecapsulationKeyCore(Span<byte> destination) =>
        throw new PlatformNotSupportedException(
            "CryptoKit can't export the expanded ML-KEM decapsulation key. Export the seed instead."
        );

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

    private static int AlgorithmId(MLKemAlgorithm algorithm)
    {
        ArgumentNullException.ThrowIfNull(algorithm);
        CryptoKit.ThrowIfUnsupported();
        return algorithm == MLKemAlgorithm.MLKem768 ? 768
            : algorithm == MLKemAlgorithm.MLKem1024 ? 1024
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
