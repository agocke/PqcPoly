using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace PqcPoly;

/// <summary>
/// P/Invokes into the Swift shim over CryptoKit (native/PqcPolyShim.swift). JIT apps load
/// libpqcpoly.dylib; Native AOT apps link it statically (buildTransitive/PqcPoly.targets).
/// </summary>
internal static partial class CryptoKit
{
    private const string Lib = "libpqcpoly";

    public static readonly bool IsSupported =
        OperatingSystem.IsMacOSVersionAtLeast(26) && Available() == 1;

    public static void ThrowIfUnsupported()
    {
        if (!IsSupported)
        {
            throw new PlatformNotSupportedException(
                "ML-DSA and ML-KEM require Windows with ML-DSA/ML-KEM support in CNG, Linux with OpenSSL 3.5 or later, or macOS 26 or later."
            );
        }
    }

    /// <summary>Maps shim return codes to exceptions. Returns true for 1 and false for 0.</summary>
    public static bool Check(int result) =>
        result switch
        {
            1 => true,
            0 => false,
            -2 => throw new PlatformNotSupportedException(
                "The operation is not supported by CryptoKit on this OS version."
            ),
            _ => throw new CryptographicException("CryptoKit operation failed."),
        };

    [LibraryImport(Lib, EntryPoint = "pqcpoly_available")]
    private static partial int Available();

    [LibraryImport(Lib, EntryPoint = "pqcpoly_mldsa_generate")]
    public static partial int MLDsaGenerate(
        int alg,
        Span<byte> seed,
        nint seedLength,
        Span<byte> publicKey,
        nint publicKeyLength
    );

    [LibraryImport(Lib, EntryPoint = "pqcpoly_mldsa_public_key")]
    public static partial int MLDsaPublicKey(
        int alg,
        ReadOnlySpan<byte> seed,
        nint seedLength,
        Span<byte> publicKey,
        nint publicKeyLength
    );

    [LibraryImport(Lib, EntryPoint = "pqcpoly_mldsa_sign")]
    public static partial int MLDsaSign(
        int alg,
        ReadOnlySpan<byte> seed,
        nint seedLength,
        ReadOnlySpan<byte> data,
        nint dataLength,
        ReadOnlySpan<byte> context,
        nint contextLength,
        Span<byte> signature,
        nint signatureLength
    );

    [LibraryImport(Lib, EntryPoint = "pqcpoly_mldsa_verify")]
    public static partial int MLDsaVerify(
        int alg,
        ReadOnlySpan<byte> publicKey,
        nint publicKeyLength,
        ReadOnlySpan<byte> data,
        nint dataLength,
        ReadOnlySpan<byte> context,
        nint contextLength,
        ReadOnlySpan<byte> signature,
        nint signatureLength
    );

    [LibraryImport(Lib, EntryPoint = "pqcpoly_mlkem_generate")]
    public static partial int MLKemGenerate(
        int alg,
        Span<byte> seed,
        nint seedLength,
        Span<byte> publicKey,
        nint publicKeyLength
    );

    [LibraryImport(Lib, EntryPoint = "pqcpoly_mlkem_public_key")]
    public static partial int MLKemPublicKey(
        int alg,
        ReadOnlySpan<byte> seed,
        nint seedLength,
        Span<byte> publicKey,
        nint publicKeyLength
    );

    [LibraryImport(Lib, EntryPoint = "pqcpoly_mlkem_encapsulate")]
    public static partial int MLKemEncapsulate(
        int alg,
        ReadOnlySpan<byte> publicKey,
        nint publicKeyLength,
        Span<byte> ciphertext,
        nint ciphertextLength,
        Span<byte> sharedSecret,
        nint sharedSecretLength
    );

    [LibraryImport(Lib, EntryPoint = "pqcpoly_mlkem_decapsulate")]
    public static partial int MLKemDecapsulate(
        int alg,
        ReadOnlySpan<byte> seed,
        nint seedLength,
        ReadOnlySpan<byte> ciphertext,
        nint ciphertextLength,
        Span<byte> sharedSecret,
        nint sharedSecretLength
    );
}
