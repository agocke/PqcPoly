using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;

namespace PqcPoly;

/// <summary>
/// Key encodings for the backends that .NET's own import and export methods don't cover: CryptoKit
/// ML-DSA and ML-KEM, and the managed Composite ML-DSA. The containers (SubjectPublicKeyInfo,
/// PKCS#8, PEM) are decoded and encoded by .NET. The only format read here is the ML-DSA/ML-KEM
/// private key inside PKCS#8 (RFC 9881, RFC 9935), because .NET only decodes it where it supports
/// the algorithm.
/// </summary>
internal static class KeyFormats
{
    public const string PublicKeyLabel = "PUBLIC KEY";
    public const string PrivateKeyLabel = "PRIVATE KEY";

    public static string Oid(MLDsaAlgorithm algorithm) =>
        algorithm == MLDsaAlgorithm.MLDsa44 ? "2.16.840.1.101.3.4.3.17"
        : algorithm == MLDsaAlgorithm.MLDsa65 ? "2.16.840.1.101.3.4.3.18"
        : algorithm == MLDsaAlgorithm.MLDsa87 ? "2.16.840.1.101.3.4.3.19"
        : throw new CryptographicException($"Unknown ML-DSA algorithm {algorithm.Name}.");

    public static string Oid(MLKemAlgorithm algorithm) =>
        algorithm == MLKemAlgorithm.MLKem512 ? "2.16.840.1.101.3.4.4.1"
        : algorithm == MLKemAlgorithm.MLKem768 ? "2.16.840.1.101.3.4.4.2"
        : algorithm == MLKemAlgorithm.MLKem1024 ? "2.16.840.1.101.3.4.4.3"
        : throw new CryptographicException($"Unknown ML-KEM algorithm {algorithm.Name}.");

    public static MLDsaAlgorithm MLDsaAlgorithmFromOid(string oid) =>
        oid switch
        {
            "2.16.840.1.101.3.4.3.17" => MLDsaAlgorithm.MLDsa44,
            "2.16.840.1.101.3.4.3.18" => MLDsaAlgorithm.MLDsa65,
            "2.16.840.1.101.3.4.3.19" => MLDsaAlgorithm.MLDsa87,
            _ => throw new CryptographicException($"The key's algorithm ({oid}) is not ML-DSA."),
        };

    public static MLKemAlgorithm MLKemAlgorithmFromOid(string oid) =>
        oid switch
        {
            "2.16.840.1.101.3.4.4.1" => MLKemAlgorithm.MLKem512,
            "2.16.840.1.101.3.4.4.2" => MLKemAlgorithm.MLKem768,
            "2.16.840.1.101.3.4.4.3" => MLKemAlgorithm.MLKem1024,
            _ => throw new CryptographicException($"The key's algorithm ({oid}) is not ML-KEM."),
        };

    /// <summary>
    /// Maps every Composite ML-DSA OID (draft-ietf-lamps-pq-composite-sigs-12) to its algorithm, so
    /// that keys for algorithms PqcPoly doesn't allow are recognized and refused by AlgorithmPolicy.
    /// </summary>
    public static CompositeMLDsaAlgorithm CompositeMLDsaAlgorithmFromOid(string oid) =>
        oid switch
        {
            "1.3.6.1.5.5.7.6.37" => CompositeMLDsaAlgorithm.MLDsa44WithRSA2048Pss,
            "1.3.6.1.5.5.7.6.38" => CompositeMLDsaAlgorithm.MLDsa44WithRSA2048Pkcs15,
            "1.3.6.1.5.5.7.6.39" => CompositeMLDsaAlgorithm.MLDsa44WithEd25519,
            "1.3.6.1.5.5.7.6.40" => CompositeMLDsaAlgorithm.MLDsa44WithECDsaP256,
            "1.3.6.1.5.5.7.6.41" => CompositeMLDsaAlgorithm.MLDsa65WithRSA3072Pss,
            "1.3.6.1.5.5.7.6.42" => CompositeMLDsaAlgorithm.MLDsa65WithRSA3072Pkcs15,
            "1.3.6.1.5.5.7.6.43" => CompositeMLDsaAlgorithm.MLDsa65WithRSA4096Pss,
            "1.3.6.1.5.5.7.6.44" => CompositeMLDsaAlgorithm.MLDsa65WithRSA4096Pkcs15,
            "1.3.6.1.5.5.7.6.45" => CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256,
            "1.3.6.1.5.5.7.6.46" => CompositeMLDsaAlgorithm.MLDsa65WithECDsaP384,
            "1.3.6.1.5.5.7.6.47" => CompositeMLDsaAlgorithm.MLDsa65WithECDsaBrainpoolP256r1,
            "1.3.6.1.5.5.7.6.48" => CompositeMLDsaAlgorithm.MLDsa65WithEd25519,
            "1.3.6.1.5.5.7.6.49" => CompositeMLDsaAlgorithm.MLDsa87WithECDsaP384,
            "1.3.6.1.5.5.7.6.50" => CompositeMLDsaAlgorithm.MLDsa87WithECDsaBrainpoolP384r1,
            "1.3.6.1.5.5.7.6.51" => CompositeMLDsaAlgorithm.MLDsa87WithEd448,
            "1.3.6.1.5.5.7.6.52" => CompositeMLDsaAlgorithm.MLDsa87WithRSA3072Pss,
            "1.3.6.1.5.5.7.6.53" => CompositeMLDsaAlgorithm.MLDsa87WithRSA4096Pss,
            "1.3.6.1.5.5.7.6.54" => CompositeMLDsaAlgorithm.MLDsa87WithECDsaP521,
            _ => throw new CryptographicException(
                $"The key's algorithm ({oid}) is not Composite ML-DSA."
            ),
        };

    /// <summary>
    /// Reads a SubjectPublicKeyInfo with .NET's decoder, returning the algorithm OID and the raw
    /// public key.
    /// </summary>
    public static (string Oid, byte[] PublicKey) ReadSubjectPublicKeyInfo(ReadOnlySpan<byte> source)
    {
        PublicKey key = PublicKey.CreateFromSubjectPublicKeyInfo(source, out int bytesRead);
        if (bytesRead != source.Length)
        {
            throw new CryptographicException("Unexpected data follows the SubjectPublicKeyInfo.");
        }
        ThrowIfParameters(key.EncodedParameters?.RawData);
        return (key.Oid.Value!, key.EncodedKeyValue.RawData);
    }

    /// <summary>
    /// A PKCS#8 key decoded by .NET's <see cref="Pkcs8PrivateKeyInfo"/>. PrivateKey is a slice of a
    /// pinned copy of the encoded key, which Dispose zeroes.
    /// </summary>
    public sealed class Pkcs8Key(byte[] encoded, string oid, ReadOnlyMemory<byte> privateKey)
        : IDisposable
    {
        public string Oid { get; } = oid;
        public ReadOnlyMemory<byte> PrivateKey { get; } = privateKey;

        public void Dispose() => CryptographicOperations.ZeroMemory(encoded);
    }

    public static Pkcs8Key ReadPkcs8(ReadOnlySpan<byte> source)
    {
        byte[] encoded = SecretArray.Copy(source);
        try
        {
            // skipCopy: PrivateKeyBytes is a slice of encoded, so the key isn't copied again.
            var info = Pkcs8PrivateKeyInfo.Decode(encoded, out int bytesRead, skipCopy: true);
            if (bytesRead != encoded.Length)
            {
                throw new CryptographicException("Unexpected data follows the PKCS#8 key.");
            }
            ThrowIfParameters(info.AlgorithmParameters?.ToArray());
            return new Pkcs8Key(encoded, info.AlgorithmId.Value!, info.PrivateKeyBytes);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(encoded);
            throw;
        }
    }

    /// <summary>
    /// Reads the ML-DSA/ML-KEM private key from a PKCS#8 key: the CHOICE of
    /// <c>seed [0] IMPLICIT OCTET STRING</c>, <c>expandedKey OCTET STRING</c>, or
    /// <c>both SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING }</c>. The results are slices
    /// of <paramref name="privateKey"/>.
    /// </summary>
    public static (
        ReadOnlyMemory<byte>? Seed,
        ReadOnlyMemory<byte>? ExpandedKey
    ) ReadSeedOrExpandedKey(ReadOnlyMemory<byte> privateKey)
    {
        try
        {
            var reader = new AsnReader(privateKey, AsnEncodingRules.DER);
            var seedTag = new Asn1Tag(TagClass.ContextSpecific, 0);
            Asn1Tag tag = reader.PeekTag();
            ReadOnlyMemory<byte>? seed = null;
            ReadOnlyMemory<byte>? expandedKey = null;
            if (tag.HasSameClassAndValue(seedTag))
            {
                seed = ReadOctetString(reader, seedTag);
            }
            else if (tag.HasSameClassAndValue(Asn1Tag.PrimitiveOctetString))
            {
                expandedKey = ReadOctetString(reader);
            }
            else
            {
                var both = reader.ReadSequence();
                seed = ReadOctetString(both);
                expandedKey = ReadOctetString(both);
                both.ThrowIfNotEmpty();
            }
            reader.ThrowIfNotEmpty();
            return (seed, expandedKey);
        }
        catch (AsnContentException e)
        {
            throw new CryptographicException(
                "The private key is not a valid ML-DSA or ML-KEM private key.",
                e
            );
        }
    }

    /// <summary>
    /// Writes a PKCS#8 key with .NET's <see cref="Pkcs8PrivateKeyInfo"/>. The caller zeroes
    /// <paramref name="privateKey"/>.
    /// </summary>
    public static bool TryWritePkcs8(
        string oid,
        ReadOnlyMemory<byte> privateKey,
        Span<byte> destination,
        out int bytesWritten
    )
    {
        var info = new Pkcs8PrivateKeyInfo(
            new Oid(oid, null),
            algorithmParameters: null,
            privateKey,
            skipCopies: true
        );
        return info.TryEncode(destination, out bytesWritten);
    }

    /// <summary>Writes a PKCS#8 ML-DSA/ML-KEM key holding only the seed.</summary>
    public static bool TryWritePkcs8Seed(
        string oid,
        ReadOnlySpan<byte> seed,
        Span<byte> destination,
        out int bytesWritten
    )
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        byte[]? choice = null;
        try
        {
            writer.WriteOctetString(seed, new Asn1Tag(TagClass.ContextSpecific, 0));
            choice = SecretArray.Allocate(writer.GetEncodedLength());
            writer.Encode(choice);
            return TryWritePkcs8(oid, choice, destination, out bytesWritten);
        }
        finally
        {
            // Reset zeroes the writer's buffer.
            writer.Reset();
            CryptographicOperations.ZeroMemory(choice);
        }
    }

    /// <summary>
    /// Finds the single PUBLIC KEY or PRIVATE KEY in PEM text, ignoring other labels, as the BCL's
    /// ImportFromPem does.
    /// </summary>
    public static (string Label, byte[] Der) ReadPem(ReadOnlySpan<char> source)
    {
        string? label = null;
        ReadOnlySpan<char> base64 = default;
        int length = 0;
        while (PemEncoding.TryFind(source, out PemFields fields))
        {
            var found = source[fields.Label];
            if (found.SequenceEqual("ENCRYPTED PRIVATE KEY"))
            {
                throw new ArgumentException(
                    "Encrypted private keys are not supported on this platform.",
                    nameof(source)
                );
            }
            if (found.SequenceEqual(PublicKeyLabel) || found.SequenceEqual(PrivateKeyLabel))
            {
                if (label is not null)
                {
                    throw new ArgumentException(
                        "The input contains multiple keys.",
                        nameof(source)
                    );
                }
                label = found.ToString();
                base64 = source[fields.Base64Data];
                length = fields.DecodedDataLength;
            }
            source = source[fields.Location.End..];
        }
        if (label is null)
        {
            throw new ArgumentException("No PUBLIC KEY or PRIVATE KEY was found.", nameof(source));
        }
        // The key may be private: decode it into a secret array, which the caller zeroes.
        byte[] der = SecretArray.Allocate(length);
        if (!Convert.TryFromBase64Chars(base64, der, out int written) || written != length)
        {
            throw new ArgumentException("The PEM data is not valid base64.", nameof(source));
        }
        return (label, der);
    }

    // DER octet strings are primitive, so the contents are a slice of the input rather than a copy.
    private static ReadOnlyMemory<byte> ReadOctetString(AsnReader reader, Asn1Tag? tag = null) =>
        reader.TryReadPrimitiveOctetString(out ReadOnlyMemory<byte> contents, tag)
            ? contents
            : throw new AsnContentException();

    // RFC 9881, RFC 9935, and the Composite ML-DSA draft: the AlgorithmIdentifier's parameters MUST
    // be absent.
    private static void ThrowIfParameters(byte[]? parameters)
    {
        if (parameters is { Length: > 0 })
        {
            throw new CryptographicException("The key's algorithm parameters must be absent.");
        }
    }
}
