using System.Formats.Asn1;
using System.Security.Cryptography;

namespace PqcPoly;

/// <summary>
/// SubjectPublicKeyInfo and PKCS#8 encodings for ML-DSA (RFC 9881) and ML-KEM (RFC 9935), for
/// platforms where the BCL's own import methods throw PlatformNotSupportedException.
/// </summary>
internal static class KeyFormats
{
    public const string PublicKeyLabel = "PUBLIC KEY";
    public const string PrivateKeyLabel = "PRIVATE KEY";

    /// <summary>
    /// A parsed PKCS#8 ML-DSA/ML-KEM private key. Either or both of Seed and ExpandedKey are set.
    /// PublicKey is the optional public key of a version 2 (OneAsymmetricKey) encoding. Dispose
    /// zeroes the private key material.
    /// </summary>
    public sealed record PrivateKey(
        string Oid,
        byte[]? Seed,
        byte[]? ExpandedKey,
        byte[]? PublicKey
    ) : IDisposable
    {
        public void Dispose()
        {
            CryptographicOperations.ZeroMemory(Seed);
            CryptographicOperations.ZeroMemory(ExpandedKey);
        }
    }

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

    /// <summary>Reads a SubjectPublicKeyInfo, returning the algorithm OID and the raw public key.</summary>
    public static (string Oid, byte[] PublicKey) ReadSubjectPublicKeyInfo(ReadOnlySpan<byte> source)
    {
        try
        {
            var reader = new AsnReader(source.ToArray(), AsnEncodingRules.DER);
            var spki = reader.ReadSequence();
            reader.ThrowIfNotEmpty();
            string oid = ReadAlgorithmIdentifier(spki);
            byte[] key = spki.ReadBitString(out int unusedBits);
            spki.ThrowIfNotEmpty();
            if (unusedBits != 0)
            {
                throw new CryptographicException("The public key is not a whole number of bytes.");
            }
            return (oid, key);
        }
        catch (AsnContentException e)
        {
            throw new CryptographicException(
                "The public key is not a valid SubjectPublicKeyInfo.",
                e
            );
        }
    }

    /// <summary>
    /// A PKCS#8 key's algorithm OID, the contents of its privateKey OCTET STRING, and the public key
    /// of a version 2 (OneAsymmetricKey) encoding, if present. Dispose zeroes PrivateKey.
    /// </summary>
    public sealed record PrivateKeyInfo(string Oid, byte[] PrivateKey, byte[]? PublicKey)
        : IDisposable
    {
        public void Dispose() => CryptographicOperations.ZeroMemory(PrivateKey);
    }

    /// <summary>
    /// Reads a PKCS#8 PrivateKeyInfo (version 1) or OneAsymmetricKey (version 2, RFC 5958).
    /// </summary>
    public static PrivateKeyInfo ReadPrivateKeyInfo(ReadOnlySpan<byte> source)
    {
        byte[] copy = source.ToArray();
        byte[]? privateKey = null;
        try
        {
            var reader = new AsnReader(copy, AsnEncodingRules.DER);
            var info = reader.ReadSequence();
            reader.ThrowIfNotEmpty();
            // Version 0 is PKCS#8 v1; version 1 is OneAsymmetricKey (v2), which may add a public key.
            if (!info.TryReadInt32(out int version) || version is not (0 or 1))
            {
                throw new CryptographicException("Unsupported PKCS#8 version.");
            }
            string oid = ReadAlgorithmIdentifier(info);
            privateKey = info.ReadOctetString();
            // Attributes are allowed and ignored. Nothing else may follow but a v2 public key.
            var attributesTag = new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true);
            if (info.HasData && info.PeekTag() == attributesTag)
            {
                info.ReadEncodedValue();
            }
            byte[]? publicKey = null;
            var publicKeyTag = new Asn1Tag(TagClass.ContextSpecific, 1);
            if (version == 1 && info.HasData && info.PeekTag().HasSameClassAndValue(publicKeyTag))
            {
                publicKey = info.ReadBitString(out int unusedBits, publicKeyTag);
                if (unusedBits != 0)
                {
                    throw new CryptographicException(
                        "The public key is not a whole number of bytes."
                    );
                }
            }
            info.ThrowIfNotEmpty();
            var result = new PrivateKeyInfo(oid, privateKey, publicKey);
            privateKey = null; // Owned by result now.
            return result;
        }
        catch (AsnContentException e)
        {
            throw new CryptographicException("The private key is not a valid PKCS#8 key.", e);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(copy);
            CryptographicOperations.ZeroMemory(privateKey);
        }
    }

    /// <summary>
    /// Reads a PKCS#8 key whose private key is the ML-DSA/ML-KEM CHOICE of
    /// <c>seed [0] IMPLICIT OCTET STRING</c>, <c>expandedKey OCTET STRING</c>, or
    /// <c>both SEQUENCE { seed, expandedKey }</c>.
    /// </summary>
    public static PrivateKey ReadPkcs8(ReadOnlySpan<byte> source)
    {
        using var info = ReadPrivateKeyInfo(source);
        try
        {
            var choice = new AsnReader(info.PrivateKey, AsnEncodingRules.DER);
            Asn1Tag tag = choice.PeekTag();
            PrivateKey result;
            if (tag.HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0)))
            {
                result = new PrivateKey(
                    info.Oid,
                    choice.ReadOctetString(new Asn1Tag(TagClass.ContextSpecific, 0)),
                    null,
                    info.PublicKey
                );
            }
            else if (tag.HasSameClassAndValue(Asn1Tag.PrimitiveOctetString))
            {
                result = new PrivateKey(info.Oid, null, choice.ReadOctetString(), info.PublicKey);
            }
            else
            {
                var both = choice.ReadSequence();
                result = new PrivateKey(
                    info.Oid,
                    both.ReadOctetString(),
                    both.ReadOctetString(),
                    info.PublicKey
                );
                both.ThrowIfNotEmpty();
            }
            choice.ThrowIfNotEmpty();
            return result;
        }
        catch (AsnContentException e)
        {
            throw new CryptographicException(
                "The private key is not a valid PKCS#8 ML-DSA or ML-KEM key.",
                e
            );
        }
    }

    /// <summary>Writes a PKCS#8 PrivateKeyInfo whose privateKey OCTET STRING holds <paramref name="privateKey"/>.</summary>
    public static bool TryWritePkcs8(
        string oid,
        ReadOnlySpan<byte> privateKey,
        Span<byte> destination,
        out int bytesWritten
    )
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        try
        {
            using (writer.PushSequence())
            {
                writer.WriteInteger(0);
                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(oid);
                }
                writer.WriteOctetString(privateKey);
            }
            return writer.TryEncode(destination, out bytesWritten);
        }
        finally
        {
            // Reset zeroes the writer's buffer, which holds the private key.
            writer.Reset();
        }
    }

    /// <summary>Writes a PKCS#8 PrivateKeyInfo holding only the ML-DSA/ML-KEM seed.</summary>
    public static bool TryWritePkcs8Seed(
        string oid,
        ReadOnlySpan<byte> seed,
        Span<byte> destination,
        out int bytesWritten
    )
    {
        // seed [0] IMPLICIT OCTET STRING, at most 64 bytes, so a one-byte length.
        Span<byte> choice = stackalloc byte[2 + seed.Length];
        try
        {
            choice[0] = 0x80;
            choice[1] = (byte)seed.Length;
            seed.CopyTo(choice[2..]);
            return TryWritePkcs8(oid, choice, destination, out bytesWritten);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(choice);
        }
    }

    /// <summary>
    /// Finds the single PUBLIC KEY or PRIVATE KEY in PEM text, ignoring other labels, as the BCL's
    /// ImportFromPem does.
    /// </summary>
    public static (string Label, byte[] Der) ReadPem(ReadOnlySpan<char> source)
    {
        (string Label, byte[] Der)? found = null;
        while (PemEncoding.TryFind(source, out PemFields fields))
        {
            var label = source[fields.Label];
            if (label.SequenceEqual("ENCRYPTED PRIVATE KEY"))
            {
                throw new ArgumentException(
                    "Encrypted private keys are not supported on this platform.",
                    nameof(source)
                );
            }
            if (label.SequenceEqual(PublicKeyLabel) || label.SequenceEqual(PrivateKeyLabel))
            {
                if (found is not null)
                {
                    throw new ArgumentException(
                        "The input contains multiple keys.",
                        nameof(source)
                    );
                }
                found = (
                    label.ToString(),
                    Convert.FromBase64String(source[fields.Base64Data].ToString())
                );
            }
            source = source[fields.Location.End..];
        }
        return found
            ?? throw new ArgumentException(
                "No PUBLIC KEY or PRIVATE KEY was found.",
                nameof(source)
            );
    }

    private static string ReadAlgorithmIdentifier(AsnReader reader)
    {
        var algorithm = reader.ReadSequence();
        string oid = algorithm.ReadObjectIdentifier();
        // RFC 9881 and RFC 9935: parameters MUST be absent.
        algorithm.ThrowIfNotEmpty();
        return oid;
    }
}
