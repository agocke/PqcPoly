using System.Formats.Asn1;
using System.Security.Cryptography;

namespace PqcPoly;

/// <summary>
/// Composite ML-DSA (draft-ietf-lamps-pq-composite-sigs-12) built from an ML-DSA key from
/// <see cref="PlatformMLDsa"/> and an ECDSA key, for platforms where .NET's
/// <see cref="CompositeMLDsa"/> isn't supported. It follows .NET's own managed implementation
/// (CompositeMLDsaManaged), so keys and signatures are interchangeable with it. It implements only
/// the algorithms <see cref="AlgorithmPolicy"/> allows: ML-DSA-87 with ECDSA P-384 or P-521.
/// </summary>
internal sealed class ManagedCompositeMLDsa : CompositeMLDsa
{
    private static ReadOnlySpan<byte> Prefix => "CompositeAlgorithmSignatures2025"u8;

    // Both supported algorithms use ML-DSA-87 and pre-hash the message with SHA-512.
    private static readonly MLDsaAlgorithm s_mldsa = MLDsaAlgorithm.MLDsa87;

    private sealed record Parameters(
        CompositeMLDsaAlgorithm Algorithm,
        string Oid,
        byte[] Label,
        ECCurve Curve,
        string CurveOid,
        int FieldSize,
        HashAlgorithmName ECDsaHash
    );

    private static readonly Parameters[] s_parameters =
    [
        new(
            CompositeMLDsaAlgorithm.MLDsa87WithECDsaP384,
            "1.3.6.1.5.5.7.6.49",
            "COMPSIG-MLDSA87-ECDSA-P384-SHA512"u8.ToArray(),
            ECCurve.NamedCurves.nistP384,
            "1.3.132.0.34",
            48,
            HashAlgorithmName.SHA384
        ),
        new(
            CompositeMLDsaAlgorithm.MLDsa87WithECDsaP521,
            "1.3.6.1.5.5.7.6.54",
            "COMPSIG-MLDSA87-ECDSA-P521-SHA512"u8.ToArray(),
            ECCurve.NamedCurves.nistP521,
            "1.3.132.0.35",
            66,
            HashAlgorithmName.SHA512
        ),
    ];

    private readonly Parameters _p;
    private readonly MLDsa _mldsa;
    private readonly ECDsa _ecdsa;

    private ManagedCompositeMLDsa(Parameters p, MLDsa mldsa, ECDsa ecdsa)
        : base(p.Algorithm)
    {
        _p = p;
        _mldsa = mldsa;
        _ecdsa = ecdsa;
    }

    private int MLDsaPublicKeySize => s_mldsa.PublicKeySizeInBytes;
    private int MLDsaSignatureSize => s_mldsa.SignatureSizeInBytes;
    private int ECPointSize => 1 + 2 * _p.FieldSize;

    private static Parameters ParametersFor(CompositeMLDsaAlgorithm algorithm)
    {
        AlgorithmPolicy.ThrowIfNotAllowed(algorithm);
        return Array.Find(s_parameters, p => p.Algorithm == algorithm)!;
    }

    public static ManagedCompositeMLDsa Generate(CompositeMLDsaAlgorithm algorithm)
    {
        var p = ParametersFor(algorithm);
        var mldsa = PlatformMLDsa.GenerateKey(s_mldsa);
        return new ManagedCompositeMLDsa(p, mldsa, ECDsa.Create(p.Curve));
    }

    /// <summary>Imports mldsaPK || tradPK, where tradPK is an uncompressed EC point.</summary>
    public static ManagedCompositeMLDsa FromPublicKey(
        CompositeMLDsaAlgorithm algorithm,
        ReadOnlySpan<byte> source
    )
    {
        var p = ParametersFor(algorithm);
        int mldsaSize = s_mldsa.PublicKeySizeInBytes;
        if (source.Length != mldsaSize + 1 + 2 * p.FieldSize)
        {
            throw new CryptographicException("The public key is the wrong size for the algorithm.");
        }
        var point = source[mldsaSize..];
        if (point[0] != 0x04)
        {
            throw new CryptographicException("The ECDSA public key must be an uncompressed point.");
        }
        var mldsa = PlatformMLDsa.ImportMLDsaPublicKey(s_mldsa, source[..mldsaSize]);
        try
        {
            var q = new ECPoint
            {
                X = point.Slice(1, p.FieldSize).ToArray(),
                Y = point.Slice(1 + p.FieldSize).ToArray(),
            };
            var ecdsa = ECDsa.Create(new ECParameters { Curve = p.Curve, Q = q });
            return new ManagedCompositeMLDsa(p, mldsa, ecdsa);
        }
        catch
        {
            mldsa.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Imports mldsaSeed || tradSK, where tradSK is an RFC 5915 ECPrivateKey with the named curve
    /// and no public key.
    /// </summary>
    public static ManagedCompositeMLDsa FromPrivateKey(
        CompositeMLDsaAlgorithm algorithm,
        ReadOnlySpan<byte> source
    )
    {
        var p = ParametersFor(algorithm);
        int seedSize = s_mldsa.PrivateSeedSizeInBytes;
        if (source.Length <= seedSize)
        {
            throw new CryptographicException(
                "The private key is the wrong size for the algorithm."
            );
        }
        byte[] d = ReadECPrivateKey(p, source[seedSize..]);
        try
        {
            var mldsa = PlatformMLDsa.ImportMLDsaPrivateSeed(s_mldsa, source[..seedSize]);
            try
            {
                var ecdsa = ECDsa.Create(new ECParameters { Curve = p.Curve, D = d });
                return new ManagedCompositeMLDsa(p, mldsa, ecdsa);
            }
            catch
            {
                mldsa.Dispose();
                throw;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(d);
        }
    }

    public static ManagedCompositeMLDsa FromSubjectPublicKeyInfo(ReadOnlySpan<byte> source)
    {
        var (oid, publicKey) = KeyFormats.ReadSubjectPublicKeyInfo(source);
        return FromPublicKey(KeyFormats.CompositeMLDsaAlgorithmFromOid(oid), publicKey);
    }

    /// <summary>Imports a PKCS#8 key. A version 2 public key must match the private key.</summary>
    public static ManagedCompositeMLDsa FromPkcs8(ReadOnlySpan<byte> source)
    {
        using var info = KeyFormats.ReadPrivateKeyInfo(source);
        var key = FromPrivateKey(
            KeyFormats.CompositeMLDsaAlgorithmFromOid(info.Oid),
            info.PrivateKey
        );
        if (
            info.PublicKey is { } publicKey
            && !publicKey.AsSpan().SequenceEqual(key.ExportCompositeMLDsaPublicKey())
        )
        {
            key.Dispose();
            throw new CryptographicException("The private key doesn't match its public key.");
        }
        return key;
    }

    protected override int SignDataCore(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> context,
        Span<byte> destination
    )
    {
        // mldsaSig = ML-DSA.Sign(mldsaSK, M', ctx=Label); tradSig = Trad.Sign(tradSK, M');
        // the signature is mldsaSig || tradSig.
        byte[] message = MessageRepresentative(context, data);
        _mldsa.SignData(message, destination[..MLDsaSignatureSize], _p.Label);
        if (
            !_ecdsa.TrySignData(
                message,
                destination[MLDsaSignatureSize..],
                _p.ECDsaHash,
                DSASignatureFormat.Rfc3279DerSequence,
                out int ecdsaSize
            )
        )
        {
            throw new CryptographicException("The ECDSA signature didn't fit.");
        }
        return MLDsaSignatureSize + ecdsaSize;
    }

    protected override bool VerifyDataCore(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> context,
        ReadOnlySpan<byte> signature
    )
    {
        byte[] message = MessageRepresentative(context, data);
        // Both components are always checked (& rather than &&), so timing doesn't reveal which failed.
        return _mldsa.VerifyData(message, signature[..MLDsaSignatureSize], _p.Label)
            & _ecdsa.VerifyData(
                message,
                signature[MLDsaSignatureSize..],
                _p.ECDsaHash,
                DSASignatureFormat.Rfc3279DerSequence
            );
    }

    protected override int ExportCompositeMLDsaPublicKeyCore(Span<byte> destination)
    {
        _mldsa.ExportMLDsaPublicKey(destination[..MLDsaPublicKeySize]);
        var q = _ecdsa.ExportParameters(includePrivateParameters: false).Q;
        var point = destination.Slice(MLDsaPublicKeySize, ECPointSize);
        point[0] = 0x04;
        q.X.CopyTo(point[1..]);
        q.Y.CopyTo(point[(1 + _p.FieldSize)..]);
        return MLDsaPublicKeySize + ECPointSize;
    }

    protected override int ExportCompositeMLDsaPrivateKeyCore(Span<byte> destination)
    {
        int seedSize = s_mldsa.PrivateSeedSizeInBytes;
        _mldsa.ExportMLDsaPrivateSeed(destination[..seedSize]);
        var parameters = _ecdsa.ExportParameters(includePrivateParameters: true);
        var writer = new AsnWriter(AsnEncodingRules.DER);
        try
        {
            // ECPrivateKey ::= SEQUENCE { version 1, privateKey OCTET STRING, parameters [0] curve }
            using (writer.PushSequence())
            {
                writer.WriteInteger(1);
                writer.WriteOctetString(parameters.D);
                using (
                    writer.PushSequence(
                        new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)
                    )
                )
                {
                    writer.WriteObjectIdentifier(_p.CurveOid);
                }
            }
            return seedSize + writer.Encode(destination[seedSize..]);
        }
        finally
        {
            writer.Reset();
            CryptographicOperations.ZeroMemory(parameters.D);
        }
    }

    protected override bool TryExportPkcs8PrivateKeyCore(
        Span<byte> destination,
        out int bytesWritten
    )
    {
        // The seed plus an ECPrivateKey: under 128 bytes for P-521, the largest curve.
        Span<byte> privateKey = stackalloc byte[256];
        try
        {
            int size = ExportCompositeMLDsaPrivateKeyCore(privateKey);
            return KeyFormats.TryWritePkcs8(
                _p.Oid,
                privateKey[..size],
                destination,
                out bytesWritten
            );
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privateKey);
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _mldsa.Dispose();
            _ecdsa.Dispose();
        }
        base.Dispose(disposing);
    }

    /// <summary>M' = Prefix || Label || len(ctx) || ctx || SHA-512(M).</summary>
    private byte[] MessageRepresentative(ReadOnlySpan<byte> context, ReadOnlySpan<byte> data)
    {
        byte[] message = new byte[
            Prefix.Length + _p.Label.Length + 1 + context.Length + SHA512.HashSizeInBytes
        ];
        var rest = message.AsSpan();
        Prefix.CopyTo(rest);
        rest = rest[Prefix.Length..];
        _p.Label.CopyTo(rest);
        rest = rest[_p.Label.Length..];
        rest[0] = (byte)context.Length; // The base class has checked it's at most 255.
        rest = rest[1..];
        context.CopyTo(rest);
        SHA512.HashData(data, rest[context.Length..]);
        return message;
    }

    /// <summary>Reads an ECPrivateKey for <paramref name="p"/>'s curve and returns its private key.</summary>
    private static byte[] ReadECPrivateKey(Parameters p, ReadOnlySpan<byte> source)
    {
        byte[] copy = source.ToArray();
        try
        {
            var reader = new AsnReader(copy, AsnEncodingRules.DER);
            var key = reader.ReadSequence();
            reader.ThrowIfNotEmpty();
            if (!key.TryReadInt32(out int version) || version != 1)
            {
                throw new CryptographicException("Unsupported ECPrivateKey version.");
            }
            byte[] d = key.ReadOctetString();
            var curve = key.ReadSequence(
                new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)
            );
            string curveOid = curve.ReadObjectIdentifier();
            curve.ThrowIfNotEmpty();
            // A Composite ML-DSA private key omits the ECPrivateKey's public key, so nothing may follow.
            key.ThrowIfNotEmpty();
            if (d.Length != p.FieldSize || curveOid != p.CurveOid)
            {
                CryptographicOperations.ZeroMemory(d);
                throw new CryptographicException(
                    "The ECDSA private key doesn't match the algorithm."
                );
            }
            return d;
        }
        catch (AsnContentException e)
        {
            throw new CryptographicException(
                "The ECDSA private key is not a valid ECPrivateKey.",
                e
            );
        }
        finally
        {
            CryptographicOperations.ZeroMemory(copy);
        }
    }
}
