using System.Formats.Asn1;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;

namespace PqcPoly;

/// <summary>
/// Composite ML-DSA (draft-ietf-lamps-pq-composite-sigs-12) built from an ML-DSA key from
/// <see cref="PlatformMLDsa"/> and an ECDSA key, for platforms where .NET's
/// <see cref="CompositeMLDsa"/> isn't supported. It implements only the algorithms
/// <see cref="AlgorithmPolicy"/> allows: ML-DSA-87 with ECDSA P-384 or P-521.
/// </summary>
/// <remarks>
/// This follows .NET's own managed implementation, CompositeMLDsaManaged and its ECDsaComponent
/// (src/libraries/Common/src/System/Security/Cryptography in dotnet/runtime, release/10.0),
/// method by method and with the same steps from the draft, so the two can be read side by side.
/// It differs in one place: the ECPrivateKey is imported by .NET's ECDsa.ImportECPrivateKey and
/// must re-export unchanged, so only DER is accepted, where .NET's implementation also accepts BER.
/// </remarks>
internal sealed class ManagedCompositeMLDsa : CompositeMLDsa
{
    private static ReadOnlySpan<byte> MessageRepresentativePrefix =>
        "CompositeAlgorithmSignatures2025"u8;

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

    // The seed plus an ECPrivateKey: under 128 bytes for P-521, the largest curve.
    private const int MaxPrivateKeySize = 256;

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

    private static int MLDsaPublicKeySize => s_mldsa.PublicKeySizeInBytes;
    private static int MLDsaSignatureSize => s_mldsa.SignatureSizeInBytes;
    private static int MLDsaSeedSize => s_mldsa.PrivateSeedSizeInBytes;
    private int ECPointSize => 1 + 2 * _p.FieldSize;

    private static Parameters ParametersFor(CompositeMLDsaAlgorithm algorithm)
    {
        AlgorithmPolicy.ThrowIfNotAllowed(algorithm);
        return Array.Find(s_parameters, p => p.Algorithm == algorithm)!;
    }

    public static ManagedCompositeMLDsa Generate(CompositeMLDsaAlgorithm algorithm)
    {
        var p = ParametersFor(algorithm);

        // draft-ietf-lamps-pq-composite-sigs-12, 4.1
        // 1. Generate component keys
        //
        //    mldsaSeed = Random(32)
        //    (mldsaPK, mldsaSK) = ML-DSA.KeyGen(mldsaSeed)
        //    (tradPK, tradSK) = Trad.KeyGen()
        //
        // 2. Check for component key gen failure
        //
        //    if NOT (mldsaPK, mldsaSK) or NOT (tradPK, tradSK):
        //      output "Key generation error"

        var mldsa = PlatformMLDsa.GenerateKey(s_mldsa);
        ECDsa ecdsa;
        try
        {
            ecdsa = ECDsa.Create(p.Curve);
        }
        catch (CryptographicException)
        {
            mldsa.Dispose();
            throw;
        }

        // 3. Output the composite public and private keys
        //
        //    pk = SerializePublicKey(mldsaPK, tradPK)
        //    sk = SerializePrivateKey(mldsaSeed, tradSK)
        //    return (pk, sk)

        return new ManagedCompositeMLDsa(p, mldsa, ecdsa);
    }

    /// <summary>Imports mldsaPK || tradPK, where tradPK is an uncompressed EC point.</summary>
    public static ManagedCompositeMLDsa FromPublicKey(
        CompositeMLDsaAlgorithm algorithm,
        ReadOnlySpan<byte> source
    )
    {
        var p = ParametersFor(algorithm);

        // The base class checks the length before importing; this is also called directly.
        if (source.Length != MLDsaPublicKeySize + 1 + 2 * p.FieldSize)
        {
            throw new CryptographicException("The public key is the wrong size for the algorithm.");
        }

        // draft-ietf-lamps-pq-composite-sigs-12, 5.1
        // 1. Parse each constituent encoded public key.
        //
        //       case ML-DSA-87:
        //         mldsaPK = bytes[:2592]
        //         tradPK  = bytes[2592:]
        //
        // 2. Output the component public keys
        //
        //    output (mldsaPK, tradPK)

        var mldsaKey = source[..MLDsaPublicKeySize];
        var tradKey = source[MLDsaPublicKeySize..];

        // As in .NET, only the uncompressed form (04 || X || Y) is supported.
        if (tradKey[0] != 0x04)
        {
            throw new CryptographicException("The ECDSA public key must be an uncompressed point.");
        }

        var mldsa = PlatformMLDsa.ImportMLDsaPublicKey(s_mldsa, mldsaKey);
        try
        {
            var parameters = new ECParameters
            {
                Curve = p.Curve,
                Q = new ECPoint
                {
                    X = tradKey.Slice(1, p.FieldSize).ToArray(),
                    Y = tradKey.Slice(1 + p.FieldSize).ToArray(),
                },
            };
            return new ManagedCompositeMLDsa(p, mldsa, ECDsa.Create(parameters));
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

        // The base class checks the length before importing; this is also called directly.
        if (source.Length <= MLDsaSeedSize)
        {
            throw new CryptographicException(
                "The private key is the wrong size for the algorithm."
            );
        }

        // draft-ietf-lamps-pq-composite-sigs-12, 5.2
        // 1. Parse each constituent encoded key.
        //
        //    mldsaSeed = bytes[:32]
        //    tradSK  = bytes[32:]
        //
        // 2. Output the component private keys
        //
        //    output (mldsaSeed, tradSK)

        var mldsaKey = source[..MLDsaSeedSize];
        var tradKey = source[MLDsaSeedSize..];

        var mldsa = PlatformMLDsa.ImportMLDsaPrivateSeed(s_mldsa, mldsaKey);
        var ecdsa = ECDsa.Create();
        var key = new ManagedCompositeMLDsa(p, mldsa, ecdsa);
        try
        {
            ecdsa.ImportECPrivateKey(tradKey, out _);
            // .NET's implementation requires ECPrivateKey { version 1, D, [0] the algorithm's
            // curve } with no public key. ImportECPrivateKey also accepts other curves and an
            // included public key, but ExportCompositeMLDsaPrivateKeyCore writes exactly that
            // form: so the key must export exactly what was imported.
            if (!key.ExportsPrivateKey(source))
            {
                throw new CryptographicException(
                    "The ECDSA private key is not a valid ECPrivateKey for the algorithm."
                );
            }
            return key;
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    public static ManagedCompositeMLDsa FromSubjectPublicKeyInfo(ReadOnlySpan<byte> source)
    {
        var (oid, publicKey) = KeyFormats.ReadSubjectPublicKeyInfo(source);
        return FromPublicKey(KeyFormats.CompositeMLDsaAlgorithmFromOid(oid), publicKey);
    }

    public static ManagedCompositeMLDsa FromPkcs8(ReadOnlySpan<byte> source)
    {
        using var key = KeyFormats.ReadPkcs8(source);
        return FromPrivateKey(
            KeyFormats.CompositeMLDsaAlgorithmFromOid(key.Oid),
            key.PrivateKey.Span
        );
    }

    protected override int SignDataCore(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> context,
        Span<byte> destination
    )
    {
        // draft-ietf-lamps-pq-composite-sigs-12, 4.2
        // 1. If len(ctx) > 255:
        //     return error
        //
        //    The base class has checked this.
        //
        // 2. Compute the Message representative M'.
        //    As in FIPS 204, len(ctx) is encoded as a single unsigned byte.
        //
        //       M' :=  Prefix || Label || len(ctx) || ctx || PH( M )

        byte[] message = GetMessageRepresentative(context, data);

        // 3. Separate the private key into component keys
        //    and re-generate the ML-DSA key from seed.
        //
        //    The component keys were imported already.
        //
        // 4. Generate the two component signatures independently by
        //    calculating the signature over M' according to their algorithm
        //    specifications.
        //
        //      mldsaSig = ML-DSA.Sign( mldsaSK, M', ctx=Label )
        //      tradSig = Trad.Sign( tradSK, M' )
        //
        //    Both component signature processes are invoked, and no indication
        //    is given about which one failed.

        var mldsaSig = destination[..MLDsaSignatureSize];
        var tradSig = destination[MLDsaSignatureSize..];

        bool mldsaSigned = false;
        bool tradSigned = false;
        int tradBytesWritten = 0;

        try
        {
            _mldsa.SignData(message, mldsaSig, _p.Label);
            mldsaSigned = true;
        }
        catch (CryptographicException) { }

        try
        {
            tradSigned = _ecdsa.TrySignData(
                message,
                tradSig,
                _p.ECDsaHash,
                DSASignatureFormat.Rfc3279DerSequence,
                out tradBytesWritten
            );
        }
        catch (CryptographicException) { }

        // 5. If either ML-DSA.Sign() or Trad.Sign() return an error, then
        //    this process MUST return an error.

        if (NoShortCircuitOr(!mldsaSigned, !tradSigned))
        {
            CryptographicOperations.ZeroMemory(destination);
            throw new CryptographicException("Composite ML-DSA signing failed.");
        }

        // 6. Output the encoded composite signature value.
        //
        //     s = SerializeSignatureValue(mldsaSig, tradSig)

        return MLDsaSignatureSize + tradBytesWritten;
    }

    protected override bool VerifyDataCore(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> context,
        ReadOnlySpan<byte> signature
    )
    {
        // draft-ietf-lamps-pq-composite-sigs-12, 4.3
        // 1. If len(ctx) > 255
        //      return error
        //
        //    The base class has checked this, and that the signature's length is valid.
        //
        // 2. Separate the keys and signatures
        //
        //    (mldsaPK, tradPK)       = DeserializePublicKey(pk)
        //    (mldsaSig, tradSig)  = DeserializeSignatureValue(s)

        var mldsaSig = signature[..MLDsaSignatureSize];
        var tradSig = signature[MLDsaSignatureSize..];

        // 3. Compute a Hash of the Message.
        //    As in FIPS 204, len(ctx) is encoded as a single unsigned byte.
        //
        //     M' = Prefix || Label || len(ctx) || ctx || PH( M )

        byte[] message = GetMessageRepresentative(context, data);

        // 4. Check each component signature individually, according to its
        //    algorithm specification.
        //    If any fail, then the entire signature validation fails.
        //
        //     if not ML-DSA.Verify( mldsaPK, M', mldsaSig, ctx=Label ) then
        //         output "Invalid signature"
        //
        //     if not Trad.Verify( tradPK, M', tradSig ) then
        //         output "Invalid signature"
        //
        //    Like .NET, check both without short-circuiting, so as not to reveal which failed.

        return NoShortCircuitAnd(
            _mldsa.VerifyData(message, mldsaSig, _p.Label),
            _ecdsa.VerifyData(message, tradSig, _p.ECDsaHash, DSASignatureFormat.Rfc3279DerSequence)
        );
    }

    protected override bool TryExportPkcs8PrivateKeyCore(
        Span<byte> destination,
        out int bytesWritten
    )
    {
        using var privateKey = new SecretBuffer(MaxPrivateKeySize);
        int size = ExportCompositeMLDsaPrivateKeyCore(privateKey.Span);
        return KeyFormats.TryWritePkcs8(
            _p.Oid,
            privateKey.Memory[..size],
            destination,
            out bytesWritten
        );
    }

    protected override int ExportCompositeMLDsaPublicKeyCore(Span<byte> destination)
    {
        // draft-ietf-lamps-pq-composite-sigs-12, 5.1
        // 1. Combine and output the encoded public key
        //
        //    output mldsaPK || tradPK

        _mldsa.ExportMLDsaPublicKey(destination[..MLDsaPublicKeySize]);

        var parameters = _ecdsa.ExportParameters(includePrivateParameters: false);
        parameters.Validate();
        if (parameters.Q.X!.Length != _p.FieldSize || parameters.Q.Y!.Length != _p.FieldSize)
        {
            throw new CryptographicException("The ECDSA public key is the wrong size.");
        }

        // Uncompressed ECPoint format
        var point = destination.Slice(MLDsaPublicKeySize, ECPointSize);
        point[0] = 0x04;
        parameters.Q.X.CopyTo(point[1..]);
        parameters.Q.Y.CopyTo(point[(1 + _p.FieldSize)..]);
        return MLDsaPublicKeySize + ECPointSize;
    }

    protected override int ExportCompositeMLDsaPrivateKeyCore(Span<byte> destination)
    {
        // draft-ietf-lamps-pq-composite-sigs-12, 5.2
        // 1. Combine and output the encoded private key.
        //
        //    output mldsaSeed || tradSK

        // ExportParameters returns D in an ordinary array, which is zeroed below.
        var parameters = default(ECParameters);
        // Room for the whole ECPrivateKey (82 bytes for P-521) up front, so the buffer is never
        // reallocated, which would leave a copy of D behind.
        var writer = new AsnWriter(AsnEncodingRules.DER, initialCapacity: 128);
        try
        {
            _mldsa.ExportMLDsaPrivateSeed(destination[..MLDsaSeedSize]);

            parameters = _ecdsa.ExportParameters(includePrivateParameters: true);
            parameters.Validate();
            if (parameters.D!.Length != _p.FieldSize)
            {
                throw new CryptographicException("The ECDSA private key is the wrong size.");
            }
            // The curve must be the algorithm's.
            if (
                !parameters.Curve.IsNamed
                || (
                    parameters.Curve.Oid.Value != _p.CurveOid
                    && parameters.Curve.Oid.FriendlyName != _p.Curve.Oid.FriendlyName
                )
            )
            {
                throw new CryptographicException("The ECDSA key is on the wrong curve.");
            }

            // ECPrivateKey (RFC 5915) with no public key.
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
            if (!writer.TryEncode(destination[MLDsaSeedSize..], out int written))
            {
                throw new CryptographicException("The ECDSA private key didn't fit.");
            }
            return MLDsaSeedSize + written;
        }
        catch (CryptographicException)
        {
            CryptographicOperations.ZeroMemory(destination);
            throw;
        }
        finally
        {
            writer.Reset();
            CryptographicOperations.ZeroMemory(parameters.D);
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

    private bool ExportsPrivateKey(ReadOnlySpan<byte> expected)
    {
        Span<byte> exported = stackalloc byte[MaxPrivateKeySize];
        try
        {
            int size = ExportCompositeMLDsaPrivateKeyCore(exported);
            return CryptographicOperations.FixedTimeEquals(exported[..size], expected);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(exported);
        }
    }

    // M' = Prefix || Label || len(ctx) || ctx || PH( M ), where PH is SHA-512 for both algorithms.
    private byte[] GetMessageRepresentative(ReadOnlySpan<byte> context, ReadOnlySpan<byte> message)
    {
        byte[] mPrime = new byte[
            MessageRepresentativePrefix.Length
                + _p.Label.Length
                + 1
                + context.Length
                + SHA512.HashSizeInBytes
        ];
        var rest = mPrime.AsSpan();

        // Prefix
        MessageRepresentativePrefix.CopyTo(rest);
        rest = rest[MessageRepresentativePrefix.Length..];

        // Label
        _p.Label.CopyTo(rest);
        rest = rest[_p.Label.Length..];

        // len(ctx)
        rest[0] = (byte)context.Length;
        rest = rest[1..];

        // ctx
        context.CopyTo(rest);
        rest = rest[context.Length..];

        // PH( M )
        SHA512.HashData(message, rest);
        return mPrime;
    }

    // As in .NET, kept from being inlined or optimized so both operands are always evaluated.
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    private static bool NoShortCircuitAnd(bool x, bool y) => x & y;

    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    private static bool NoShortCircuitOr(bool x, bool y) => x | y;
}
