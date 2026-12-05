using System.Formats.Asn1;
using System.Text.Json;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using static PqcPoly.Tests.TestData;

namespace PqcPoly.Tests;

/// <summary>
/// Validates Composite ML-DSA against the IETF test vectors, an independent check of the
/// construction, and .NET's own implementation where it exists. Each test runs through
/// PlatformCompositeMLDsa (.NET's implementation where supported, else ManagedCompositeMLDsa) and
/// against ManagedCompositeMLDsa directly, so platforms with .NET's implementation test ours too.
/// </summary>
public sealed class CompositeMLDsaTests
{
    public enum Backend
    {
        Platform,
        Managed,
    }

    private static readonly CompositeMLDsaAlgorithm P384 =
        CompositeMLDsaAlgorithm.MLDsa87WithECDsaP384;
    private static readonly CompositeMLDsaAlgorithm P521 =
        CompositeMLDsaAlgorithm.MLDsa87WithECDsaP521;

    public static TheoryData<string, Backend> Algorithms =>
        new()
        {
            { "P384", Backend.Platform },
            { "P384", Backend.Managed },
            { "P521", Backend.Platform },
            { "P521", Backend.Managed },
        };

    private static CompositeMLDsaAlgorithm AlgorithmFor(string name) =>
        name == "P384" ? P384 : P521;

    /// <summary>The algorithm, after skipping if this backend can't run it here.</summary>
    private static CompositeMLDsaAlgorithm Require(string name, Backend backend)
    {
        var algorithm = AlgorithmFor(name);
        if (backend == Backend.Platform)
        {
            Assert.SkipUnless(
                PlatformCompositeMLDsa.IsAlgorithmSupported(algorithm),
                $"{algorithm.Name} is not supported on this platform"
            );
        }
        else
        {
            Assert.SkipUnless(
                PlatformMLDsa.IsSupported,
                "ML-DSA is not supported on this platform"
            );
        }
        return algorithm;
    }

    private static CompositeMLDsa Generate(Backend b, CompositeMLDsaAlgorithm a) =>
        b == Backend.Platform
            ? PlatformCompositeMLDsa.GenerateKey(a)
            : ManagedCompositeMLDsa.Generate(a);

    private static CompositeMLDsa ImportPublicKey(Backend b, CompositeMLDsaAlgorithm a, byte[] k) =>
        b == Backend.Platform
            ? PlatformCompositeMLDsa.ImportCompositeMLDsaPublicKey(a, k)
            : ManagedCompositeMLDsa.FromPublicKey(a, k);

    private static CompositeMLDsa ImportPrivateKey(
        Backend b,
        CompositeMLDsaAlgorithm a,
        byte[] k
    ) =>
        b == Backend.Platform
            ? PlatformCompositeMLDsa.ImportCompositeMLDsaPrivateKey(a, k)
            : ManagedCompositeMLDsa.FromPrivateKey(a, k);

    private static CompositeMLDsa ImportSpki(Backend b, byte[] spki) =>
        b == Backend.Platform
            ? PlatformCompositeMLDsa.ImportSubjectPublicKeyInfo(spki)
            : ManagedCompositeMLDsa.FromSubjectPublicKeyInfo(spki);

    private static CompositeMLDsa ImportPkcs8(Backend b, byte[] pkcs8) =>
        b == Backend.Platform
            ? PlatformCompositeMLDsa.ImportPkcs8PrivateKey(pkcs8)
            : ManagedCompositeMLDsa.FromPkcs8(pkcs8);

    public static TheoryData<string, Backend> Vectors =>
        new()
        {
            { "id-MLDSA87-ECDSA-P384-SHA512", Backend.Platform },
            { "id-MLDSA87-ECDSA-P384-SHA512", Backend.Managed },
            { "id-MLDSA87-ECDSA-P521-SHA512", Backend.Platform },
            { "id-MLDSA87-ECDSA-P521-SHA512", Backend.Managed },
        };

    /// <summary>
    /// The IETF vectors (lamps-wg/draft-composite-sigs, the commit .NET's tests use): each key
    /// imports and exports byte-for-byte in every encoding, and the signature verifies.
    /// </summary>
    [Theory]
    [MemberData(nameof(Vectors))]
    public void IetfVectors(string tcId, Backend backend)
    {
        var algorithm = Require(tcId.Contains("P384") ? "P384" : "P521", backend);
        var doc = JsonDocument.Parse(File.ReadAllText(TestData.Path("composite-mldsa.json")));
        var message = Convert.FromBase64String(doc.RootElement.GetProperty("m").GetString()!);
        var v = doc
            .RootElement.GetProperty("tests")
            .EnumerateArray()
            .Single(t => t.GetProperty("tcId").GetString() == tcId);
        byte[] B64(string name) => Convert.FromBase64String(v.GetProperty(name).GetString()!);
        var (pk, sk, pkcs8, signature) = (B64("pk"), B64("sk"), B64("sk_pkcs8"), B64("s"));
        var spki = SpkiFromCertificate(B64("x5c"));

        using var pub = ImportPublicKey(backend, algorithm, pk);
        Assert.Equal(pk, pub.ExportCompositeMLDsaPublicKey());
        Assert.True(pub.VerifyData(message, signature));
        var tampered = (byte[])signature.Clone();
        tampered[^1] ^= 1; // In the ECDSA signature.
        Assert.False(pub.VerifyData(message, tampered));
        tampered = (byte[])signature.Clone();
        tampered[0] ^= 1; // In the ML-DSA signature.
        Assert.False(pub.VerifyData(message, tampered));

        using var priv = ImportPrivateKey(backend, algorithm, sk);
        Assert.Equal(sk, priv.ExportCompositeMLDsaPrivateKey());
        Assert.Equal(pk, priv.ExportCompositeMLDsaPublicKey());
        Assert.True(pub.VerifyData(message, priv.SignData(message)));

        using var fromPkcs8 = ImportPkcs8(backend, pkcs8);
        Assert.Equal(algorithm, fromPkcs8.Algorithm);
        Assert.Equal(pkcs8, fromPkcs8.ExportPkcs8PrivateKey());

        using var fromSpki = ImportSpki(backend, spki);
        Assert.Equal(spki, fromSpki.ExportSubjectPublicKeyInfo());
    }

    /// <summary>
    /// Our signatures check out component by component, computed independently of either
    /// implementation: the ML-DSA-87 half in BouncyCastle with the label as context, and the ECDSA
    /// half in .NET's ECDsa, both over M' = Prefix || Label || len(ctx) || ctx || SHA-512(M).
    /// </summary>
    [Theory]
    [MemberData(nameof(Algorithms))]
    public void SignaturesVerifyComponentByComponent(string name, Backend backend)
    {
        var algorithm = Require(name, backend);
        var (label, curve, fieldSize, hash) =
            algorithm == P384
                ? (
                    "COMPSIG-MLDSA87-ECDSA-P384-SHA512"u8.ToArray(),
                    ECCurve.NamedCurves.nistP384,
                    48,
                    HashAlgorithmName.SHA384
                )
                : (
                    "COMPSIG-MLDSA87-ECDSA-P521-SHA512"u8.ToArray(),
                    ECCurve.NamedCurves.nistP521,
                    66,
                    HashAlgorithmName.SHA512
                );
        using var key = Generate(backend, algorithm);
        var publicKey = key.ExportCompositeMLDsaPublicKey();
        var mldsaPublicKey = publicKey[..2592];
        var point = publicKey[2592..];

        var message = "composite"u8.ToArray();
        var context = "ctx"u8.ToArray();
        var signature = key.SignData(message, context);
        byte[] representative =
        [
            .. "CompositeAlgorithmSignatures2025"u8,
            .. label,
            (byte)context.Length,
            .. context,
            .. SHA512.HashData(message),
        ];

        var verifier = new MLDsaSigner(MLDsaParameters.ml_dsa_87, deterministic: false);
        verifier.Init(
            false,
            new ParametersWithContext(
                MLDsaPublicKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_87, mldsaPublicKey),
                label
            )
        );
        verifier.BlockUpdate(representative, 0, representative.Length);
        Assert.True(verifier.VerifySignature(signature[..4627]), "ML-DSA component");

        using var ecdsa = ECDsa.Create(
            new ECParameters
            {
                Curve = curve,
                Q = new ECPoint { X = point[1..(1 + fieldSize)], Y = point[(1 + fieldSize)..] },
            }
        );
        Assert.True(
            ecdsa.VerifyData(
                representative,
                signature[4627..],
                hash,
                DSASignatureFormat.Rfc3279DerSequence
            ),
            "ECDSA component"
        );
    }

    /// <summary>
    /// Where .NET has its own Composite ML-DSA, ours is interchangeable with it: keys round-trip
    /// byte-for-byte through each other's encodings, and each verifies the other's signatures.
    /// </summary>
    [Theory]
    [InlineData("P384")]
    [InlineData("P521")]
    public void InteroperatesWithDotNet(string name)
    {
        var algorithm = AlgorithmFor(name);
        Assert.SkipUnless(
            CompositeMLDsa.IsAlgorithmSupported(algorithm),
            ".NET doesn't support Composite ML-DSA here"
        );
        var message = "interop"u8.ToArray();

        using (var ours = ManagedCompositeMLDsa.Generate(algorithm))
        using (var theirs = CompositeMLDsa.ImportPkcs8PrivateKey(ours.ExportPkcs8PrivateKey()))
        {
            Assert.Equal(
                ours.ExportCompositeMLDsaPrivateKey(),
                theirs.ExportCompositeMLDsaPrivateKey()
            );
            Assert.Equal(ours.ExportSubjectPublicKeyInfo(), theirs.ExportSubjectPublicKeyInfo());
            Assert.True(
                theirs.VerifyData(message, ours.SignData(message, "a"u8.ToArray()), "a"u8.ToArray())
            );
            Assert.True(
                ours.VerifyData(message, theirs.SignData(message, "b"u8.ToArray()), "b"u8.ToArray())
            );
        }

        using (var theirs = CompositeMLDsa.GenerateKey(algorithm))
        using (var ours = ManagedCompositeMLDsa.FromPkcs8(theirs.ExportPkcs8PrivateKey()))
        {
            Assert.Equal(
                theirs.ExportCompositeMLDsaPrivateKey(),
                ours.ExportCompositeMLDsaPrivateKey()
            );
            Assert.Equal(
                theirs.ExportCompositeMLDsaPublicKey(),
                ours.ExportCompositeMLDsaPublicKey()
            );
            Assert.True(ours.VerifyData(message, theirs.SignData(message)));
            Assert.True(theirs.VerifyData(message, ours.SignData(message)));
        }
    }

    /// <summary>
    /// Ours accepts and rejects the same signatures as .NET's implementation. Each case alters a
    /// valid signature, and both implementations must give the expected answer. Where .NET has no
    /// Composite ML-DSA, ours is still checked against the expected answers.
    /// </summary>
    [Theory]
    [InlineData("P384")]
    [InlineData("P521")]
    public void VerifiesLikeDotNet(string name)
    {
        var algorithm = Require(name, Backend.Managed);
        var n = new System.Numerics.BigInteger(
            Org.BouncyCastle.Asn1.Nist.NistNamedCurves.GetByName(name == "P384" ? "P-384" : "P-521")
                .N.ToByteArrayUnsigned(),
            isUnsigned: true,
            isBigEndian: true
        );
        int fieldSize = algorithm == P384 ? 48 : 66;

        using var key = ManagedCompositeMLDsa.Generate(algorithm);
        using var otherKey = ManagedCompositeMLDsa.Generate(algorithm);
        var message = "message"u8.ToArray();
        var context = "context"u8.ToArray();
        var signature = key.SignData(message, context);
        var other = key.SignData("other"u8.ToArray(), context);
        var mldsaSig = signature[..4627];
        var (r, s) = ReadEcdsaSignature(signature[4627..]);

        static byte[] Flip(byte[] b, int i)
        {
            var c = (byte[])b.Clone();
            c[i < 0 ? c.Length + i : i] ^= 1;
            return c;
        }
        static System.Numerics.BigInteger Int(byte[] b) =>
            new(b, isUnsigned: true, isBigEndian: true);
        byte[] Pad(byte[] b) =>
            [.. new byte[fieldSize - b.TrimStart((byte)0).Length], .. b.TrimStart((byte)0)];

        // (name, message, signature, context, valid)
        var cases = new (string, byte[], byte[], byte[], bool)[]
        {
            ("unaltered", message, signature, context, true),
            ("wrong message", "other"u8.ToArray(), signature, context, false),
            ("wrong context", message, signature, "other"u8.ToArray(), false),
            ("no context", message, signature, [], false),
            ("ML-DSA half altered", message, Flip(signature, 0), context, false),
            ("ML-DSA half's last byte altered", message, Flip(signature, 4626), context, false),
            ("ECDSA half altered", message, Flip(signature, -1), context, false),
            (
                "halves from two signatures",
                message,
                [.. mldsaSig, .. other[4627..]],
                context,
                false
            ),
            (
                "halves from two signatures, swapped",
                message,
                [.. other[..4627], .. signature[4627..]],
                context,
                false
            ),
            (
                "another key's signature",
                message,
                otherKey.SignData(message, context),
                context,
                false
            ),
            // ECDSA signatures are malleable: (r, n - s) is also valid, and neither the draft nor
            // .NET rejects it.
            (
                "ECDSA s replaced by n - s",
                message,
                [.. mldsaSig, .. EcdsaDer(Int(r), n - Int(s))],
                context,
                true
            ),
            ("ECDSA r = 0", message, [.. mldsaSig, .. EcdsaDer(0, Int(s))], context, false),
            ("ECDSA s = 0", message, [.. mldsaSig, .. EcdsaDer(Int(r), 0)], context, false),
            ("ECDSA s = n", message, [.. mldsaSig, .. EcdsaDer(Int(r), n)], context, false),
            (
                "ECDSA r + n",
                message,
                [.. mldsaSig, .. EcdsaDer(Int(r) + n, Int(s))],
                context,
                false
            ),
            (
                "ECDSA in IEEE P1363 form",
                message,
                [.. mldsaSig, .. Pad(r), .. Pad(s)],
                context,
                false
            ),
            (
                "ECDSA integer with a leading zero (not DER)",
                message,
                [.. mldsaSig, .. Tlv(0x30, [.. Tlv(0x02, [0, .. r]), .. Tlv(0x02, s)])],
                context,
                false
            ),
            (
                "ECDSA with a non-minimal length (not DER)",
                message,
                [
                    .. mldsaSig,
                    .. Tlv(0x30, [.. Tlv(0x02, r), .. Tlv(0x02, s)], nonMinimalLength: true),
                ],
                context,
                false
            ),
            ("ECDSA truncated", message, signature[..^1], context, false),
            ("ECDSA with trailing data", message, [.. signature, 0], context, false),
            ("ECDSA half missing", message, mldsaSig, context, false),
            ("ML-DSA half missing", message, signature[4627..], context, false),
        };

        using var publicKey = ManagedCompositeMLDsa.FromPublicKey(
            algorithm,
            key.ExportCompositeMLDsaPublicKey()
        );
        using var dotnet = CompositeMLDsa.IsAlgorithmSupported(algorithm)
            ? CompositeMLDsa.ImportCompositeMLDsaPublicKey(
                algorithm,
                key.ExportCompositeMLDsaPublicKey()
            )
            : null;

        // On .NET 11, .NET uses Windows' CNG for Composite ML-DSA on Windows, and CNG accepts bytes
        // after the ECDSA signature when the result still fits the maximum signature size, so .NET's
        // answer there depends on the signature. Ours rejects them everywhere.
        bool cng = OperatingSystem.IsWindows() && Environment.Version.Major >= 11;

        var wrong = new List<string>();
        foreach (var (c, m, sig, ctx, valid) in cases)
        {
            if (publicKey.VerifyData(m, sig, ctx) != valid)
            {
                wrong.Add($"ours: {c}");
            }
            bool skipDotnet = dotnet is null || (cng && c == "ECDSA with trailing data");
            if (!skipDotnet && dotnet!.VerifyData(m, sig, ctx) != valid)
            {
                wrong.Add($".NET: {c}");
            }
        }
        Assert.Empty(wrong);
    }

    private static (byte[] R, byte[] S) ReadEcdsaSignature(byte[] der)
    {
        var sequence = new AsnReader(der, AsnEncodingRules.DER).ReadSequence();
        return (sequence.ReadIntegerBytes().ToArray(), sequence.ReadIntegerBytes().ToArray());
    }

    private static byte[] EcdsaDer(System.Numerics.BigInteger r, System.Numerics.BigInteger s)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteInteger(r);
            writer.WriteInteger(s);
        }
        return writer.Encode();
    }

    // A tag, length, and value written by hand, for encodings AsnWriter refuses to produce.
    // nonMinimalLength writes the length in two bytes, with a redundant leading zero.
    private static byte[] Tlv(byte tag, byte[] value, bool nonMinimalLength = false) =>
        nonMinimalLength ? [tag, 0x82, 0, (byte)value.Length, .. value]
        : value.Length < 128 ? [tag, (byte)value.Length, .. value]
        : [tag, 0x81, (byte)value.Length, .. value];

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void ContextIsPartOfTheSignature(string name, Backend backend)
    {
        var algorithm = Require(name, backend);
        using var key = Generate(backend, algorithm);
        var message = "message"u8.ToArray();
        var context = new byte[255];
        var signature = key.SignData(message, context);
        Assert.True(key.VerifyData(message, signature, context));
        Assert.False(key.VerifyData(message, signature));
        Assert.False(key.VerifyData(message, signature, context[..^1]));
        Assert.Throws<ArgumentOutOfRangeException>(() => key.SignData(message, new byte[256]));
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void RejectsMalformedKeys(string name, Backend backend)
    {
        var algorithm = Require(name, backend);
        using var key = Generate(backend, algorithm);
        var publicKey = key.ExportCompositeMLDsaPublicKey();
        var privateKey = key.ExportCompositeMLDsaPrivateKey();

        Assert.ThrowsAny<CryptographicException>(() =>
            ImportPublicKey(backend, algorithm, publicKey[..^1])
        );
        var compressed = (byte[])publicKey.Clone();
        compressed[2592] = 0x02;
        Assert.ThrowsAny<CryptographicException>(() =>
            ImportPublicKey(backend, algorithm, compressed)
        );
        Assert.ThrowsAny<CryptographicException>(() =>
            ImportPrivateKey(backend, algorithm, privateKey[..^1])
        );
        // The other curve's key, under this algorithm. It's made by ours, since .NET doesn't support
        // P-521 everywhere.
        var other = algorithm == P384 ? P521 : P384;
        using var otherKey = ManagedCompositeMLDsa.Generate(other);
        Assert.ThrowsAny<CryptographicException>(() =>
            ImportPrivateKey(backend, algorithm, otherKey.ExportCompositeMLDsaPrivateKey())
        );
        Assert.ThrowsAny<CryptographicException>(() =>
            ImportPublicKey(backend, algorithm, otherKey.ExportCompositeMLDsaPublicKey())
        );
        // An ECPrivateKey that includes its public key, as ECDsa.ExportECPrivateKey writes.
        using var ecdsa = ECDsa.Create(
            algorithm == P384 ? ECCurve.NamedCurves.nistP384 : ECCurve.NamedCurves.nistP521
        );
        Assert.ThrowsAny<CryptographicException>(() =>
            ImportPrivateKey(
                backend,
                algorithm,
                [.. privateKey[..32], .. ecdsa.ExportECPrivateKey()]
            )
        );
        // An ECPrivateKey with trailing data.
        Assert.ThrowsAny<CryptographicException>(() =>
            ImportPrivateKey(backend, algorithm, [.. privateKey, 0])
        );
        // An ML-DSA key isn't a Composite ML-DSA key.
        using var mldsa = PlatformMLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
        Assert.ThrowsAny<CryptographicException>(() =>
            ImportSpki(backend, mldsa.ExportSubjectPublicKeyInfo())
        );
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void PublicKeyCannotSign(string name, Backend backend)
    {
        var algorithm = Require(name, backend);
        using var key = Generate(backend, algorithm);
        using var pub = ImportPublicKey(backend, algorithm, key.ExportCompositeMLDsaPublicKey());
        Assert.ThrowsAny<CryptographicException>(() => pub.SignData([1, 2, 3]));
        Assert.ThrowsAny<CryptographicException>(() => pub.ExportCompositeMLDsaPrivateKey());
        Assert.ThrowsAny<CryptographicException>(() => pub.ExportPkcs8PrivateKey());
    }

    /// <summary>
    /// Like .NET's own import, both backends reject a OneAsymmetricKey (PKCS#8 v2) that carries a
    /// public key.
    /// </summary>
    [Theory]
    [MemberData(nameof(Algorithms))]
    public void RejectsPkcs8V2PublicKey(string name, Backend backend)
    {
        var algorithm = Require(name, backend);
        using var key = Generate(backend, algorithm);
        var oid = algorithm == P384 ? "1.3.6.1.5.5.7.6.49" : "1.3.6.1.5.5.7.6.54";
        var encoded = Pkcs8V2(
            oid,
            key.ExportCompositeMLDsaPrivateKey(),
            key.ExportCompositeMLDsaPublicKey()
        );
        Assert.ThrowsAny<CryptographicException>(() => ImportPkcs8(backend, encoded));
    }

    private static byte[] Pkcs8V2(string oid, byte[] privateKey, byte[] publicKey)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteInteger(1);
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(oid);
            }
            writer.WriteOctetString(privateKey);
            writer.WriteBitString(publicKey, 0, new Asn1Tag(TagClass.ContextSpecific, 1));
        }
        return writer.Encode();
    }

    /// <summary>The SubjectPublicKeyInfo from an X.509 certificate.</summary>
    private static byte[] SpkiFromCertificate(byte[] certificate)
    {
        var tbs = new AsnReader(certificate, AsnEncodingRules.DER).ReadSequence().ReadSequence();
        tbs.ReadEncodedValue(); // version
        tbs.ReadEncodedValue(); // serialNumber
        tbs.ReadEncodedValue(); // signature
        tbs.ReadEncodedValue(); // issuer
        tbs.ReadEncodedValue(); // validity
        tbs.ReadEncodedValue(); // subject
        return tbs.ReadEncodedValue().ToArray();
    }
}
