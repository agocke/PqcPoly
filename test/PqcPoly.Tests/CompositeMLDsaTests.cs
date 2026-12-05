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
        // The other curve's key, under this algorithm.
        var other = algorithm == P384 ? P521 : P384;
        using var otherKey = Generate(backend, other);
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
