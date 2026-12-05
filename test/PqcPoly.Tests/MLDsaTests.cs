using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using static PqcPoly.Tests.TestData;

namespace PqcPoly.Tests;

/// <summary>
/// Validates PlatformMLDsa against NIST's ACVP vectors, BouncyCastle, and OpenSSL. These run
/// against whichever backend this platform uses: the BCL where MLDsa.IsSupported, else CryptoKit.
/// </summary>
public sealed class MLDsaTests
{
    private const string Acvp = "acvp-mldsa.json";

    private static MLDsaAlgorithm Require(string parameterSet)
    {
        var algorithm = MLDsaAlgorithmFor(parameterSet);
        Assert.SkipUnless(
            PlatformMLDsa.IsAlgorithmSupported(algorithm),
            $"{parameterSet} is not supported on this platform"
        );
        return algorithm;
    }

    private static MLDsaParameters BcParams(MLDsaAlgorithm algorithm) =>
        algorithm == MLDsaAlgorithm.MLDsa44 ? MLDsaParameters.ml_dsa_44
        : algorithm == MLDsaAlgorithm.MLDsa65 ? MLDsaParameters.ml_dsa_65
        : MLDsaParameters.ml_dsa_87;

    /// <summary>ACVP keyGen: the seed must produce the expected public key.</summary>
    [Theory]
    [InlineData("ML-DSA-44")]
    [InlineData("ML-DSA-65")]
    [InlineData("ML-DSA-87")]
    public void AcvpKeyGen(string parameterSet)
    {
        var algorithm = Require(parameterSet);
        foreach (var t in TestData.Acvp(Acvp, "keyGen", parameterSet))
        {
            using var key = PlatformMLDsa.ImportMLDsaPrivateSeed(algorithm, t.Hex("seed"));
            Assert.True(
                t.Hex("pk").AsSpan().SequenceEqual(key.ExportMLDsaPublicKey()),
                t.Describe()
            );
        }
    }

    /// <summary>
    /// ACVP sigVer, external interface, pure: valid signatures, and signatures with a modified
    /// message, commitment, z, or hint, with contexts from 0 to 255 bytes.
    /// </summary>
    [Theory]
    [InlineData("ML-DSA-44")]
    [InlineData("ML-DSA-65")]
    [InlineData("ML-DSA-87")]
    public void AcvpSigVer(string parameterSet)
    {
        var algorithm = Require(parameterSet);
        foreach (var t in TestData.Acvp(Acvp, "sigVer", parameterSet))
        {
            using var key = PlatformMLDsa.ImportMLDsaPublicKey(algorithm, t.Hex("pk"));
            bool expected = t.GetProperty("testPassed").GetBoolean();
            Assert.True(
                expected == key.VerifyData(t.Hex("message"), t.Hex("signature"), t.Hex("context")),
                t.Describe()
            );
        }
    }

    /// <summary>
    /// Our signatures verify in BouncyCastle and BouncyCastle's verify in ours, over messages and
    /// contexts of many lengths. Both reject the same corruptions.
    /// </summary>
    [Theory]
    [InlineData("ML-DSA-44")]
    [InlineData("ML-DSA-65")]
    [InlineData("ML-DSA-87")]
    public void DifferentialSignVerify(string parameterSet)
    {
        var algorithm = Require(parameterSet);
        var bcParams = BcParams(algorithm);
        var rng = new Random(204);
        using var key = PlatformMLDsa.GenerateKey(algorithm);
        var bcPub = MLDsaPublicKeyParameters.FromEncoding(bcParams, key.ExportMLDsaPublicKey());
        var bcPriv = MLDsaPrivateKeyParameters.FromSeed(
            bcParams,
            key.ExportMLDsaPrivateSeed(),
            MLDsaPrivateKeyParameters.Format.SeedOnly
        );
        Assert.Equal(key.ExportMLDsaPublicKey(), bcPriv.GetPublicKey().GetEncoded());

        foreach (var msgLen in new[] { 0, 1, 63, 64, 65, 4096, 100_000 })
        {
            foreach (var ctxLen in new[] { 0, 1, 19, 254, 255 })
            {
                var msg = RandomBytes(rng, msgLen);
                var ctx = RandomBytes(rng, ctxLen);

                var ours = key.SignData(msg, ctx);
                Assert.True(
                    BcVerify(bcParams, bcPub, msg, ctx, ours),
                    $"BC rejected our signature (msg {msgLen}, ctx {ctxLen})"
                );

                var theirs = BcSign(bcParams, bcPriv, msg, ctx);
                Assert.True(
                    key.VerifyData(msg, theirs, ctx),
                    $"We rejected BC's signature (msg {msgLen}, ctx {ctxLen})"
                );

                var flipped = (byte[])theirs.Clone();
                flipped[rng.Next(flipped.Length)] ^= (byte)(1 << rng.Next(8));
                Assert.False(key.VerifyData(msg, flipped, ctx));
                Assert.False(BcVerify(bcParams, bcPub, msg, ctx, flipped));

                var otherCtx = ctxLen == 0 ? [1] : ctx[..^1];
                Assert.False(key.VerifyData(msg, theirs, otherCtx));
            }
        }
    }

    /// <summary>
    /// Our PKCS#8 and SPKI keys parse in BouncyCastle as the same key, and BouncyCastle's parse in
    /// ours, in each private key form it writes.
    /// </summary>
    [Theory]
    [InlineData("ML-DSA-44")]
    [InlineData("ML-DSA-65")]
    [InlineData("ML-DSA-87")]
    public void DifferentialKeyEncoding(string parameterSet)
    {
        var algorithm = Require(parameterSet);
        var bcParams = BcParams(algorithm);
        var msg = "pqcpoly"u8.ToArray();

        using (var key = PlatformMLDsa.GenerateKey(algorithm))
        {
            var bcPriv = (MLDsaPrivateKeyParameters)
                PrivateKeyFactory.CreateKey(FromPem(key.ExportPkcs8PrivateKeyPem()));
            var bcPub = (MLDsaPublicKeyParameters)
                PublicKeyFactory.CreateKey(FromPem(key.ExportSubjectPublicKeyInfoPem()));
            Assert.Equal(bcParams, bcPub.Parameters);
            Assert.Equal(key.ExportMLDsaPrivateSeed(), bcPriv.GetSeed());
            Assert.Equal(key.ExportMLDsaPublicKey(), bcPub.GetEncoded());
        }

        foreach (
            var format in new[]
            {
                MLDsaPrivateKeyParameters.Format.SeedOnly,
                MLDsaPrivateKeyParameters.Format.SeedAndEncoding,
            }
        )
        {
            var bcKey = MLDsaPrivateKeyParameters.FromSeed(
                bcParams,
                RandomNumberGenerator.GetBytes(32),
                format
            );
            var privPem = ToPem(
                "PRIVATE KEY",
                PrivateKeyInfoFactory.CreatePrivateKeyInfo(bcKey).GetEncoded()
            );
            var pubPem = ToPem(
                "PUBLIC KEY",
                SubjectPublicKeyInfoFactory
                    .CreateSubjectPublicKeyInfo(bcKey.GetPublicKey())
                    .GetEncoded()
            );

            using var priv = PlatformMLDsa.ImportFromPem(privPem);
            using var pub = PlatformMLDsa.ImportFromPem(pubPem);
            Assert.Equal(algorithm, priv.Algorithm);
            Assert.Equal(bcKey.GetPublicKey().GetEncoded(), priv.ExportMLDsaPublicKey());
            var sig = priv.SignData(msg);
            Assert.True(pub.VerifyData(msg, sig), $"format {format}");
            Assert.True(BcVerify(bcParams, bcKey.GetPublicKey(), msg, [], sig), $"format {format}");
        }
    }

    /// <summary>
    /// Known answer from OpenSSL 3.6, whose private keys use the PKCS#8 "both" form:
    /// <code>
    /// openssl genpkey -algorithm ML-DSA-87 -out openssl-mldsa87.pem
    /// openssl pkey -in openssl-mldsa87.pem -pubout -out openssl-mldsa87.pem.pub
    /// printf 'dnvm test vector' > msg
    /// openssl pkeyutl -sign -inkey openssl-mldsa87.pem -rawin -in msg -out openssl-mldsa87.msg.sig \
    ///     -pkeyopt 'context-string:dnvm release v1'
    /// </code>
    /// </summary>
    [Fact]
    public void OpenSslInterop()
    {
        Require("ML-DSA-87");
        var msg = Encoding.UTF8.GetBytes("dnvm test vector");
        var ctx = Encoding.UTF8.GetBytes("dnvm release v1");
        using var pub = PlatformMLDsa.ImportFromPem(
            File.ReadAllText(TestData.Path("openssl-mldsa87.pem.pub"))
        );
        using var priv = PlatformMLDsa.ImportFromPem(
            File.ReadAllText(TestData.Path("openssl-mldsa87.pem"))
        );

        var sig = File.ReadAllBytes(TestData.Path("openssl-mldsa87.msg.sig"));
        Assert.True(pub.VerifyData(msg, sig, ctx));
        Assert.True(pub.VerifyData(msg, priv.SignData(msg, ctx), ctx));
        msg[0] ^= 1;
        Assert.False(pub.VerifyData(msg, sig, ctx));
    }

    /// <summary>A PKCS#8 "both" key whose expanded key doesn't belong to its seed is rejected.</summary>
    [Fact]
    public void RejectsMismatchedSeedAndExpandedKey()
    {
        var algorithm = Require("ML-DSA-65");
        var bcParams = BcParams(algorithm);
        var a = MLDsaPrivateKeyParameters.FromSeed(
            bcParams,
            RandomNumberGenerator.GetBytes(32),
            MLDsaPrivateKeyParameters.Format.SeedOnly
        );
        var b = MLDsaPrivateKeyParameters.FromSeed(
            bcParams,
            RandomNumberGenerator.GetBytes(32),
            MLDsaPrivateKeyParameters.Format.SeedOnly
        );
        var pkcs8 = Pkcs8Both("2.16.840.1.101.3.4.3.18", a.GetSeed(), b.GetEncoded());
        Assert.ThrowsAny<CryptographicException>(() => PlatformMLDsa.ImportPkcs8PrivateKey(pkcs8));

        // And the same structure with matching halves is accepted.
        using var key = PlatformMLDsa.ImportPkcs8PrivateKey(
            Pkcs8Both("2.16.840.1.101.3.4.3.18", a.GetSeed(), a.GetEncoded())
        );
        Assert.Equal(a.GetPublicKey().GetEncoded(), key.ExportMLDsaPublicKey());
    }

    /// <summary>
    /// A OneAsymmetricKey (PKCS#8 v2) imports when its public key belongs to its seed, and is
    /// rejected when it doesn't. Only the CryptoKit backend's parsing is ours to test.
    /// </summary>
    [Fact]
    public void Pkcs8V2PublicKeyMustMatchSeed()
    {
        Assert.SkipWhen(MLDsa.IsSupported, "The BCL parses PKCS#8 here");
        var algorithm = Require("ML-DSA-65");
        var bcParams = BcParams(algorithm);
        var a = MLDsaPrivateKeyParameters.FromSeed(
            bcParams,
            RandomNumberGenerator.GetBytes(32),
            MLDsaPrivateKeyParameters.Format.SeedOnly
        );
        var b = MLDsaPrivateKeyParameters.FromSeed(
            bcParams,
            RandomNumberGenerator.GetBytes(32),
            MLDsaPrivateKeyParameters.Format.SeedOnly
        );
        const string oid = "2.16.840.1.101.3.4.3.18";

        using var key = PlatformMLDsa.ImportPkcs8PrivateKey(
            Pkcs8V2(oid, a.GetSeed(), a.GetPublicKey().GetEncoded())
        );
        Assert.Equal(a.GetPublicKey().GetEncoded(), key.ExportMLDsaPublicKey());
        Assert.ThrowsAny<CryptographicException>(() =>
            PlatformMLDsa.ImportPkcs8PrivateKey(
                Pkcs8V2(oid, a.GetSeed(), b.GetPublicKey().GetEncoded())
            )
        );
    }

    [Fact]
    public void RejectsMalformedKeys()
    {
        var algorithm = Require("ML-DSA-65");
        Assert.ThrowsAny<ArgumentException>(() =>
            PlatformMLDsa.ImportMLDsaPublicKey(algorithm, new byte[100])
        );
        Assert.ThrowsAny<ArgumentException>(() =>
            PlatformMLDsa.ImportMLDsaPrivateSeed(algorithm, new byte[31])
        );
        Assert.ThrowsAny<CryptographicException>(() =>
            PlatformMLDsa.ImportSubjectPublicKeyInfo(Spki("2.16.840.1.101.3.4.3.18", new byte[100]))
        );
        Assert.ThrowsAny<CryptographicException>(() =>
            PlatformMLDsa.ImportPkcs8PrivateKey(
                Pkcs8Both("2.16.840.1.101.3.4.3.18", new byte[31], new byte[4032])
            )
        );

        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Assert.ThrowsAny<CryptographicException>(() =>
            PlatformMLDsa.ImportSubjectPublicKeyInfo(ec.ExportSubjectPublicKeyInfo())
        );
        Assert.ThrowsAny<CryptographicException>(() =>
            PlatformMLDsa.ImportPkcs8PrivateKey(ec.ExportPkcs8PrivateKey())
        );
        Assert.ThrowsAny<ArgumentException>(() => PlatformMLDsa.ImportFromPem("no keys here"));

        using var key = PlatformMLDsa.GenerateKey(algorithm);
        var twoKeys =
            key.ExportSubjectPublicKeyInfoPem() + "\n" + key.ExportSubjectPublicKeyInfoPem();
        Assert.ThrowsAny<ArgumentException>(() => PlatformMLDsa.ImportFromPem(twoKeys));
    }

    [Fact]
    public void PublicKeyCannotSign()
    {
        var algorithm = Require("ML-DSA-87");
        using var key = PlatformMLDsa.GenerateKey(algorithm);
        using var pub = PlatformMLDsa.ImportMLDsaPublicKey(algorithm, key.ExportMLDsaPublicKey());
        Assert.ThrowsAny<CryptographicException>(() => pub.SignData([1, 2, 3]));
        Assert.ThrowsAny<CryptographicException>(() => pub.ExportMLDsaPrivateSeed());
        Assert.ThrowsAny<CryptographicException>(() => pub.ExportPkcs8PrivateKey());
    }

    [Fact]
    public void ContextLongerThan255BytesIsRejected()
    {
        using var key = PlatformMLDsa.GenerateKey(Require("ML-DSA-65"));
        Assert.Throws<ArgumentOutOfRangeException>(() => key.SignData([1], new byte[256]));
    }

    /// <summary>What the CryptoKit backend can't do fails clearly rather than silently.</summary>
    [Fact]
    public void CryptoKitUnsupportedOperations()
    {
        Assert.SkipWhen(MLDsa.IsSupported, "The BCL supports ML-DSA here; CryptoKit isn't used");
        Assert.SkipUnless(PlatformMLDsa.IsSupported, "ML-DSA is not supported on this platform");

        Assert.False(PlatformMLDsa.IsAlgorithmSupported(MLDsaAlgorithm.MLDsa44));
        Assert.Throws<PlatformNotSupportedException>(() =>
            PlatformMLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44)
        );
        Assert.Throws<PlatformNotSupportedException>(() =>
            PlatformMLDsa.ImportMLDsaPrivateKey(MLDsaAlgorithm.MLDsa87, new byte[4896])
        );

        using var key = PlatformMLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
        Assert.Throws<PlatformNotSupportedException>(() => key.ExportMLDsaPrivateKey());
        Assert.Throws<PlatformNotSupportedException>(() =>
            key.SignPreHash(new byte[64], "2.16.840.1.101.3.4.2.3", [])
        ); // SHA-512
        Assert.Throws<PlatformNotSupportedException>(() => key.SignMu(new byte[64]));

        var expandedOnly = MLDsaPrivateKeyParameters.FromSeed(
            MLDsaParameters.ml_dsa_87,
            RandomNumberGenerator.GetBytes(32),
            MLDsaPrivateKeyParameters.Format.EncodingOnly
        );
        Assert.Throws<PlatformNotSupportedException>(() =>
            PlatformMLDsa.ImportPkcs8PrivateKey(
                PrivateKeyInfoFactory.CreatePrivateKeyInfo(expandedOnly).GetEncoded()
            )
        );
    }

    internal static byte[] Spki(string oid, byte[] publicKey)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(oid);
            }
            writer.WriteBitString(publicKey);
        }
        return writer.Encode();
    }

    /// <summary>A OneAsymmetricKey (PKCS#8 v2) holding the seed and the public key.</summary>
    internal static byte[] Pkcs8V2(string oid, byte[] seed, byte[] publicKey)
    {
        var inner = new AsnWriter(AsnEncodingRules.DER);
        inner.WriteOctetString(seed, new Asn1Tag(TagClass.ContextSpecific, 0));
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteInteger(1);
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(oid);
            }
            writer.WriteOctetString(inner.Encode());
            writer.WriteBitString(publicKey, 0, new Asn1Tag(TagClass.ContextSpecific, 1));
        }
        return writer.Encode();
    }

    internal static byte[] Pkcs8Both(string oid, byte[] seed, byte[] expanded)
    {
        var inner = new AsnWriter(AsnEncodingRules.DER);
        using (inner.PushSequence())
        {
            inner.WriteOctetString(seed);
            inner.WriteOctetString(expanded);
        }
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteInteger(0);
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(oid);
            }
            writer.WriteOctetString(inner.Encode());
        }
        return writer.Encode();
    }

    private static bool BcVerify(
        MLDsaParameters p,
        MLDsaPublicKeyParameters key,
        byte[] msg,
        byte[] ctx,
        byte[] sig
    )
    {
        var verifier = new MLDsaSigner(p, deterministic: false);
        verifier.Init(false, new ParametersWithContext(key, ctx));
        verifier.BlockUpdate(msg, 0, msg.Length);
        return verifier.VerifySignature(sig);
    }

    private static byte[] BcSign(
        MLDsaParameters p,
        MLDsaPrivateKeyParameters key,
        byte[] msg,
        byte[] ctx
    )
    {
        var signer = new MLDsaSigner(p, deterministic: false);
        signer.Init(true, new ParametersWithContext(key, ctx));
        signer.BlockUpdate(msg, 0, msg.Length);
        return signer.GenerateSignature();
    }
}
