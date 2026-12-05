using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using static PqcPoly.Tests.TestData;

namespace PqcPoly.Tests;

/// <summary>
/// Validates PlatformMLKem against NIST's ACVP vectors and BouncyCastle, on whichever backend this
/// platform uses: the BCL where MLKem.IsSupported, else CryptoKit.
/// </summary>
public sealed class MLKemTests
{
    private const string Acvp = "acvp-mlkem.json";

    private static MLKemAlgorithm Require(string parameterSet)
    {
        var algorithm = MLKemAlgorithmFor(parameterSet);
        Assert.SkipUnless(
            PlatformMLKem.IsAlgorithmSupported(algorithm),
            $"{parameterSet} is not supported on this platform"
        );
        return algorithm;
    }

    private static MLKemParameters BcParams(MLKemAlgorithm algorithm) =>
        algorithm == MLKemAlgorithm.MLKem512 ? MLKemParameters.ml_kem_512
        : algorithm == MLKemAlgorithm.MLKem768 ? MLKemParameters.ml_kem_768
        : MLKemParameters.ml_kem_1024;

    /// <summary>ACVP keyGen: the seed d || z must produce the expected encapsulation key.</summary>
    [Theory]
    [InlineData("ML-KEM-512")]
    [InlineData("ML-KEM-768")]
    [InlineData("ML-KEM-1024")]
    public void AcvpKeyGen(string parameterSet)
    {
        var algorithm = Require(parameterSet);
        foreach (var t in TestData.Acvp(Acvp, "keyGen", parameterSet))
        {
            using var key = PlatformMLKem.ImportPrivateSeed(
                algorithm,
                [.. t.Hex("d"), .. t.Hex("z")]
            );
            Assert.True(
                t.Hex("ek").AsSpan().SequenceEqual(key.ExportEncapsulationKey()),
                t.Describe()
            );
        }
    }

    /// <summary>
    /// ACVP encapsulation key check (FIPS 203 section 7.2): keys with coefficients that aren't
    /// reduced mod q must be rejected on import.
    /// </summary>
    [Theory]
    [InlineData("ML-KEM-512")]
    [InlineData("ML-KEM-768")]
    [InlineData("ML-KEM-1024")]
    public void AcvpEncapsulationKeyCheck(string parameterSet)
    {
        var algorithm = Require(parameterSet);
        foreach (var t in TestData.Acvp(Acvp, "encapsulationKeyCheck", parameterSet))
        {
            if (t.GetProperty("testPassed").GetBoolean())
            {
                using var key = PlatformMLKem.ImportEncapsulationKey(algorithm, t.Hex("ek"));
            }
            else
            {
                Assert.ThrowsAny<CryptographicException>(() =>
                    PlatformMLKem.ImportEncapsulationKey(algorithm, t.Hex("ek"))
                );
            }
        }
    }

    /// <summary>
    /// ACVP decapsulation, including implicit rejection of modified ciphertexts. The vectors only
    /// give the expanded decapsulation key, which CryptoKit can't import.
    /// </summary>
    [Theory]
    [InlineData("ML-KEM-512")]
    [InlineData("ML-KEM-768")]
    [InlineData("ML-KEM-1024")]
    public void AcvpDecapsulation(string parameterSet)
    {
        var algorithm = Require(parameterSet);
        Assert.SkipUnless(
            MLKem.IsSupported,
            "Needs expanded decapsulation keys, which CryptoKit can't import"
        );
        foreach (var t in TestData.Acvp(Acvp, "decapsulation", parameterSet))
        {
            using var key = PlatformMLKem.ImportDecapsulationKey(algorithm, t.Hex("dk"));
            Assert.True(
                t.Hex("k").AsSpan().SequenceEqual(key.Decapsulate(t.Hex("c"))),
                t.Describe()
            );
        }
    }

    /// <summary>
    /// Shared secrets agree with BouncyCastle in both directions. Modified ciphertexts produce the
    /// same implicit-rejection secret in both, which checks z is in the right place in the seed.
    /// </summary>
    [Theory]
    [InlineData("ML-KEM-512")]
    [InlineData("ML-KEM-768")]
    [InlineData("ML-KEM-1024")]
    public void DifferentialEncapsulateDecapsulate(string parameterSet)
    {
        var algorithm = Require(parameterSet);
        var bcParams = BcParams(algorithm);
        var rng = new Random(203);
        for (int i = 0; i < 20; i++)
        {
            using var key = PlatformMLKem.GenerateKey(algorithm);
            var bcPriv = MLKemPrivateKeyParameters.FromSeed(bcParams, key.ExportPrivateSeed());
            var bcPub = MLKemPublicKeyParameters.FromEncoding(
                bcParams,
                key.ExportEncapsulationKey()
            );
            Assert.Equal(key.ExportEncapsulationKey(), bcPriv.GetPublicKeyEncoded());

            key.Encapsulate(out byte[] ourCiphertext, out byte[] ourSecret);
            Assert.Equal(ourSecret, BcDecapsulate(bcParams, bcPriv, ourCiphertext));

            var (theirCiphertext, theirSecret) = BcEncapsulate(bcParams, bcPub);
            Assert.Equal(theirSecret, key.Decapsulate(theirCiphertext));

            var modified = (byte[])theirCiphertext.Clone();
            modified[rng.Next(modified.Length)] ^= (byte)(1 << rng.Next(8));
            var rejected = key.Decapsulate(modified);
            Assert.NotEqual(theirSecret, rejected);
            Assert.Equal(BcDecapsulate(bcParams, bcPriv, modified), rejected);
        }
    }

    /// <summary>
    /// Our PKCS#8 and SPKI keys parse in BouncyCastle as the same key, and BouncyCastle's parse in
    /// ours, in each private key form it writes.
    /// </summary>
    [Theory]
    [InlineData("ML-KEM-512")]
    [InlineData("ML-KEM-768")]
    [InlineData("ML-KEM-1024")]
    public void DifferentialKeyEncoding(string parameterSet)
    {
        var algorithm = Require(parameterSet);
        var bcParams = BcParams(algorithm);

        using (var key = PlatformMLKem.GenerateKey(algorithm))
        {
            var bcPriv = (MLKemPrivateKeyParameters)
                PrivateKeyFactory.CreateKey(FromPem(key.ExportPkcs8PrivateKeyPem()));
            var bcPub = (MLKemPublicKeyParameters)
                PublicKeyFactory.CreateKey(FromPem(key.ExportSubjectPublicKeyInfoPem()));
            Assert.Equal(bcParams, bcPub.Parameters);
            Assert.Equal(key.ExportPrivateSeed(), bcPriv.GetSeed());
            Assert.Equal(key.ExportEncapsulationKey(), bcPub.GetEncoded());
        }

        foreach (
            var format in new[]
            {
                MLKemPrivateKeyParameters.Format.SeedOnly,
                MLKemPrivateKeyParameters.Format.SeedAndEncoding,
            }
        )
        {
            var bcKey = MLKemPrivateKeyParameters.FromSeed(
                bcParams,
                RandomNumberGenerator.GetBytes(64),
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

            using var priv = PlatformMLKem.ImportFromPem(privPem);
            using var pub = PlatformMLKem.ImportFromPem(pubPem);
            Assert.Equal(algorithm, priv.Algorithm);
            Assert.Equal(bcKey.GetPublicKeyEncoded(), priv.ExportEncapsulationKey());
            pub.Encapsulate(out byte[] ciphertext, out byte[] secret);
            Assert.Equal(secret, priv.Decapsulate(ciphertext));
            Assert.Equal(secret, BcDecapsulate(bcParams, bcKey, ciphertext));
        }
    }

    /// <summary>A PKCS#8 "both" key whose expanded key doesn't belong to its seed is rejected.</summary>
    [Fact]
    public void RejectsMismatchedSeedAndExpandedKey()
    {
        var algorithm = Require("ML-KEM-768");
        var bcParams = BcParams(algorithm);
        var a = MLKemPrivateKeyParameters.FromSeed(bcParams, RandomNumberGenerator.GetBytes(64));
        var b = MLKemPrivateKeyParameters.FromSeed(bcParams, RandomNumberGenerator.GetBytes(64));
        Assert.ThrowsAny<CryptographicException>(() =>
            PlatformMLKem.ImportPkcs8PrivateKey(
                MLDsaTests.Pkcs8Both("2.16.840.1.101.3.4.4.2", a.GetSeed(), b.GetEncoded())
            )
        );

        using var key = PlatformMLKem.ImportPkcs8PrivateKey(
            MLDsaTests.Pkcs8Both("2.16.840.1.101.3.4.4.2", a.GetSeed(), a.GetEncoded())
        );
        Assert.Equal(a.GetPublicKeyEncoded(), key.ExportEncapsulationKey());
    }

    /// <summary>
    /// A OneAsymmetricKey (PKCS#8 v2) imports when its public key belongs to its seed, and is
    /// rejected when it doesn't. Only the CryptoKit backend's parsing is ours to test.
    /// </summary>
    [Fact]
    public void Pkcs8V2PublicKeyMustMatchSeed()
    {
        Assert.SkipWhen(MLKem.IsSupported, "The BCL parses PKCS#8 here");
        var algorithm = Require("ML-KEM-768");
        var bcParams = BcParams(algorithm);
        var a = MLKemPrivateKeyParameters.FromSeed(bcParams, RandomNumberGenerator.GetBytes(64));
        var b = MLKemPrivateKeyParameters.FromSeed(bcParams, RandomNumberGenerator.GetBytes(64));
        const string oid = "2.16.840.1.101.3.4.4.2";

        using var key = PlatformMLKem.ImportPkcs8PrivateKey(
            MLDsaTests.Pkcs8V2(oid, a.GetSeed(), a.GetPublicKeyEncoded())
        );
        Assert.Equal(a.GetPublicKeyEncoded(), key.ExportEncapsulationKey());
        Assert.ThrowsAny<CryptographicException>(() =>
            PlatformMLKem.ImportPkcs8PrivateKey(
                MLDsaTests.Pkcs8V2(oid, a.GetSeed(), b.GetPublicKeyEncoded())
            )
        );
    }

    [Fact]
    public void PublicKeyCannotDecapsulate()
    {
        var algorithm = Require("ML-KEM-768");
        using var key = PlatformMLKem.GenerateKey(algorithm);
        using var pub = PlatformMLKem.ImportEncapsulationKey(
            algorithm,
            key.ExportEncapsulationKey()
        );
        pub.Encapsulate(out byte[] ciphertext, out _);
        Assert.ThrowsAny<CryptographicException>(() => pub.Decapsulate(ciphertext));
        Assert.ThrowsAny<CryptographicException>(() => pub.ExportPrivateSeed());
        Assert.ThrowsAny<CryptographicException>(() => pub.ExportPkcs8PrivateKey());
    }

    [Fact]
    public void RejectsMalformedKeys()
    {
        var algorithm = Require("ML-KEM-768");
        Assert.ThrowsAny<ArgumentException>(() =>
            PlatformMLKem.ImportEncapsulationKey(algorithm, new byte[100])
        );
        Assert.ThrowsAny<ArgumentException>(() =>
            PlatformMLKem.ImportPrivateSeed(algorithm, new byte[32])
        );
        Assert.ThrowsAny<CryptographicException>(() =>
            PlatformMLKem.ImportSubjectPublicKeyInfo(
                MLDsaTests.Spki("2.16.840.1.101.3.4.4.2", new byte[100])
            )
        );
        Assert.ThrowsAny<CryptographicException>(() =>
            PlatformMLKem.ImportPkcs8PrivateKey(
                MLDsaTests.Pkcs8Both("2.16.840.1.101.3.4.4.2", new byte[32], new byte[2400])
            )
        );

        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Assert.ThrowsAny<CryptographicException>(() =>
            PlatformMLKem.ImportSubjectPublicKeyInfo(ec.ExportSubjectPublicKeyInfo())
        );
        Assert.ThrowsAny<CryptographicException>(() =>
            PlatformMLKem.ImportPkcs8PrivateKey(ec.ExportPkcs8PrivateKey())
        );

        // An ML-DSA key isn't an ML-KEM key.
        using var dsa = PlatformMLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        Assert.ThrowsAny<CryptographicException>(() =>
            PlatformMLKem.ImportFromPem(dsa.ExportSubjectPublicKeyInfoPem())
        );
    }

    [Fact]
    public void CryptoKitUnsupportedOperations()
    {
        Assert.SkipWhen(MLKem.IsSupported, "The BCL supports ML-KEM here; CryptoKit isn't used");
        Assert.SkipUnless(PlatformMLKem.IsSupported, "ML-KEM is not supported on this platform");

        Assert.False(PlatformMLKem.IsAlgorithmSupported(MLKemAlgorithm.MLKem512));
        Assert.Throws<PlatformNotSupportedException>(() =>
            PlatformMLKem.GenerateKey(MLKemAlgorithm.MLKem512)
        );
        Assert.Throws<PlatformNotSupportedException>(() =>
            PlatformMLKem.ImportDecapsulationKey(MLKemAlgorithm.MLKem768, new byte[2400])
        );

        using var key = PlatformMLKem.GenerateKey(MLKemAlgorithm.MLKem768);
        Assert.Throws<PlatformNotSupportedException>(() => key.ExportDecapsulationKey());

        var expandedOnly = MLKemPrivateKeyParameters.FromSeed(
            MLKemParameters.ml_kem_768,
            RandomNumberGenerator.GetBytes(64),
            MLKemPrivateKeyParameters.Format.EncodingOnly
        );
        Assert.Throws<PlatformNotSupportedException>(() =>
            PlatformMLKem.ImportPkcs8PrivateKey(
                PrivateKeyInfoFactory.CreatePrivateKeyInfo(expandedOnly).GetEncoded()
            )
        );
    }

    private static (byte[] Ciphertext, byte[] Secret) BcEncapsulate(
        MLKemParameters p,
        MLKemPublicKeyParameters key
    )
    {
        var encapsulator = new MLKemEncapsulator(p);
        encapsulator.Init(key);
        var ciphertext = new byte[encapsulator.EncapsulationLength];
        var secret = new byte[encapsulator.SecretLength];
        encapsulator.Encapsulate(ciphertext, 0, ciphertext.Length, secret, 0, secret.Length);
        return (ciphertext, secret);
    }

    private static byte[] BcDecapsulate(
        MLKemParameters p,
        MLKemPrivateKeyParameters key,
        byte[] ciphertext
    )
    {
        var decapsulator = new MLKemDecapsulator(p);
        decapsulator.Init(key);
        var secret = new byte[decapsulator.SecretLength];
        decapsulator.Decapsulate(ciphertext, 0, ciphertext.Length, secret, 0, secret.Length);
        return secret;
    }
}
