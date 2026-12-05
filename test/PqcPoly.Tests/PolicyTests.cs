using System.Formats.Asn1;
using System.Reflection;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.X509;
using static PqcPoly.Tests.TestData;

namespace PqcPoly.Tests;

/// <summary>
/// PqcPoly supports only ML-DSA-87, ML-KEM-1024, and Composite ML-DSA-87 with ECDSA P-384 or
/// P-521 (NSA advisory PP-26-4956), on every platform: every way of making a key of another
/// parameter set throws PlatformNotSupportedException, even where .NET supports it. The keys are
/// real, made by BouncyCastle, so they'd import if not for the policy.
/// </summary>
public sealed class PolicyTests
{
    [Fact]
    public void OnlyAllowedAlgorithmsAreSupported()
    {
        Assert.Equal(
            PlatformMLDsa.IsSupported,
            PlatformMLDsa.IsAlgorithmSupported(MLDsaAlgorithm.MLDsa87)
        );
        Assert.False(PlatformMLDsa.IsAlgorithmSupported(MLDsaAlgorithm.MLDsa44));
        Assert.False(PlatformMLDsa.IsAlgorithmSupported(MLDsaAlgorithm.MLDsa65));

        Assert.Equal(
            PlatformMLKem.IsSupported,
            PlatformMLKem.IsAlgorithmSupported(MLKemAlgorithm.MLKem1024)
        );
        Assert.False(PlatformMLKem.IsAlgorithmSupported(MLKemAlgorithm.MLKem512));
        Assert.False(PlatformMLKem.IsAlgorithmSupported(MLKemAlgorithm.MLKem768));

        var allowed = new[]
        {
            CompositeMLDsaAlgorithm.MLDsa87WithECDsaP384,
            CompositeMLDsaAlgorithm.MLDsa87WithECDsaP521,
        };
        // On .NET 11, .NET uses Windows' CNG for Composite ML-DSA on Windows, and CNG doesn't
        // support ML-DSA-87 with P-521: there it's unsupported, as it is in .NET.
        bool cng = OperatingSystem.IsWindows() && Environment.Version.Major >= 11;
        foreach (var algorithm in AllCompositeAlgorithms())
        {
            bool expected =
                allowed.Contains(algorithm)
                && PlatformCompositeMLDsa.IsSupported
                && !(cng && algorithm == CompositeMLDsaAlgorithm.MLDsa87WithECDsaP521);
            Assert.True(
                PlatformCompositeMLDsa.IsAlgorithmSupported(algorithm) == expected,
                algorithm.Name
            );
        }
        if (cng && PlatformCompositeMLDsa.IsSupported)
        {
            Assert.Throws<PlatformNotSupportedException>(() =>
                PlatformCompositeMLDsa.GenerateKey(CompositeMLDsaAlgorithm.MLDsa87WithECDsaP521)
            );
        }
    }

    [Theory]
    [InlineData("ML-DSA-44")]
    [InlineData("ML-DSA-65")]
    public void RejectsMLDsa(string parameterSet)
    {
        var algorithm = MLDsaAlgorithmFor(parameterSet);
        var bcKey = MLDsaPrivateKeyParameters.FromSeed(
            MLDsaTests.BcParams(algorithm),
            RandomNumberGenerator.GetBytes(32),
            MLDsaPrivateKeyParameters.Format.SeedAndEncoding
        );
        var spki = SubjectPublicKeyInfoFactory
            .CreateSubjectPublicKeyInfo(bcKey.GetPublicKey())
            .GetEncoded();
        var pkcs8 = PrivateKeyInfoFactory.CreatePrivateKeyInfo(bcKey).GetEncoded();

        Rejected(() => PlatformMLDsa.GenerateKey(algorithm));
        Rejected(() =>
            PlatformMLDsa.ImportMLDsaPublicKey(algorithm, bcKey.GetPublicKey().GetEncoded())
        );
        Rejected(() => PlatformMLDsa.ImportMLDsaPrivateSeed(algorithm, bcKey.GetSeed()));
        Rejected(() => PlatformMLDsa.ImportMLDsaPrivateKey(algorithm, bcKey.GetEncoded()));
        Rejected(() => PlatformMLDsa.ImportSubjectPublicKeyInfo(spki));
        Rejected(() => PlatformMLDsa.ImportPkcs8PrivateKey(pkcs8));
        Rejected(() => PlatformMLDsa.ImportFromPem(ToPem("PUBLIC KEY", spki)));
        Rejected(() => PlatformMLDsa.ImportFromPem(ToPem("PRIVATE KEY", pkcs8)));
    }

    [Theory]
    [InlineData("ML-KEM-512")]
    [InlineData("ML-KEM-768")]
    public void RejectsMLKem(string parameterSet)
    {
        var algorithm = MLKemAlgorithmFor(parameterSet);
        var bcKey = MLKemPrivateKeyParameters.FromSeed(
            MLKemTests.BcParams(algorithm),
            RandomNumberGenerator.GetBytes(64),
            MLKemPrivateKeyParameters.Format.SeedAndEncoding
        );
        var spki = SubjectPublicKeyInfoFactory
            .CreateSubjectPublicKeyInfo(bcKey.GetPublicKey())
            .GetEncoded();
        var pkcs8 = PrivateKeyInfoFactory.CreatePrivateKeyInfo(bcKey).GetEncoded();

        Rejected(() => PlatformMLKem.GenerateKey(algorithm));
        Rejected(() =>
            PlatformMLKem.ImportEncapsulationKey(algorithm, bcKey.GetPublicKeyEncoded())
        );
        Rejected(() => PlatformMLKem.ImportPrivateSeed(algorithm, bcKey.GetSeed()));
        Rejected(() => PlatformMLKem.ImportDecapsulationKey(algorithm, bcKey.GetEncoded()));
        Rejected(() => PlatformMLKem.ImportSubjectPublicKeyInfo(spki));
        Rejected(() => PlatformMLKem.ImportPkcs8PrivateKey(pkcs8));
        Rejected(() => PlatformMLKem.ImportFromPem(ToPem("PUBLIC KEY", spki)));
        Rejected(() => PlatformMLKem.ImportFromPem(ToPem("PRIVATE KEY", pkcs8)));
    }

    /// <summary>Composite algorithms on curves .NET supports everywhere, so only the policy rejects them.</summary>
    [Theory]
    [InlineData("MLDsa44WithECDsaP256", "1.3.6.1.5.5.7.6.40", "ML-DSA-44", "P-256")]
    [InlineData("MLDsa65WithECDsaP256", "1.3.6.1.5.5.7.6.45", "ML-DSA-65", "P-256")]
    [InlineData("MLDsa65WithECDsaP384", "1.3.6.1.5.5.7.6.46", "ML-DSA-65", "P-384")]
    public void RejectsCompositeMLDsa(string name, string oid, string mldsa, string curveName)
    {
        var algorithm = (CompositeMLDsaAlgorithm)
            typeof(CompositeMLDsaAlgorithm).GetProperty(name)!.GetValue(null)!;
        var (curve, curveOid) =
            curveName == "P-256"
                ? (ECCurve.NamedCurves.nistP256, "1.2.840.10045.3.1.7")
                : (ECCurve.NamedCurves.nistP384, "1.3.132.0.34");

        // A valid key: an ML-DSA key from BouncyCastle and an ECDSA key from .NET.
        var bcKey = MLDsaPrivateKeyParameters.FromSeed(
            MLDsaTests.BcParams(MLDsaAlgorithmFor(mldsa)),
            RandomNumberGenerator.GetBytes(32),
            MLDsaPrivateKeyParameters.Format.SeedOnly
        );
        using var ecdsa = ECDsa.Create(curve);
        var ec = ecdsa.ExportParameters(includePrivateParameters: true);
        byte[] publicKey = [.. bcKey.GetPublicKey().GetEncoded(), 0x04, .. ec.Q.X!, .. ec.Q.Y!];
        byte[] privateKey = [.. bcKey.GetSeed(), .. ECPrivateKey(ec.D!, curveOid)];
        var spki = MLDsaTests.Spki(oid, publicKey);
        var pkcs8 = Pkcs8(oid, privateKey);

        Rejected(() => PlatformCompositeMLDsa.GenerateKey(algorithm));
        Rejected(() => PlatformCompositeMLDsa.ImportCompositeMLDsaPublicKey(algorithm, publicKey));
        Rejected(() =>
            PlatformCompositeMLDsa.ImportCompositeMLDsaPrivateKey(algorithm, privateKey)
        );
        Rejected(() => PlatformCompositeMLDsa.ImportSubjectPublicKeyInfo(spki));
        Rejected(() => PlatformCompositeMLDsa.ImportPkcs8PrivateKey(pkcs8));
        Rejected(() => PlatformCompositeMLDsa.ImportFromPem(ToPem("PUBLIC KEY", spki)));
        Rejected(() => PlatformCompositeMLDsa.ImportFromPem(ToPem("PRIVATE KEY", pkcs8)));
    }

    private static void Rejected(Func<IDisposable> import) =>
        Assert.Throws<PlatformNotSupportedException>(import);

    private static IEnumerable<CompositeMLDsaAlgorithm> AllCompositeAlgorithms() =>
        typeof(CompositeMLDsaAlgorithm)
            .GetProperties(BindingFlags.Public | BindingFlags.Static)
            .Where(p => p.PropertyType == typeof(CompositeMLDsaAlgorithm))
            .Select(p => (CompositeMLDsaAlgorithm)p.GetValue(null)!);

    /// <summary>An RFC 5915 ECPrivateKey with the named curve and no public key.</summary>
    private static byte[] ECPrivateKey(byte[] d, string curveOid)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteInteger(1);
            writer.WriteOctetString(d);
            using (
                writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true))
            )
            {
                writer.WriteObjectIdentifier(curveOid);
            }
        }
        return writer.Encode();
    }

    private static byte[] Pkcs8(string oid, byte[] privateKey)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteInteger(0);
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(oid);
            }
            writer.WriteOctetString(privateKey);
        }
        return writer.Encode();
    }
}
