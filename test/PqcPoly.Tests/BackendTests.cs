namespace PqcPoly.Tests;

/// <summary>
/// Checks which backend this platform uses, and that a platform with none rejects every operation.
/// </summary>
public sealed class BackendTests
{
    /// <summary>
    /// The other tests skip whatever the platform lacks, so a machine without the expected backend
    /// would pass them all. CI sets PQCPOLY_EXPECTED_BACKEND (bcl, cryptokit, or none) to catch that.
    /// </summary>
    [Fact]
    public void BackendIsTheExpectedOne()
    {
        var expected = Environment.GetEnvironmentVariable("PQCPOLY_EXPECTED_BACKEND");
        Assert.SkipWhen(string.IsNullOrEmpty(expected), "PQCPOLY_EXPECTED_BACKEND is not set");
        Assert.Equal(expected, Backend(MLDsa.IsSupported, PlatformMLDsa.IsSupported));
        Assert.Equal(expected, Backend(MLKem.IsSupported, PlatformMLKem.IsSupported));
    }

    private static string Backend(bool bcl, bool platform) =>
        bcl ? "bcl"
        : platform ? "cryptokit"
        : "none";

    [Fact]
    public void NoBackendRejectsEveryMLDsaOperation()
    {
        Assert.SkipWhen(PlatformMLDsa.IsSupported, "ML-DSA is supported on this platform");
        Assert.False(PlatformMLDsa.IsAlgorithmSupported(MLDsaAlgorithm.MLDsa44));
        Assert.False(PlatformMLDsa.IsAlgorithmSupported(MLDsaAlgorithm.MLDsa65));
        Assert.False(PlatformMLDsa.IsAlgorithmSupported(MLDsaAlgorithm.MLDsa87));

        var alg = MLDsaAlgorithm.MLDsa87;
        const string oid = "2.16.840.1.101.3.4.3.19";
        var publicKey = new byte[alg.PublicKeySizeInBytes];
        var seed = new byte[alg.PrivateSeedSizeInBytes];
        var expanded = new byte[alg.PrivateKeySizeInBytes];
        Assert.Throws<PlatformNotSupportedException>(() => PlatformMLDsa.GenerateKey(alg));
        Assert.Throws<PlatformNotSupportedException>(() =>
            PlatformMLDsa.ImportMLDsaPublicKey(alg, publicKey)
        );
        Assert.Throws<PlatformNotSupportedException>(() =>
            PlatformMLDsa.ImportMLDsaPrivateSeed(alg, seed)
        );
        Assert.Throws<PlatformNotSupportedException>(() =>
            PlatformMLDsa.ImportMLDsaPrivateKey(alg, expanded)
        );
        Assert.Throws<PlatformNotSupportedException>(() =>
            PlatformMLDsa.ImportSubjectPublicKeyInfo(MLDsaTests.Spki(oid, publicKey))
        );
        Assert.Throws<PlatformNotSupportedException>(() =>
            PlatformMLDsa.ImportPkcs8PrivateKey(MLDsaTests.Pkcs8Both(oid, seed, expanded))
        );
        Assert.Throws<PlatformNotSupportedException>(() =>
            PlatformMLDsa.ImportFromPem("no keys here")
        );
    }

    [Fact]
    public void NoBackendRejectsEveryMLKemOperation()
    {
        Assert.SkipWhen(PlatformMLKem.IsSupported, "ML-KEM is supported on this platform");
        Assert.False(PlatformMLKem.IsAlgorithmSupported(MLKemAlgorithm.MLKem512));
        Assert.False(PlatformMLKem.IsAlgorithmSupported(MLKemAlgorithm.MLKem768));
        Assert.False(PlatformMLKem.IsAlgorithmSupported(MLKemAlgorithm.MLKem1024));

        var alg = MLKemAlgorithm.MLKem1024;
        const string oid = "2.16.840.1.101.3.4.4.3";
        var publicKey = new byte[alg.EncapsulationKeySizeInBytes];
        var seed = new byte[alg.PrivateSeedSizeInBytes];
        var expanded = new byte[alg.DecapsulationKeySizeInBytes];
        Assert.Throws<PlatformNotSupportedException>(() => PlatformMLKem.GenerateKey(alg));
        Assert.Throws<PlatformNotSupportedException>(() =>
            PlatformMLKem.ImportEncapsulationKey(alg, publicKey)
        );
        Assert.Throws<PlatformNotSupportedException>(() =>
            PlatformMLKem.ImportPrivateSeed(alg, seed)
        );
        Assert.Throws<PlatformNotSupportedException>(() =>
            PlatformMLKem.ImportDecapsulationKey(alg, expanded)
        );
        Assert.Throws<PlatformNotSupportedException>(() =>
            PlatformMLKem.ImportSubjectPublicKeyInfo(MLDsaTests.Spki(oid, publicKey))
        );
        Assert.Throws<PlatformNotSupportedException>(() =>
            PlatformMLKem.ImportPkcs8PrivateKey(MLDsaTests.Pkcs8Both(oid, seed, expanded))
        );
        Assert.Throws<PlatformNotSupportedException>(() =>
            PlatformMLKem.ImportFromPem("no keys here")
        );
    }
}
