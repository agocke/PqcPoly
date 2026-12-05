using System.Security.Cryptography;
using PqcPoly;

Console.WriteLine(
    $"MLDsa.IsSupported={MLDsa.IsSupported} PlatformMLDsa.IsSupported={PlatformMLDsa.IsSupported}"
);
Console.WriteLine(
    $"MLKem.IsSupported={MLKem.IsSupported} PlatformMLKem.IsSupported={PlatformMLKem.IsSupported}"
);

using (var key = PlatformMLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87))
using (var pub = PlatformMLDsa.ImportFromPem(key.ExportSubjectPublicKeyInfoPem()))
{
    var data = "hello"u8.ToArray();
    var sig = key.SignData(data, "ctx"u8.ToArray());
    Check(
        "ML-DSA-87 sign/verify",
        pub.VerifyData(data, sig, "ctx"u8.ToArray()) && !pub.VerifyData(data, sig)
    );
}

using (var key = PlatformMLKem.GenerateKey(MLKemAlgorithm.MLKem1024))
using (var pub = PlatformMLKem.ImportFromPem(key.ExportSubjectPublicKeyInfoPem()))
{
    pub.Encapsulate(out byte[] ciphertext, out byte[] secret);
    Check(
        "ML-KEM-1024 encapsulate/decapsulate",
        secret.AsSpan().SequenceEqual(key.Decapsulate(ciphertext))
    );
}

using (var key = PlatformCompositeMLDsa.GenerateKey(CompositeMLDsaAlgorithm.MLDsa87WithECDsaP384))
using (var pub = PlatformCompositeMLDsa.ImportFromPem(key.ExportSubjectPublicKeyInfoPem()))
{
    var data = "hello"u8.ToArray();
    var sig = key.SignData(data, "ctx"u8.ToArray());
    Check(
        "Composite ML-DSA-87/P-384 sign/verify",
        pub.VerifyData(data, sig, "ctx"u8.ToArray()) && !pub.VerifyData(data, sig)
    );
}

static void Check(string name, bool ok)
{
    Console.WriteLine($"{name}: {(ok ? "ok" : "FAILED")}");
    if (!ok)
    {
        Environment.Exit(1);
    }
}
