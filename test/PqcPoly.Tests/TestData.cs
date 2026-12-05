using System.Security.Cryptography;
using System.Text.Json;

namespace PqcPoly.Tests;

internal static class TestData
{
    public static string Path(string name) =>
        System.IO.Path.Combine(AppContext.BaseDirectory, "TestData", name);

    /// <summary>The NIST ACVP vectors in <paramref name="file"/>'s <paramref name="section"/> for one parameter set.</summary>
    public static IEnumerable<JsonElement> Acvp(string file, string section, string parameterSet)
    {
        var doc = JsonDocument.Parse(File.ReadAllText(Path(file)));
        var tests = doc
            .RootElement.GetProperty(section)
            .EnumerateArray()
            .Where(t => t.GetProperty("parameterSet").GetString() == parameterSet)
            .ToList();
        Assert.NotEmpty(tests);
        return tests;
    }

    public static byte[] Hex(this JsonElement e, string name) =>
        Convert.FromHexString(e.GetProperty(name).GetString()!);

    public static string Describe(this JsonElement e) =>
        $"tcId {e.GetProperty("tcId")}" + (e.TryGetProperty("reason", out var r) ? $" ({r})" : "");

    public static MLDsaAlgorithm MLDsaAlgorithmFor(string parameterSet) =>
        parameterSet switch
        {
            "ML-DSA-44" => MLDsaAlgorithm.MLDsa44,
            "ML-DSA-65" => MLDsaAlgorithm.MLDsa65,
            "ML-DSA-87" => MLDsaAlgorithm.MLDsa87,
            _ => throw new ArgumentException(parameterSet),
        };

    public static MLKemAlgorithm MLKemAlgorithmFor(string parameterSet) =>
        parameterSet switch
        {
            "ML-KEM-512" => MLKemAlgorithm.MLKem512,
            "ML-KEM-768" => MLKemAlgorithm.MLKem768,
            "ML-KEM-1024" => MLKemAlgorithm.MLKem1024,
            _ => throw new ArgumentException(parameterSet),
        };

    public static byte[] RandomBytes(Random rng, int length)
    {
        var bytes = new byte[length];
        rng.NextBytes(bytes);
        return bytes;
    }

    public static string ToPem(string label, byte[] der) =>
        new string(PemEncoding.Write(label, der));

    public static byte[] FromPem(string pem)
    {
        var fields = PemEncoding.Find(pem);
        return Convert.FromBase64String(pem[fields.Base64Data]);
    }
}
