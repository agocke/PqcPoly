using System.Formats.Asn1;

namespace PqcPoly.Tests;

/// <summary>
/// KeyFormats, which the CryptoKit and managed Composite ML-DSA backends use. .NET decodes the
/// containers, so these test the checks made on top of its decoders, and the one format read here:
/// the ML-DSA/ML-KEM private key CHOICE.
/// </summary>
public sealed class KeyFormatsTests
{
    private const string Oid = "2.16.840.1.101.3.4.3.19";
    private static readonly byte[] s_seed = [.. Enumerable.Range(1, 32).Select(i => (byte)i)];
    private static readonly byte[] s_expanded = [.. Enumerable.Range(1, 100).Select(i => (byte)i)];
    private static readonly Asn1Tag s_seedTag = new(TagClass.ContextSpecific, 0);

    private static byte[] Encode(
        Action<AsnWriter> write,
        AsnEncodingRules rules = AsnEncodingRules.DER
    )
    {
        var writer = new AsnWriter(rules);
        write(writer);
        return writer.Encode();
    }

    private static byte[] Seed() => Encode(w => w.WriteOctetString(s_seed, s_seedTag));

    private static byte[] Expanded() => Encode(w => w.WriteOctetString(s_expanded));

    private static byte[] Both(Action<AsnWriter>? extra = null) =>
        Encode(w =>
        {
            using (w.PushSequence())
            {
                w.WriteOctetString(s_seed);
                w.WriteOctetString(s_expanded);
                extra?.Invoke(w);
            }
        });

    private static byte[] Pkcs8(
        byte[] privateKey,
        Action<AsnWriter>? parameters = null,
        Action<AsnWriter>? extra = null
    ) =>
        Encode(w =>
        {
            using (w.PushSequence())
            {
                w.WriteInteger(0);
                using (w.PushSequence())
                {
                    w.WriteObjectIdentifier(Oid);
                    parameters?.Invoke(w);
                }
                w.WriteOctetString(privateKey);
                extra?.Invoke(w);
            }
        });

    private static byte[] Spki(Action<AsnWriter>? parameters = null) =>
        Encode(w =>
        {
            using (w.PushSequence())
            {
                using (w.PushSequence())
                {
                    w.WriteObjectIdentifier(Oid);
                    parameters?.Invoke(w);
                }
                w.WriteBitString(s_expanded);
            }
        });

    [Fact]
    public void ReadsEachPrivateKeyForm()
    {
        var (seed, expanded) = KeyFormats.ReadSeedOrExpandedKey(Seed());
        Assert.Equal(s_seed, seed?.ToArray());
        Assert.Null(expanded);

        (seed, expanded) = KeyFormats.ReadSeedOrExpandedKey(Expanded());
        Assert.Null(seed);
        Assert.Equal(s_expanded, expanded?.ToArray());

        (seed, expanded) = KeyFormats.ReadSeedOrExpandedKey(Both());
        Assert.Equal(s_seed, seed?.ToArray());
        Assert.Equal(s_expanded, expanded?.ToArray());
    }

    public static TheoryData<string, byte[]> MalformedPrivateKeys =>
        new()
        {
            { "empty", [] },
            { "trailing data", [.. Seed(), 0] },
            { "truncated", Seed()[..^1] },
            { "other type", Encode(w => w.WriteInteger(1)) },
            {
                "seed tagged [1]",
                Encode(w => w.WriteOctetString(s_seed, new Asn1Tag(TagClass.ContextSpecific, 1)))
            },
            { "both with an extra field", Both(w => w.WriteNull()) },
            {
                "both without the expanded key",
                Encode(w =>
                {
                    using (w.PushSequence())
                        w.WriteOctetString(s_seed);
                })
            },
            {
                "constructed octet string (CER)",
                Encode(w => w.WriteOctetString(new byte[1001]), AsnEncodingRules.CER)
            },
        };

    [Theory]
    [MemberData(nameof(MalformedPrivateKeys))]
    public void RejectsMalformedPrivateKeys(string name, byte[] encoded)
    {
        _ = name;
        Assert.Throws<CryptographicException>(() => KeyFormats.ReadSeedOrExpandedKey(encoded));
    }

    [Fact]
    public void ReadsPkcs8()
    {
        using var key = KeyFormats.ReadPkcs8(Pkcs8(Seed()));
        Assert.Equal(Oid, key.Oid);
        Assert.Equal(Seed(), key.PrivateKey.ToArray());
    }

    public static TheoryData<string, byte[]> MalformedPkcs8 =>
        new()
        {
            { "algorithm parameters", Pkcs8(Seed(), parameters: w => w.WriteNull()) },
            { "trailing data", [.. Pkcs8(Seed()), 0] },
            { "unknown field", Pkcs8(Seed(), extra: w => w.WriteInteger(5)) },
            {
                "version 0 with a public key",
                Pkcs8(Seed(), extra: w =>
                    w.WriteBitString([1], 0, new Asn1Tag(TagClass.ContextSpecific, 1))
                )
            },
        };

    [Theory]
    [MemberData(nameof(MalformedPkcs8))]
    public void RejectsMalformedPkcs8(string name, byte[] encoded)
    {
        _ = name;
        Assert.ThrowsAny<CryptographicException>(() => KeyFormats.ReadPkcs8(encoded));
    }

    [Fact]
    public void ReadsSubjectPublicKeyInfo()
    {
        var (oid, publicKey) = KeyFormats.ReadSubjectPublicKeyInfo(Spki());
        Assert.Equal(Oid, oid);
        Assert.Equal(s_expanded, publicKey);
        Assert.ThrowsAny<CryptographicException>(() =>
            KeyFormats.ReadSubjectPublicKeyInfo(Spki(parameters: w => w.WriteNull()))
        );
        Assert.ThrowsAny<CryptographicException>(() =>
            KeyFormats.ReadSubjectPublicKeyInfo([.. Spki(), 0])
        );
    }

    [Fact]
    public void PemDecodesTheKeyAndIgnoresOtherLabels()
    {
        var der = Pkcs8(Seed());
        var pem =
            PemEncoding.WriteString("CERTIFICATE", [1, 2, 3])
            + "\n"
            + PemEncoding.WriteString("PRIVATE KEY", der);
        var (label, decoded) = KeyFormats.ReadPem(pem);
        Assert.Equal("PRIVATE KEY", label);
        Assert.Equal(der, decoded.Span.ToArray());
    }
}
