# PqcPoly

polyfill for platform Post Quantum Cryptography in .net 10-11. Notably, MacOS ships with platform support for PQC but .net 10-11 don't support it. This package P/Invokes into cryptokit to enable PQC on MacOS 26+. 

```sh
dotnet add package PqcPoly
```

```csharp
using System.Security.Cryptography;
using PqcPoly;

using MLDsa key = PlatformMLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
byte[] signature = key.SignData(data, context);
string publicKeyPem = key.ExportSubjectPublicKeyInfoPem();

using MLDsa publicKey = PlatformMLDsa.ImportFromPem(publicKeyPem);
bool valid = publicKey.VerifyData(data, signature, context);

using MLKem kem = PlatformMLKem.ImportFromPem(peerPublicKeyPem);
kem.Encapsulate(out byte[] ciphertext, out byte[] sharedSecret);

using CompositeMLDsa hybrid = PlatformCompositeMLDsa.GenerateKey(CompositeMLDsaAlgorithm.MLDsa87WithECDsaP384);
```

`PlatformMLDsa`, `PlatformMLKem`, and `PlatformCompositeMLDsa` mirror the static factory methods on
`MLDsa`, `MLKem`, and `CompositeMLDsa`. Everything else goes through the regular .NET API.

PqcPoly targets .NET 10 and 11, and matches each one's experimental (`SYSLIB5006`) markings. On
.NET 10 the PKCS#8, SubjectPublicKeyInfo, and PEM imports are experimental, as they are on `MLDsa`
and `MLKem`; on .NET 11 they're stable. `PlatformCompositeMLDsa` is experimental on both, like
`CompositeMLDsa`.

## Supported algorithms

PqcPoly supports only the algorithms that NSA advisory PP-26-4956 (December 2026) doesn't flag:

- ML-DSA-87 and ML-KEM-1024, the CNSA 2.0 parameter sets
- Composite ML-DSA pairing ML-DSA-87 with ECDSA P-384 or P-521 (`MLDsa87WithECDsaP384`,
  `MLDsa87WithECDsaP521`)

This applies on every platform. Other parameter sets (ML-DSA-44 and -65, ML-KEM-512 and -768, and
the other composite algorithms) throw `PlatformNotSupportedException`, even where .NET supports
them, and `IsAlgorithmSupported` returns false for them.

## Platform support

| Platform | ML-DSA-87 and ML-KEM-1024 | Composite ML-DSA |
|---|---|---|
| Windows with PQC in CNG | BCL | BCL; on .NET 11, CNG's own, without P-521 |
| Linux with OpenSSL 3.5+ | BCL | BCL |
| macOS 26+ | CryptoKit | PqcPoly, over CryptoKit ML-DSA |

Elsewhere, including older macOS, `IsSupported` is false and the factories throw
`PlatformNotSupportedException`.

Where .NET doesn't support Composite ML-DSA but `PlatformMLDsa` supports ML-DSA, PqcPoly builds it
from a `PlatformMLDsa` key and an `ECDsa` key. It follows .NET's own implementation
(draft-ietf-lamps-pq-composite-sigs-12), and is tested against the IETF test vectors and against
.NET's implementation, so keys and signatures are interchangeable.

On .NET 11, .NET uses Windows' CNG for Composite ML-DSA on Windows, so PqcPoly does too. CNG doesn't
support ML-DSA-87 with P-521, so there it's unsupported and throws `PlatformNotSupportedException`,
as in .NET. CNG also accepts a signature with extra bytes after the ECDSA signature, which .NET's
managed implementation (Linux, and Windows on .NET 10) and PqcPoly's reject. PqcPoly returns .NET's
keys unchanged, so on .NET 11 on Windows such a signature verifies. `CompositeMLDsa` is experimental
in .NET (`SYSLIB5006`), and so is `PlatformCompositeMLDsa`.

### CryptoKit limitations

CryptoKit holds private keys as seeds and only does pure ML-DSA. So on macOS:

- Private keys must include the seed. Importing an expanded-only private key, or exporting one
  (`ExportMLDsaPrivateKey`, `ExportDecapsulationKey`), throws `PlatformNotSupportedException`.
  PKCS#8 keys in the "both" form (seed and expanded key, as OpenSSL writes by default) work. The
  seed is what's used. The parts of the expanded key that can be checked against it are: rho for
  ML-DSA, and the encapsulation key and z for ML-KEM.
- HashML-DSA (`SignPreHash`) and external mu (`SignMu`) throw `PlatformNotSupportedException`.
- Encrypted PKCS#8 can be exported but not imported.

PqcPoly does the FIPS 203 encapsulation key modulus check itself, because CryptoKit only checks
the key's length.

Where PqcPoly handles keys itself, .NET still decodes and encodes them: SubjectPublicKeyInfo with
`PublicKey`, PKCS#8 with `Pkcs8PrivateKeyInfo` (System.Security.Cryptography.Pkcs), and the ECDSA
part of a Composite ML-DSA key with `ECDsa`. They accept the same keys as .NET's own import methods.
The only format PqcPoly reads itself is the ML-DSA/ML-KEM private key inside PKCS#8 (seed,
expanded key, or both), because .NET only reads it where it supports the algorithm.

## Native AOT

On macOS, the CryptoKit calls go through a small Swift shim (`src/PqcPoly/native/PqcPolyShim.swift`).
JIT apps load it as `libpqcpoly.dylib` from the package's `runtimes/osx/native`. Native AOT
publishes for `osx-arm64` or `osx-x64` link a static build of it instead, so the app stays a
single file. That happens automatically through the package's `buildTransitive` targets, but it
needs Xcode 26 (the macOS 26 SDK) on the machine doing the publish.

## License

MIT. See [LICENSE](LICENSE).
