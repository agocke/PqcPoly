# PqcPoly

ML-DSA (FIPS 204) and ML-KEM (FIPS 203) for .NET 10 on every platform that has them.

.NET 10 ships `System.Security.Cryptography.MLDsa` and `MLKem`, but only on Windows (CNG) and
Linux (OpenSSL 3.5+). On macOS, `MLDsa.IsSupported` and `MLKem.IsSupported` are false, even though
CryptoKit has had both since macOS 26. PqcPoly fills that gap: where .NET supports the algorithm
it passes straight through to the BCL. On macOS 26+ it returns an `MLDsa` or `MLKem` subclass
backed by CryptoKit.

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
```

`PlatformMLDsa` and `PlatformMLKem` mirror the static factory methods on `MLDsa` and `MLKem`.
Everything else goes through the regular `MLDsa`/`MLKem` API. Once .NET supports macOS, replace
`PlatformMLDsa.` with `MLDsa.` and drop the package.

## Platform support

| Platform | Backend | ML-DSA | ML-KEM |
|---|---|---|---|
| Windows with PQC in CNG | BCL | 44, 65, 87 | 512, 768, 1024 |
| Linux with OpenSSL 3.5+ | BCL | 44, 65, 87 | 512, 768, 1024 |
| macOS 26+ | CryptoKit | 65, 87 | 768, 1024 |

Elsewhere, including older macOS, `IsSupported` is false and the factories throw
`PlatformNotSupportedException`. Use `IsAlgorithmSupported` to check a specific parameter set.

### CryptoKit limitations

CryptoKit holds private keys as seeds and only does pure ML-DSA. So on macOS:

- Private keys must include the seed. Importing an expanded-only private key, or exporting one
  (`ExportMLDsaPrivateKey`, `ExportDecapsulationKey`), throws `PlatformNotSupportedException`.
  PKCS#8 keys in the "both" form (seed and expanded key, as OpenSSL writes by default) work. The
  seed is what's used. The parts of the expanded key that can be checked against it are: rho for
  ML-DSA, and the encapsulation key and z for ML-KEM. A OneAsymmetricKey (PKCS#8 v2) public key
  must match the seed.
- HashML-DSA (`SignPreHash`) and external mu (`SignMu`) throw `PlatformNotSupportedException`.
- Encrypted PKCS#8 can be exported but not imported.

PqcPoly does the FIPS 203 encapsulation key modulus check itself, because CryptoKit only checks
the key's length.

## Native AOT

On macOS, the CryptoKit calls go through a small Swift shim (`src/PqcPoly/native/PqcPolyShim.swift`).
JIT apps load it as `libpqcpoly.dylib` from the package's `runtimes/osx/native`. Native AOT
publishes for `osx-arm64` or `osx-x64` link a static build of it instead, so the app stays a
single file. That happens automatically through the package's `buildTransitive` targets, but it
needs Xcode 26 (the macOS 26 SDK) on the machine doing the publish. Apps built this way still
launch on older macOS, where `IsSupported` is false, because the CryptoKit symbols are weak
imports.

## Validation

The tests in `test/PqcPoly.Tests` run against whichever backend the platform uses:

- NIST ACVP vectors: ML-DSA keyGen and sigVer (external interface, pure); ML-KEM keyGen,
  encapsulation key check, and decapsulation (BCL only, since the vectors use expanded keys).
- Differential tests against BouncyCastle: signatures, shared secrets, and implicit-rejection
  secrets agree in both directions, and keys round-trip through each other's PKCS#8 and SPKI.
- A known-answer test against an OpenSSL ML-DSA-87 key and signature.

BouncyCastle is a test dependency only.

## Building

```sh
dotnet test test/PqcPoly.Tests
dotnet publish test/AotSmoke -r osx-arm64 && artifacts/publish/AotSmoke/release_osx-arm64/AotSmoke
dotnet pack src/PqcPoly
```

Building on macOS needs Xcode 26 to compile the Swift shim. Packing must happen on macOS so the
package includes the native libraries.
