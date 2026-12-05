// C-callable wrappers over CryptoKit's ML-DSA and ML-KEM, used on macOS where
// System.Security.Cryptography.MLDsa and MLKem are unsupported.
//
// `alg` selects the parameter set: 65 or 87 for ML-DSA, 768 or 1024 for ML-KEM.
// Keys are passed as their FIPS 203/204 encodings: the private seed and the
// public (encapsulation) key. Every buffer comes with its length, and outputs
// must be exactly the expected size.
//
// Return codes: 1 success (or a valid signature/key), 0 invalid, -1 error,
// -2 unsupported (OS older than macOS 26, or unknown parameter set).

import CryptoKit
import Foundation

private let success: Int32 = 1
private let invalid: Int32 = 0
private let failure: Int32 = -1
private let unsupported: Int32 = -2

private struct Unsupported: Error {}
private struct BadLength: Error {}

@_cdecl("pqcpoly_available")
public func pqcpolyAvailable() -> Int32 {
    if #available(macOS 26.0, *) {
        return 1
    }
    return 0
}

// MARK: ML-DSA

@_cdecl("pqcpoly_mldsa_generate")
public func pqcpolyMLDsaGenerate(
    _ alg: Int32,
    _ seedOut: UnsafeMutablePointer<UInt8>, _ seedLength: Int,
    _ publicKeyOut: UnsafeMutablePointer<UInt8>, _ publicKeyLength: Int
) -> Int32 {
    guard #available(macOS 26.0, *) else { return unsupported }
    return run {
        let seed: Data, publicKey: Data
        switch alg {
        case 65:
            let key = try MLDSA65.PrivateKey()
            (seed, publicKey) = (key.seedRepresentation, key.publicKey.rawRepresentation)
        case 87:
            let key = try MLDSA87.PrivateKey()
            (seed, publicKey) = (key.seedRepresentation, key.publicKey.rawRepresentation)
        default:
            throw Unsupported()
        }
        try copy(seed, to: seedOut, seedLength)
        try copy(publicKey, to: publicKeyOut, publicKeyLength)
        return success
    }
}

@_cdecl("pqcpoly_mldsa_public_key")
public func pqcpolyMLDsaPublicKey(
    _ alg: Int32,
    _ seed: UnsafePointer<UInt8>?, _ seedLength: Int,
    _ publicKeyOut: UnsafeMutablePointer<UInt8>, _ publicKeyLength: Int
) -> Int32 {
    guard #available(macOS 26.0, *) else { return unsupported }
    return run {
        let seed = wrap(seed, seedLength)
        let publicKey: Data
        switch alg {
        case 65: publicKey = try MLDSA65.PrivateKey(seedRepresentation: seed, publicKey: nil).publicKey.rawRepresentation
        case 87: publicKey = try MLDSA87.PrivateKey(seedRepresentation: seed, publicKey: nil).publicKey.rawRepresentation
        default: throw Unsupported()
        }
        try copy(publicKey, to: publicKeyOut, publicKeyLength)
        return success
    }
}

@_cdecl("pqcpoly_mldsa_sign")
public func pqcpolyMLDsaSign(
    _ alg: Int32,
    _ seed: UnsafePointer<UInt8>?, _ seedLength: Int,
    _ data: UnsafePointer<UInt8>?, _ dataLength: Int,
    _ context: UnsafePointer<UInt8>?, _ contextLength: Int,
    _ signatureOut: UnsafeMutablePointer<UInt8>, _ signatureLength: Int
) -> Int32 {
    guard #available(macOS 26.0, *) else { return unsupported }
    return run {
        let (seed, data, context) = (wrap(seed, seedLength), wrap(data, dataLength), wrap(context, contextLength))
        let signature: Data
        switch alg {
        case 65: signature = try MLDSA65.PrivateKey(seedRepresentation: seed, publicKey: nil).signature(for: data, context: context)
        case 87: signature = try MLDSA87.PrivateKey(seedRepresentation: seed, publicKey: nil).signature(for: data, context: context)
        default: throw Unsupported()
        }
        try copy(signature, to: signatureOut, signatureLength)
        return success
    }
}

@_cdecl("pqcpoly_mldsa_verify")
public func pqcpolyMLDsaVerify(
    _ alg: Int32,
    _ publicKey: UnsafePointer<UInt8>?, _ publicKeyLength: Int,
    _ data: UnsafePointer<UInt8>?, _ dataLength: Int,
    _ context: UnsafePointer<UInt8>?, _ contextLength: Int,
    _ signature: UnsafePointer<UInt8>?, _ signatureLength: Int
) -> Int32 {
    guard #available(macOS 26.0, *) else { return unsupported }
    return run {
        let publicKey = wrap(publicKey, publicKeyLength)
        let (data, context, signature) = (wrap(data, dataLength), wrap(context, contextLength), wrap(signature, signatureLength))
        let valid: Bool
        switch alg {
        case 65: valid = try MLDSA65.PublicKey(rawRepresentation: publicKey).isValidSignature(signature, for: data, context: context)
        case 87: valid = try MLDSA87.PublicKey(rawRepresentation: publicKey).isValidSignature(signature, for: data, context: context)
        default: throw Unsupported()
        }
        return valid ? success : invalid
    }
}

// MARK: ML-KEM

@_cdecl("pqcpoly_mlkem_generate")
public func pqcpolyMLKemGenerate(
    _ alg: Int32,
    _ seedOut: UnsafeMutablePointer<UInt8>, _ seedLength: Int,
    _ publicKeyOut: UnsafeMutablePointer<UInt8>, _ publicKeyLength: Int
) -> Int32 {
    guard #available(macOS 26.0, *) else { return unsupported }
    return run {
        let seed: Data, publicKey: Data
        switch alg {
        case 768:
            let key = try MLKEM768.PrivateKey()
            (seed, publicKey) = (key.seedRepresentation, key.publicKey.rawRepresentation)
        case 1024:
            let key = try MLKEM1024.PrivateKey()
            (seed, publicKey) = (key.seedRepresentation, key.publicKey.rawRepresentation)
        default:
            throw Unsupported()
        }
        try copy(seed, to: seedOut, seedLength)
        try copy(publicKey, to: publicKeyOut, publicKeyLength)
        return success
    }
}

@_cdecl("pqcpoly_mlkem_public_key")
public func pqcpolyMLKemPublicKey(
    _ alg: Int32,
    _ seed: UnsafePointer<UInt8>?, _ seedLength: Int,
    _ publicKeyOut: UnsafeMutablePointer<UInt8>, _ publicKeyLength: Int
) -> Int32 {
    guard #available(macOS 26.0, *) else { return unsupported }
    return run {
        let seed = wrap(seed, seedLength)
        let publicKey: Data
        switch alg {
        case 768: publicKey = try MLKEM768.PrivateKey(seedRepresentation: seed, publicKey: nil).publicKey.rawRepresentation
        case 1024: publicKey = try MLKEM1024.PrivateKey(seedRepresentation: seed, publicKey: nil).publicKey.rawRepresentation
        default: throw Unsupported()
        }
        try copy(publicKey, to: publicKeyOut, publicKeyLength)
        return success
    }
}

@_cdecl("pqcpoly_mlkem_encapsulate")
public func pqcpolyMLKemEncapsulate(
    _ alg: Int32,
    _ publicKey: UnsafePointer<UInt8>?, _ publicKeyLength: Int,
    _ ciphertextOut: UnsafeMutablePointer<UInt8>, _ ciphertextLength: Int,
    _ sharedSecretOut: UnsafeMutablePointer<UInt8>, _ sharedSecretLength: Int
) -> Int32 {
    guard #available(macOS 26.0, *) else { return unsupported }
    return run {
        let publicKey = wrap(publicKey, publicKeyLength)
        let result: KEM.EncapsulationResult
        switch alg {
        case 768: result = try MLKEM768.PublicKey(rawRepresentation: publicKey).encapsulate()
        case 1024: result = try MLKEM1024.PublicKey(rawRepresentation: publicKey).encapsulate()
        default: throw Unsupported()
        }
        try copy(result.encapsulated, to: ciphertextOut, ciphertextLength)
        try copy(result.sharedSecret, to: sharedSecretOut, sharedSecretLength)
        return success
    }
}

@_cdecl("pqcpoly_mlkem_decapsulate")
public func pqcpolyMLKemDecapsulate(
    _ alg: Int32,
    _ seed: UnsafePointer<UInt8>?, _ seedLength: Int,
    _ ciphertext: UnsafePointer<UInt8>?, _ ciphertextLength: Int,
    _ sharedSecretOut: UnsafeMutablePointer<UInt8>, _ sharedSecretLength: Int
) -> Int32 {
    guard #available(macOS 26.0, *) else { return unsupported }
    return run {
        let (seed, ciphertext) = (wrap(seed, seedLength), wrap(ciphertext, ciphertextLength))
        let sharedSecret: SymmetricKey
        switch alg {
        case 768: sharedSecret = try MLKEM768.PrivateKey(seedRepresentation: seed, publicKey: nil).decapsulate(ciphertext)
        case 1024: sharedSecret = try MLKEM1024.PrivateKey(seedRepresentation: seed, publicKey: nil).decapsulate(ciphertext)
        default: throw Unsupported()
        }
        try copy(sharedSecret, to: sharedSecretOut, sharedSecretLength)
        return success
    }
}

// MARK: Helpers

private func run(_ body: () throws -> Int32) -> Int32 {
    do {
        return try body()
    } catch is Unsupported {
        return unsupported
    } catch {
        return failure
    }
}

/// Wraps caller-owned memory without copying it. Only valid for the duration of the call.
private func wrap(_ ptr: UnsafePointer<UInt8>?, _ count: Int) -> Data {
    guard let ptr, count > 0 else { return Data() }
    return Data(bytesNoCopy: UnsafeMutableRawPointer(mutating: ptr), count: count, deallocator: .none)
}

private func copy(_ data: Data, to out: UnsafeMutablePointer<UInt8>, _ size: Int) throws {
    guard data.count == size else { throw BadLength() }
    data.copyBytes(to: out, count: size)
}

/// Copies a key's bytes without an intermediate Data, which would leave a copy of the secret behind.
private func copy(_ key: SymmetricKey, to out: UnsafeMutablePointer<UInt8>, _ size: Int) throws {
    try key.withUnsafeBytes { bytes in
        guard bytes.count == size else { throw BadLength() }
        bytes.copyBytes(to: UnsafeMutableRawBufferPointer(start: out, count: size))
    }
}
