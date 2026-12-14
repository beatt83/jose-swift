// Copyright © 2023 Proxy, Inc.
//
// Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

import Crypto
import Foundation
import JSONWebKey
import P256K

/// An extension for `JWK` providing convenience functions for working with `CryptoKit`.
public extension JWK {
    /// Returns a `CryptoKit` representation of the JWK.
    ///
    /// - Parameter type: The type of `CryptoKit` object to return.
    /// - Returns: The `CryptoKit` object.
    /// - Throws: `JWK.Error` if the JWK is not compatible with the specified `CryptoKit` type, or if a required component is missing.
    func cryptoKitRepresentation<T>(type: T.Type) throws -> T {
        if let cached = nativeKeys.get(type), d != nil || !(cached is NativePrivateKey) { return cached }
        let built = try makeCryptoKitRepresentation(type: type)
        if d == nil || built is NativePrivateKey { nativeKeys.store(built) }
        return built
    }

    private func makeCryptoKitRepresentation<T>(type: T.Type) throws -> T {
        guard keyType == .ellipticCurve || keyType == .octetKeyPair else {
            throw JWK.Error.notSupported
        }
        
        switch type {
        case
            is P256.Signing.PrivateKey.Type,
            is P384.Signing.PrivateKey.Type,
            is P521.Signing.PrivateKey.Type,
            is P256K.Signing.PrivateKey.Type,
            is Curve25519.Signing.PrivateKey.Type,
            is P256.KeyAgreement.PrivateKey.Type,
            is P384.KeyAgreement.PrivateKey.Type,
            is P521.KeyAgreement.PrivateKey.Type,
            is P256K.KeyAgreement.PrivateKey.Type,
            is Curve25519.KeyAgreement.PrivateKey.Type:
            
            guard let d else {
                throw JWK.Error.missingDComponent
            }
            switch type {
            case is P256.Signing.PrivateKey.Type:
                return try ecPrivateKey(P256.Signing.PrivateKey.self, d: d) as! T
            case is P384.Signing.PrivateKey.Type:
                return try ecPrivateKey(P384.Signing.PrivateKey.self, d: d) as! T
            case is P521.Signing.PrivateKey.Type:
                return try ecPrivateKey(P521.Signing.PrivateKey.self, d: d) as! T
            case is P256K.Signing.PrivateKey.Type:
                return try P256K.Signing.PrivateKey(dataRepresentation: d, format: .uncompressed) as! T
            case is Curve25519.Signing.PrivateKey.Type:
                return try Curve25519.Signing.PrivateKey(rawRepresentation: d) as! T
            case is P256.KeyAgreement.PrivateKey.Type:
                return try ecPrivateKey(P256.KeyAgreement.PrivateKey.self, d: d) as! T
            case is P384.KeyAgreement.PrivateKey.Type:
                return try ecPrivateKey(P384.KeyAgreement.PrivateKey.self, d: d) as! T
            case is P521.KeyAgreement.PrivateKey.Type:
                return try ecPrivateKey(P521.KeyAgreement.PrivateKey.self, d: d) as! T
            case is P256K.KeyAgreement.PrivateKey.Type:
                return try P256K.KeyAgreement.PrivateKey(dataRepresentation: d, format: .uncompressed) as! T
            case is Curve25519.KeyAgreement.PrivateKey.Type:
                return try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: d) as! T
            default:
                throw JWK.Error.notSupported
            }
            
        case is P256.Signing.PublicKey.Type,
            is P384.Signing.PublicKey.Type,
            is P521.Signing.PublicKey.Type,
            is P256K.Signing.PublicKey.Type,
            is P256.KeyAgreement.PublicKey.Type,
            is P384.KeyAgreement.PublicKey.Type,
            is P521.KeyAgreement.PublicKey.Type,
            is P256K.KeyAgreement.PublicKey.Type:
            
            guard let x else {
                throw JWK.Error.missingXComponent
            }
            guard let y else {
                throw JWK.Error.missingYComponent
            }
            let data = x + y
            switch type {
            case is P256.Signing.PublicKey.Type:
                return try P256.Signing.PublicKey(rawRepresentation: data) as! T
            case is P384.Signing.PublicKey.Type:
                return try P384.Signing.PublicKey(rawRepresentation: data) as! T
            case is P521.Signing.PublicKey.Type:
                return try P521.Signing.PublicKey(rawRepresentation: data) as! T
            case is P256K.Signing.PublicKey.Type:
                // The uncompressed public key is 65 bytes long: a single byte prefix (0x04) followed by the two 32-byte coordinates.
                return try P256K.Signing.PublicKey(
                    dataRepresentation: [0x04] + data,
                    format: .uncompressed
                ) as! T
            case is P256.KeyAgreement.PublicKey.Type:
                return try P256.KeyAgreement.PublicKey(rawRepresentation: data) as! T
            case is P384.KeyAgreement.PublicKey.Type:
                return try P384.KeyAgreement.PublicKey(rawRepresentation: data) as! T
            case is P521.KeyAgreement.PublicKey.Type:
                return try P521.KeyAgreement.PublicKey(rawRepresentation: data) as! T
            case is P256K.KeyAgreement.PublicKey.Type:
                // The uncompressed public key is 65 bytes long: a single byte prefix (0x04) followed by the two 32-byte coordinates.
                return try P256K.KeyAgreement.PublicKey(
                    dataRepresentation: [0x04] + data,
                    format: .uncompressed
                ) as! T
            default:
                throw JWK.Error.notSupported
            }
            
        case is Curve25519.Signing.PublicKey.Type, is Curve25519.KeyAgreement.PublicKey.Type:
            
            guard let x else {
                throw JWK.Error.missingXComponent
            }
            let data = x
            switch type {
            case is Curve25519.Signing.PublicKey.Type:
                return try Curve25519.Signing.PublicKey(rawRepresentation: data) as! T
            case is Curve25519.KeyAgreement.PublicKey.Type:
                return try Curve25519.KeyAgreement.PublicKey(rawRepresentation: data) as! T
            default:
                throw JWK.Error.notSupported
            }
            
        default:
            throw JWK.Error.notSupported
        }
    }
}

/// A NIST curve private key that CryptoKit can build either from the private scalar alone or from
/// the ANSI X9.63 form, which also carries the public point.
protocol ECPrivateKeyImportable {
    /// Size in bytes of one coordinate, and of the private scalar, on this curve.
    static var coordinateSize: Int { get }
    init<Bytes: ContiguousBytes>(rawRepresentation: Bytes) throws
    init<Bytes: ContiguousBytes>(x963Representation: Bytes) throws
}

extension P256.Signing.PrivateKey: ECPrivateKeyImportable { static var coordinateSize: Int { 32 } }
extension P384.Signing.PrivateKey: ECPrivateKeyImportable { static var coordinateSize: Int { 48 } }
extension P521.Signing.PrivateKey: ECPrivateKeyImportable { static var coordinateSize: Int { 66 } }
extension P256.KeyAgreement.PrivateKey: ECPrivateKeyImportable { static var coordinateSize: Int { 32 } }
extension P384.KeyAgreement.PrivateKey: ECPrivateKeyImportable { static var coordinateSize: Int { 48 } }
extension P521.KeyAgreement.PrivateKey: ECPrivateKeyImportable { static var coordinateSize: Int { 66 } }

extension JWK {
    /// Builds a NIST curve private key from this JWK.
    ///
    /// Importing the scalar `d` alone makes CryptoKit derive the public point again, a full scalar
    /// multiplication that costs about as much as a signature. When the JWK also carries `x` and `y`,
    /// as RFC 7518 requires of an EC private key, they are passed along in the X9.63 form
    /// (`0x04 || x || y || d`) and nothing is derived.
    ///
    /// If `x` or `y` is missing or of the wrong size, or the X9.63 import is refused, the key is built
    /// from `d` alone, exactly as before. Only `d` is used to sign or to agree on a secret either way.
    ///
    /// - Parameters:
    ///   - type: The CryptoKit private key type to build.
    ///   - d: The private scalar of this JWK.
    /// - Returns: The CryptoKit private key.
    /// - Throws: The CryptoKit error if `d` is not a valid scalar for the curve.
    func ecPrivateKey<Key: ECPrivateKeyImportable>(_ type: Key.Type, d: Data) throws -> Key {
        if let cached = nativeKeys.get(type) { return cached }
        let key = try makeECPrivateKey(type, d: d)
        nativeKeys.store(key)
        return key
    }

    func ecPublicKey<Key: ECPublicKeyImportable>(_ type: Key.Type, x: Data, y: Data) throws -> Key {
        if let cached = nativeKeys.get(type) { return cached }
        let key = try Key(rawRepresentation: x + y)
        if d == nil { nativeKeys.store(key) }
        return key
    }

    private func makeECPrivateKey<Key: ECPrivateKeyImportable>(_ type: Key.Type, d: Data) throws -> Key {
        let size = Key.coordinateSize
        if
            let x, let y,
            x.count == size, y.count == size, d.count == size,
            let key = try? Key(x963Representation: [0x04] + x + y + d)
        {
            return key
        }
        return try Key(rawRepresentation: d)
    }
}

protocol ECPublicKeyImportable {
    init<Bytes: ContiguousBytes>(rawRepresentation: Bytes) throws
}

extension P256.Signing.PublicKey: ECPublicKeyImportable {}
extension P384.Signing.PublicKey: ECPublicKeyImportable {}
extension P521.Signing.PublicKey: ECPublicKeyImportable {}

protocol NativePrivateKey {}

extension P256.Signing.PrivateKey: NativePrivateKey {}
extension P384.Signing.PrivateKey: NativePrivateKey {}
extension P521.Signing.PrivateKey: NativePrivateKey {}
extension P256K.Signing.PrivateKey: NativePrivateKey {}
extension Curve25519.Signing.PrivateKey: NativePrivateKey {}
extension P256.KeyAgreement.PrivateKey: NativePrivateKey {}
extension P384.KeyAgreement.PrivateKey: NativePrivateKey {}
extension P521.KeyAgreement.PrivateKey: NativePrivateKey {}
extension P256K.KeyAgreement.PrivateKey: NativePrivateKey {}
extension Curve25519.KeyAgreement.PrivateKey: NativePrivateKey {}
