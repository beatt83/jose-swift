/*
 * Copyright 2024 Gonçalo Frade
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

import Crypto
import _CryptoExtras
@preconcurrency import CryptoSwift
import Foundation
import JSONWebKey
import P256K
#if canImport(Security)
import Security
#endif

public protocol KeyRepresentable {
    var jwk: JWK { get throws }
}

extension JWK {
    func caching<Key>(_ key: Key) -> JWK {
        holding(nativeKey: key)
    }
}

package protocol SigningOperationKey {
    var signingOperationJWK: JWK { get }
}

extension Curve25519.Signing.PrivateKey: SigningOperationKey {
    package var signingOperationJWK: JWK {
        JWK(keyType: .octetKeyPair, curve: .ed25519, d: rawRepresentation).holding(nativeKey: self)
    }
}

package protocol KeyAgreementOperationKey {
    var keyAgreementOperationJWK: JWK { get }
}

extension P256.KeyAgreement.PrivateKey: KeyAgreementOperationKey {
    package var keyAgreementOperationJWK: JWK {
        JWK(keyType: .ellipticCurve, curve: .p256, d: rawRepresentation).holding(nativeKey: self)
    }
}

extension P384.KeyAgreement.PrivateKey: KeyAgreementOperationKey {
    package var keyAgreementOperationJWK: JWK {
        JWK(keyType: .ellipticCurve, curve: .p384, d: rawRepresentation).holding(nativeKey: self)
    }
}

extension P521.KeyAgreement.PrivateKey: KeyAgreementOperationKey {
    package var keyAgreementOperationJWK: JWK {
        JWK(keyType: .ellipticCurve, curve: .p521, d: rawRepresentation).holding(nativeKey: self)
    }
}

extension Curve25519.KeyAgreement.PrivateKey: KeyAgreementOperationKey {
    package var keyAgreementOperationJWK: JWK {
        JWK(keyType: .octetKeyPair, curve: .x25519, d: rawRepresentation).holding(nativeKey: self)
    }
}

@available(iOS 26.0, macOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *)
extension MLDSA65.PrivateKey: SigningOperationKey {
    package var signingOperationJWK: JWK {
        JWK(keyType: .algorithmKeyPair, algorithm: SigningAlgorithm.MLDSA65.rawValue, priv: seedRepresentation)
            .holding(nativeKey: self)
    }
}

@available(iOS 26.0, macOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *)
extension MLDSA87.PrivateKey: SigningOperationKey {
    package var signingOperationJWK: JWK {
        JWK(keyType: .algorithmKeyPair, algorithm: SigningAlgorithm.MLDSA87.rawValue, priv: seedRepresentation)
            .holding(nativeKey: self)
    }
}

extension JWK: KeyRepresentable {
    public var jwk: JWK { self }
}

extension RSA: KeyRepresentable {
    public var jwk: JWK { self.jwkRepresentation }
}

extension Curve25519.Signing.PrivateKey: KeyRepresentable {
    public var jwk: JWK { jwkRepresentation.caching(self) }
}
extension Curve25519.Signing.PublicKey: KeyRepresentable {
    public var jwk: JWK { jwkRepresentation.caching(self) }
}
extension Curve25519.KeyAgreement.PrivateKey: KeyRepresentable {
    public var jwk: JWK { jwkRepresentation.caching(self) }
}
extension Curve25519.KeyAgreement.PublicKey: KeyRepresentable {
    public var jwk: JWK { jwkRepresentation.caching(self) }
}
extension P256.Signing.PrivateKey: KeyRepresentable {
    public var jwk: JWK { jwkRepresentation.caching(self) }
}
extension P256.Signing.PublicKey: KeyRepresentable {
    public var jwk: JWK { jwkRepresentation.caching(self) }
}
extension P256.KeyAgreement.PrivateKey: KeyRepresentable {
    public var jwk: JWK { jwkRepresentation.caching(self) }
}
extension P256.KeyAgreement.PublicKey: KeyRepresentable {
    public var jwk: JWK { jwkRepresentation.caching(self) }
}
extension P384.Signing.PrivateKey: KeyRepresentable {
    public var jwk: JWK { jwkRepresentation.caching(self) }
}
extension P384.Signing.PublicKey: KeyRepresentable {
    public var jwk: JWK { jwkRepresentation.caching(self) }
}
extension P384.KeyAgreement.PrivateKey: KeyRepresentable {
    public var jwk: JWK { jwkRepresentation.caching(self) }
}
extension P384.KeyAgreement.PublicKey: KeyRepresentable {
    public var jwk: JWK { jwkRepresentation.caching(self) }
}
extension P521.Signing.PrivateKey: KeyRepresentable {
    public var jwk: JWK { jwkRepresentation.caching(self) }
}
extension P521.Signing.PublicKey: KeyRepresentable {
    public var jwk: JWK { jwkRepresentation.caching(self) }
}
extension P521.KeyAgreement.PrivateKey: KeyRepresentable {
    public var jwk: JWK { jwkRepresentation.caching(self) }
}
extension P521.KeyAgreement.PublicKey: KeyRepresentable {
    public var jwk: JWK { jwkRepresentation.caching(self) }
}
extension P256K.Signing.PrivateKey: KeyRepresentable {
    public var jwk: JWK { jwkRepresentation.caching(self) }
}
extension P256K.Signing.PublicKey: KeyRepresentable {
    public var jwk: JWK { jwkRepresentation.caching(self) }
}
extension P256K.KeyAgreement.PrivateKey: KeyRepresentable {
    public var jwk: JWK { jwkRepresentation.caching(self) }
}
extension P256K.KeyAgreement.PublicKey: KeyRepresentable {
    public var jwk: JWK { jwkRepresentation.caching(self) }
}
extension SymmetricKey: KeyRepresentable {
    public var jwk: JWK { self.jwkRepresentation }
}
@available(iOS 26.0, macOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *)
extension MLDSA65.PrivateKey: KeyRepresentable {
    public var jwk: JWK { jwkRepresentation.caching(self) }
}
@available(iOS 26.0, macOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *)
extension MLDSA65.PublicKey: KeyRepresentable {
    public var jwk: JWK { self.jwkRepresentation }
}
@available(iOS 26.0, macOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *)
extension MLDSA87.PrivateKey: KeyRepresentable {
    public var jwk: JWK { jwkRepresentation.caching(self) }
}
@available(iOS 26.0, macOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *)
extension MLDSA87.PublicKey: KeyRepresentable {
    public var jwk: JWK { self.jwkRepresentation }
}

#if canImport(Security)
extension SecKey: KeyRepresentable {
    public var jwk: JWK {
        get throws {
            try SecKeyExtended(secKey: self).jwk()
        }
    }
}
#endif

extension _RSA.Signing.PrivateKey: KeyRepresentable {
    /// The JWK of this key. Signing with it reuses this key instead of building a new one.
    public var jwk: JWK {
        get throws { try rsaPrivateJWK(der: derRepresentation, pem: pemRepresentation).caching(self) }
    }
}

extension _RSA.Signing.PublicKey: KeyRepresentable {
    /// The JWK of this key. Verifying with it reuses this key instead of building a new one.
    public var jwk: JWK {
        get throws { try rsaPublicJWK(der: pkcs1DERRepresentation, pem: pemRepresentation).caching(self) }
    }
}

extension _RSA.Encryption.PrivateKey: KeyRepresentable {
    /// The JWK of this key. Decrypting with it reuses this key instead of building a new one.
    public var jwk: JWK {
        get throws { try rsaPrivateJWK(der: derRepresentation, pem: pemRepresentation).caching(self) }
    }
}

extension _RSA.Encryption.PublicKey: KeyRepresentable {
    /// The JWK of this key. Encrypting with it reuses this key instead of building a new one.
    public var jwk: JWK {
        get throws { try rsaPublicJWK(der: pkcs1DERRepresentation, pem: pemRepresentation).caching(self) }
    }
}

private func rsaPrivateJWK(der: Data, pem: @autoclosure () -> String) throws -> JWK {
    if let jwk = try? JWK(rsaPrivateKeyPKCS1DER: der) { return jwk }
    return try JWK(pem: pem())
}

private func rsaPublicJWK(der: Data, pem: @autoclosure () -> String) throws -> JWK {
    if let jwk = try? JWK(rsaPublicKeyPKCS1DER: der) { return jwk }
    return try JWK(pem: pem())
}
