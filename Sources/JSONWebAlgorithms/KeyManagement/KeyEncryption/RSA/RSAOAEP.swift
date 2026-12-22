/*
 * Copyright 2026 Gonçalo Frade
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

@preconcurrency import CryptoSwift
import _CryptoExtras
import CryptoKeys
import Foundation
import JSONWebKey

enum RSAOAEP {
    static func decrypt(
        encryptedKey: Data,
        using key: some KeyRepresentable,
        padding: _RSA.Encryption.Padding,
        algorithm: KeyEncryptionAlgorithm
    ) throws -> Data {
        if let decryptionKey = key.roleKey as? any KeyDecryptionKey {
            return try decryptionKey.unwrapIfSupported(encryptedKey, using: algorithm, arguments: [])
        }
        return try decrypt(encryptedKey: encryptedKey, jwk: key.jwk, padding: padding)
    }

    static func encrypt(
        cek: Data,
        using key: some KeyRepresentable,
        padding: _RSA.Encryption.Padding,
        algorithm: KeyEncryptionAlgorithm
    ) throws -> KeyEncriptionResultMetadata {
        if let encryptionKey = key.roleKey as? any KeyEncryptionKey {
            return try encryptionKey.wrapIfSupported(cek, using: algorithm, arguments: [])
        }
        return try KeyEncriptionResultMetadata(encryptedKey: encrypt(cek: cek, jwk: key.jwk, padding: padding))
    }

    private static func decrypt(encryptedKey: Data, jwk key: JWK, padding: _RSA.Encryption.Padding) throws -> Data {
        guard let n = key.n else { throw JWK.Error.missingNComponent }
        guard let e = key.e else { throw JWK.Error.missingEComponent }
        let decryptionKey: _RSA.Encryption.PrivateKey
        if let directKey = try SwiftCryptoRSAKey.encryptionPrivateKey(key) {
            decryptionKey = directKey
        } else {
            let rsaPrivateKey = try makeRSAKey(n: n, e: e, d: key.d, p: key.p, q: key.q)
            let derEncodedRSAPrivateKey = try RSAKeyDER.externalRepresentation(of: rsaPrivateKey)
            guard let derKey = try? _RSA.Encryption.PrivateKey(unsafeDERRepresentation: derEncodedRSAPrivateKey) else {
                throw CryptoError.securityLayerError(internalStatus: nil, internalError: nil)
            }
            decryptionKey = derKey
        }
        guard let decryptedData = try? Data(decryptionKey.decrypt(encryptedKey, padding: padding)) else {
            throw CryptoError.failedRSAKeyUnwrap
        }
        return decryptedData
    }

    private static func encrypt(cek: Data, jwk key: JWK, padding: _RSA.Encryption.Padding) throws -> Data {
        guard let n = key.n else { throw JWK.Error.missingNComponent }
        guard let e = key.e else { throw JWK.Error.missingEComponent }
        let encryptionKey: _RSA.Encryption.PublicKey
        if let directKey = SwiftCryptoRSAKey.encryptionPublicKey(key) {
            encryptionKey = directKey
        } else {
            let rsaPublicKey = CryptoSwift.RSA(n: BigUInteger(n), e: BigUInteger(e))
            let derEncodedRSAPublicKey = try rsaPublicKey.publicKeyExternalRepresentation()
            guard let derKey = try? _RSA.Encryption.PublicKey(unsafeDERRepresentation: derEncodedRSAPublicKey) else {
                throw CryptoError.invalidRSAKey
            }
            encryptionKey = derKey
        }
        guard let encryptedData = try? Data(encryptionKey.encrypt(cek, padding: padding)) else {
            throw CryptoError.securityLayerError(internalStatus: nil, internalError: nil)
        }
        return encryptedData
    }
}
