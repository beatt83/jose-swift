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

import Crypto
@preconcurrency import CryptoSwift
import _CryptoExtras
import CryptoKeys
import Foundation
import JSONWebKey

enum RSAPSS {
    static func sign<Hash: HashFunction>(
        data: Data,
        key: some KeyRepresentable,
        hash: Hash.Type,
        algorithm: SignatureAlgorithm
    ) throws -> Data {
        if let signingKey = key.roleKey as? any SigningKey {
            let signature = try signingKey.signIfSupported(data, using: algorithm)
            return try RoleKeyOutput.checkedLength(signature, expected: signingKey.modulusLength, algorithm: algorithm.name)
        }
        return try sign(data: data, jwk: key.jwk, hash: hash)
    }

    static func verify<Hash: HashFunction>(
        data: Data,
        signature: Data,
        key: (any KeyRepresentable)?,
        hash: Hash.Type,
        algorithm: SignatureAlgorithm
    ) throws -> Bool {
        if let verificationKey = key?.roleKey as? any VerificationKey {
            return try verificationKey.verifyIfSupported(signature, for: data, using: algorithm)
        }
        return try verify(data: data, signature: signature, jwk: key?.jwk, hash: hash)
    }

    private static func sign<Hash: HashFunction>(data: Data, jwk key: JWK, hash: Hash.Type) throws -> Data {
        guard let n = key.n, let e = key.e else { throw CryptoError.notValidPrivateKey }
        let signingKey: _RSA.Signing.PrivateKey
        if let directKey = try SwiftCryptoRSAKey.signingPrivateKey(key) {
            signingKey = directKey
        } else {
            let privateKey = try makeRSAKey(n: n, e: e, d: key.d, p: key.p, q: key.q)
            let derEncodedRSAPrivateKey = try RSAKeyDER.externalRepresentation(of: privateKey)
            guard let derKey = try? _RSA.Signing.PrivateKey(derRepresentation: derEncodedRSAPrivateKey) else {
                throw CryptoError.securityLayerError(internalStatus: nil, internalError: nil)
            }
            signingKey = derKey
        }
        guard let signature = try? signingKey.signature(for: Hash.hash(data: data), padding: .PSS) else {
            throw CryptoError.securityLayerError(internalStatus: nil, internalError: nil)
        }
        return signature.rawRepresentation
    }

    private static func verify<Hash: HashFunction>(data: Data, signature: Data, jwk key: JWK?, hash: Hash.Type) throws -> Bool {
        guard let key, let n = key.n, let e = key.e else { throw CryptoError.notValidPrivateKey }
        let verificationKey: _RSA.Signing.PublicKey
        if let directKey = try SwiftCryptoRSAKey.signingPublicKey(key) {
            verificationKey = directKey
        } else {
            let publicKey = try makeRSAKey(n: n, e: e, d: key.d, p: key.p, q: key.q)
            let derEncodedRSAPublicKey = try publicKey.publicKeyExternalRepresentation()
            guard let derKey = try? _RSA.Signing.PublicKey(derRepresentation: derEncodedRSAPublicKey) else {
                throw CryptoError.securityLayerError(internalStatus: nil, internalError: nil)
            }
            verificationKey = derKey
        }
        return verificationKey.isValidSignature(
            _RSA.Signing.RSASignature(rawRepresentation: signature),
            for: Hash.hash(data: data),
            padding: .PSS
        )
    }
}
