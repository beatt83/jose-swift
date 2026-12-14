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
import Foundation
import JSONWebKey

enum RSAPKCS1 {
    static func sign<Hash: HashFunction>(
        data: Data,
        key: JWK,
        hash: Hash.Type,
        variant: RSA.SignatureVariant
    ) throws -> Data {
        if let privateKey = try SwiftCryptoRSAKey.signingPrivateKey(key) {
            return try privateKey.signature(for: Hash.hash(data: data), padding: .insecurePKCS1v1_5).rawRepresentation
        }
        guard let n = key.n, let e = key.e else { throw CryptoError.notValidPrivateKey }
        let privateKey = try makeRSAKey(n: n, e: e, d: key.d, p: key.p, q: key.q)
        return try Data(privateKey.sign(data.bytes, variant: variant))
    }

    static func verify<Hash: HashFunction>(
        data: Data,
        signature: Data,
        key: JWK?,
        hash: Hash.Type,
        variant: RSA.SignatureVariant
    ) throws -> Bool {
        guard let key, let n = key.n, let e = key.e else { throw CryptoError.notValidPrivateKey }
        if let publicKey = try SwiftCryptoRSAKey.signingPublicKey(key) {
            guard signature.count == (publicKey.keySizeInBits + 7) / 8 else { throw RSA.Error.invalidSignatureLength }
            return publicKey.isValidSignature(
                _RSA.Signing.RSASignature(rawRepresentation: signature),
                for: Hash.hash(data: data),
                padding: .insecurePKCS1v1_5
            )
        }
        let cryptoSwiftKey = try makeRSAKey(n: n, e: e, d: key.d, p: key.p, q: key.q)
        return try cryptoSwiftKey.verify(signature: signature.bytes, for: data.bytes, variant: variant)
    }
}
