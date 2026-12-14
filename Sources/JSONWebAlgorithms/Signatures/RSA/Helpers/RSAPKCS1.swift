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

func swiftCryptoRSASigningPrivateKey(_ key: JWK) throws -> _RSA.Signing.PrivateKey? {
    guard let n = key.n, let e = key.e else { throw CryptoError.notValidPrivateKey }
    guard let d = key.d, let p = key.p, let q = key.q else { return nil }
    _ = try makeRSAKey(n: n, e: e, d: d, p: p, q: q)
    return try? _RSA.Signing.PrivateKey(n: n, e: e, d: d, p: p, q: q)
}

func swiftCryptoRSASigningPublicKey(_ key: JWK) -> _RSA.Signing.PublicKey? {
    guard let n = key.n, let e = key.e else { return nil }
    return try? _RSA.Signing.PublicKey(n: n, e: e)
}

func signRSAPKCS1<Hash: HashFunction>(
    data: Data,
    key: JWK,
    hash: Hash.Type,
    variant: RSA.SignatureVariant
) throws -> Data {
    if let privateKey = try swiftCryptoRSASigningPrivateKey(key) {
        return try privateKey.signature(for: Hash.hash(data: data), padding: .insecurePKCS1v1_5).rawRepresentation
    }
    guard let n = key.n, let e = key.e else { throw CryptoError.notValidPrivateKey }
    let privateKey = try makeRSAKey(n: n, e: e, d: key.d, p: key.p, q: key.q)
    return try Data(privateKey.sign(data.bytes, variant: variant))
}

func verifyRSAPKCS1<Hash: HashFunction>(
    data: Data,
    signature: Data,
    key: JWK?,
    hash: Hash.Type,
    variant: RSA.SignatureVariant
) throws -> Bool {
    guard let key, let n = key.n, let e = key.e else { throw CryptoError.notValidPrivateKey }
    let cryptoSwiftKey = try makeRSAKey(n: n, e: e, d: key.d, p: key.p, q: key.q)
    if let publicKey = swiftCryptoRSASigningPublicKey(key) {
        guard signature.count == cryptoSwiftKey.keySizeBytes else { throw RSA.Error.invalidSignatureLength }
        return publicKey.isValidSignature(
            _RSA.Signing.RSASignature(rawRepresentation: signature),
            for: Hash.hash(data: data),
            padding: .insecurePKCS1v1_5
        )
    }
    return try cryptoSwiftKey.verify(signature: signature.bytes, for: data.bytes, variant: variant)
}
