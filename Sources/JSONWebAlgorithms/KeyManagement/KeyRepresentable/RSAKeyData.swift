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

import _CryptoExtras
@preconcurrency import CryptoSwift
import Foundation
import JSONWebKey

enum RSAKeyData {
    static func jwk(pkcs1DER keyData: Data, isPrivate: Bool) throws -> JWK {
        do {
            return try isPrivate
                ? _RSA.Signing.PrivateKey(unsafeDERRepresentation: keyData).jwk
                : _RSA.Signing.PublicKey(unsafeDERRepresentation: keyData).jwk
        } catch let swiftCryptoError {
            do {
                return try CryptoSwift.RSA(rawRepresentation: keyData).jwkRepresentation
            } catch let cryptoSwiftError {
                throw CryptoError.rsaKeyDataNotReadable(errors: [swiftCryptoError, cryptoSwiftError])
            }
        }
    }
}
