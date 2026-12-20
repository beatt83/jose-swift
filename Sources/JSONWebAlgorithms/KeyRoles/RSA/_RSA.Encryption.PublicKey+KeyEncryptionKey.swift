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
import CryptoKeys
import Foundation

/// An RSA encryption public key encrypts RSA1_5, RSA-OAEP and RSA-OAEP-256 without being converted to a JWK.
extension _RSA.Encryption.PublicKey: KeyEncryptionKey {
    /// The key's modulus length, in bytes.
    public var parameter: KeyParameter? { .rsa(modulusLength: (keySizeInBits + 7) / 8) }

    /// The modulus and exponent.
    public var material: PublicKeyMaterial {
        get throws {
            let jwk = try self.jwk
            guard let n = jwk.n, let e = jwk.e else { throw CryptoError.notValidPublicKey }
            return .rsa(modulus: n, exponent: e)
        }
    }

    /// Whether `algorithm` is RSAES-PKCS1-v1_5 or RSAES-OAEP.
    public func supports(_ algorithm: KeyEncryptionAlgorithm) -> Bool {
        RSAEncryptionPadding.padding(for: algorithm) != nil
    }

    /// Encrypts with swift-crypto. RSA uses no nonce, so `nonce` is ignored.
    public func wrapKey(_ key: Data, using algorithm: KeyEncryptionAlgorithm, nonce: Data?) throws -> WrappedKey {
        guard let padding = RSAEncryptionPadding.padding(for: algorithm) else { throw CryptoError.notValidPublicKey }
        guard let encryptedKey = try? encrypt(key, padding: padding) else {
            throw CryptoError.securityLayerError(internalStatus: nil, internalError: nil)
        }
        return WrappedKey(encryptedKey: Data(encryptedKey))
    }
}
