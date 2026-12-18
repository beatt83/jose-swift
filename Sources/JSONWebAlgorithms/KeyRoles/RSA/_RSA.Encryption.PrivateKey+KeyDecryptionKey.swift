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
import _CryptoExtras
import CryptoKeys
@preconcurrency import CryptoSwift
import Foundation

/// An RSA decryption key decrypts RSA1_5, RSA-OAEP and RSA-OAEP-256 without being converted to a JWK.
extension _RSA.Encryption.PrivateKey: KeyDecryptionKey {
    /// The public key.
    public var publicKeyMaterial: PublicKeyMaterial? {
        get throws {
            let jwk = try publicKey.jwk
            guard let n = jwk.n, let e = jwk.e else { throw CryptoError.notValidPublicKey }
            return .rsa(modulus: n, exponent: e)
        }
    }

    /// Whether `algorithm` is RSAES-PKCS1-v1_5 or RSAES-OAEP.
    public func supports(_ algorithm: KeyEncryptionAlgorithm) -> Bool {
        Self.padding(algorithm) != nil
    }

    /// Decrypts with swift-crypto.
    public func unwrapKey(_ wrappedKey: WrappedKey, using algorithm: KeyEncryptionAlgorithm) throws -> Data {
        guard let padding = Self.padding(algorithm) else { throw CryptoError.notValidPrivateKey }
        guard let key = try? decrypt(wrappedKey.encryptedKey, padding: padding) else {
            throw algorithm == .rsaPKCS1
                ? CryptoError.securityLayerError(internalStatus: nil, internalError: nil)
                : CryptoError.failedRSAKeyUnwrap
        }
        return Data(key)
    }

    private static func padding(_ algorithm: KeyEncryptionAlgorithm) -> _RSA.Encryption.Padding? {
        switch algorithm {
        case .rsaPKCS1: return ._WEAK_AND_INSECURE_PKCS_V1_5
        case .rsaOAEPSHA1: return .PKCS1_OAEP
        case .rsaOAEPSHA256: return .PKCS1_OAEP_SHA256
        default: return nil
        }
    }
}
