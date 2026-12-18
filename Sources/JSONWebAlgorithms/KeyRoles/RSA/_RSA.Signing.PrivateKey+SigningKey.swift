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

/// An RSA signing key signs RS256/384/512 and PS256/384/512 without being converted to a JWK.
extension _RSA.Signing.PrivateKey: SigningKey {
    /// The public key.
    public var publicKeyMaterial: PublicKeyMaterial? {
        get throws { try publicKey.publicKeyMaterial }
    }

    /// Whether `algorithm` is RSASSA-PKCS1-v1_5 or RSASSA-PSS.
    public func supports(_ algorithm: SignatureAlgorithm) -> Bool {
        RSASignatureParameters(algorithm) != nil
    }

    /// Signs with swift-crypto.
    public func sign(_ message: Data, using algorithm: SignatureAlgorithm) throws -> Data {
        guard let parameters = RSASignatureParameters(algorithm) else { throw CryptoError.notValidPrivateKey }
        switch parameters.hash {
        case .sha256: return try signature(for: SHA256.hash(data: message), padding: parameters.padding).rawRepresentation
        case .sha384: return try signature(for: SHA384.hash(data: message), padding: parameters.padding).rawRepresentation
        case .sha512: return try signature(for: SHA512.hash(data: message), padding: parameters.padding).rawRepresentation
        }
    }
}
