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
import CryptoKeys
import Foundation
import JSONWebKey

/// `ES256Signer` provides methods to sign data using the ES256 algorithm.
public struct ES256Signer: Signer {
    
    /// The algorithm used for signing.
    public var algorithm: String { SigningAlgorithm.ES256.rawValue }
    
    /// Signs the given data using the provided private key.
    /// - Parameters:
    ///   - data: The data to be signed.
    ///   - key: The `JWK` containing the private key to use for signing.
    /// - Throws: An error if the private key is not valid or if the signing process fails.
    /// - Returns: The signature as a `Data` object.
    public func sign(data: Data, key: some KeyRepresentable) throws -> Data {
        if let signingKey = key.roleKey as? any SigningKey {
            let signature = try signingKey.signIfSupported(data, using: .ecdsaSHA256, curve: .p256)
            return try RoleKeyOutput.ecdsaSignature(signature, coordinateLength: 32, algorithm: algorithm)
        }
        return try sign(data: data, jwk: key.jwk)
    }

    private func sign(data: Data, jwk key: JWK) throws -> Data {
        guard let d = key.d else { throw CryptoError.notValidPrivateKey }
        let privateKey = try key.ecPrivateKey(P256.Signing.PrivateKey.self, d: d)
        let hash = SHA256.hash(data: data)
        return try privateKey.signature(for: hash).rawRepresentation
    }
}
