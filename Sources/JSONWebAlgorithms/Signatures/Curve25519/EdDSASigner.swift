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

/// `EdDSASigner` provides methods to sign data using the EdDSA algorithm.
public struct EdDSASigner: Signer {
    
    /// The algorithm used for signing.
    public let algorithm: String

    /// Creates the signer for the `EdDSA` algorithm name.
    public init() {
        self.init(algorithm: .EdDSA)
    }

    init(algorithm: SigningAlgorithm) {
        self.algorithm = algorithm.rawValue
    }
    
    /// Signs the given data using the provided private key.
    /// - Parameters:
    ///   - data: The data to be signed.
    ///   - key: The `JWK` containing the private key to use for signing.
    /// - Throws: `CryptoError.notValidPrivateKey` if the key is not an `OKP` key on the `Ed25519` curve or has no
    ///   private part, or an error if the signing process fails.
    /// - Returns: The signature as a `Data` object.
    public func sign(data: Data, key: some KeyRepresentable) throws -> Data {
        if let signingKey = key as? any SigningKey {
            let signature = try signingKey.signIfSupported(data, using: .ed25519)
            return try RoleKeyOutput.checkedLength(signature, expected: 64, algorithm: algorithm)
        }
        return try sign(data: data, jwk: key.jwk)
    }

    private func sign(data: Data, jwk key: JWK) throws -> Data {
        guard Ed25519KeyCheck.isEd25519(key), let d = key.d else { throw CryptoError.notValidPrivateKey }
        if let cached = key.nativeKeys.get(Curve25519.Signing.PrivateKey.self) {
            return try cached.signature(for: data)
        }
        let privateKey = try Curve25519.Signing.PrivateKey(rawRepresentation: d)
        return try privateKey.signature(for: data)
    }
}
