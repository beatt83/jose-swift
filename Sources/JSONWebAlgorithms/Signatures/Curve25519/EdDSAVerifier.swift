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

/// `EdDSAVerifier` provides methods to verify signatures using the EdDSA algorithm.
public struct EdDSAVerifier: Verifier {
    
    /// The algorithm used for verification.
    public let algorithm: String

    /// Creates the verifier for the `EdDSA` algorithm name.
    public init() {
        self.init(algorithm: .EdDSA)
    }

    init(algorithm: SigningAlgorithm) {
        self.algorithm = algorithm.rawValue
    }
    
    /// Verifies the given data and signature using the provided public key.
    /// - Parameters:
    ///   - data: The data that was signed.
    ///   - signature: The signature to be verified.
    ///   - key: The `JWK` containing the public key to use for verification.
    /// - Throws: `CryptoError.notValidPublicKey` if the key is not an `OKP` key on the `Ed25519` curve or has no
    ///   public part, or an error if the verification process fails.
    /// - Returns: A boolean value indicating whether the signature is valid.
    public func verify(data: Data, signature: Data, key: (any KeyRepresentable)?) throws -> Bool {
        if let verificationKey = key?.roleKey as? any VerificationKey {
            return try verificationKey.verifyIfSupported(signature, for: data, using: .ed25519)
        }
        return try verify(data: data, signature: signature, jwk: key?.jwk)
    }

    private func verify(data: Data, signature: Data, jwk key: JWK?) throws -> Bool {
        guard Ed25519KeyCheck.isEd25519(key), let x = key?.x else { throw CryptoError.notValidPublicKey }
        let publicKey = try Curve25519.Signing.PublicKey(rawRepresentation: x)
        return publicKey.isValidSignature(signature, for: data)
    }
}
