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
import CryptoKeys
import Foundation

/// A P384 key agreement key computes ECDH shared secrets without being converted to a JWK.
extension P384.KeyAgreement.PrivateKey: KeyAgreementKey {
    /// The public key.
    public var publicKeyMaterial: PublicKeyMaterial? {
        .ellipticCurve(curve: .p384, x: publicKey.rawRepresentation.prefix(48), y: publicKey.rawRepresentation.suffix(48))
    }

    /// Whether `algorithm` is ECDH.
    public func supports(_ algorithm: KeyAgreementAlgorithm) -> Bool { algorithm == .ecdh }

    /// Computes the shared secret with CryptoKit.
    public func sharedSecret(with publicKey: PublicKeyMaterial, using algorithm: KeyAgreementAlgorithm) throws -> Data {
        guard case let .ellipticCurve(.p384, x, y) = publicKey else { throw CryptoError.notValidPublicKey }
        let peer = try P384.KeyAgreement.PublicKey(rawRepresentation: x + y)
        return try sharedSecretFromKeyAgreement(with: peer).withUnsafeBytes { Data($0) }
    }
}
