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

#if canImport(CryptoKit) && (os(iOS) || os(macOS) || os(watchOS) || os(visionOS))
import Crypto
import CryptoKeys
import Foundation
import CryptoKit

/// A Secure Enclave P-256 key agreement key computes ECDH shared secrets without leaving the Secure Enclave. Its JWK
/// has only the public part: pass the key itself to decrypt.
extension SecureEnclave.P256.KeyAgreement.PrivateKey: KeyAgreementKey, KeyRepresentable {
    /// The public key.
    public var publicKeyMaterial: PublicKeyMaterial? {
        .ellipticCurve(curve: .p256, x: publicKey.rawRepresentation.prefix(32), y: publicKey.rawRepresentation.suffix(32))
    }

    /// Whether `algorithm` is ECDH.
    public func supports(_ algorithm: KeyAgreementAlgorithm) -> Bool { algorithm == .ecdh }

    /// Computes the shared secret in the Secure Enclave.
    public func sharedSecret(with publicKey: PublicKeyMaterial, using algorithm: KeyAgreementAlgorithm) throws -> Data {
        guard case let .ellipticCurve(.p256, x, y) = publicKey else { throw CryptoError.notValidPublicKey }
        let peer = try P256.KeyAgreement.PublicKey(rawRepresentation: x + y)
        return try sharedSecretFromKeyAgreement(with: peer).withUnsafeBytes { Data($0) }
    }
}
#endif
