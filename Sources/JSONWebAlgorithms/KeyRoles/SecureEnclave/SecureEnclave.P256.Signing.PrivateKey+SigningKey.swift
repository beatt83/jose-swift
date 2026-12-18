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

/// A Secure Enclave P-256 signing key signs ECDSA with SHA-256 without leaving the Secure Enclave. Its JWK has only the
/// public part: pass the key itself to sign.
extension SecureEnclave.P256.Signing.PrivateKey: SigningKey, KeyRepresentable {
    /// The public key.
    public var publicKeyMaterial: PublicKeyMaterial? {
        .ellipticCurve(curve: .p256, x: publicKey.rawRepresentation.prefix(32), y: publicKey.rawRepresentation.suffix(32))
    }

    /// Whether `algorithm` is ECDSA with SHA-256.
    public func supports(_ algorithm: SignatureAlgorithm) -> Bool { algorithm == .ecdsaSHA256 }

    /// Signs in the Secure Enclave.
    public func sign(_ message: Data, using algorithm: SignatureAlgorithm) throws -> Data {
        try signature(for: message).rawRepresentation
    }
}
#endif
