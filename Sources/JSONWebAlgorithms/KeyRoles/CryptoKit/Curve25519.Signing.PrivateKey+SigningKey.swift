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

/// An Ed25519 signing key signs EdDSA without being converted to a JWK.
extension Curve25519.Signing.PrivateKey: SigningKey {
    /// The public key.
    public var publicKeyMaterial: PublicKeyMaterial? {
        .octetKeyPair(curve: .ed25519, x: publicKey.rawRepresentation)
    }

    /// Whether `algorithm` is Ed25519.
    public func supports(_ algorithm: SignatureAlgorithm) -> Bool { algorithm == .ed25519 }

    /// Signs with CryptoKit.
    public func sign(_ message: Data, using algorithm: SignatureAlgorithm) throws -> Data {
        try signature(for: message)
    }
}
