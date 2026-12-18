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

/// A P-521 signing key signs ECDSA with SHA-512 without being converted to a JWK.
extension P521.Signing.PrivateKey: SigningKey {
    /// The public key.
    public var publicKeyMaterial: PublicKeyMaterial? {
        .ellipticCurve(curve: .p521, x: publicKey.rawRepresentation.prefix(66), y: publicKey.rawRepresentation.suffix(66))
    }

    /// Whether `algorithm` is ECDSA with SHA-512.
    public func supports(_ algorithm: SignatureAlgorithm) -> Bool { algorithm == .ecdsaSHA512 }

    /// Signs with CryptoKit.
    public func sign(_ message: Data, using algorithm: SignatureAlgorithm) throws -> Data {
        try signature(for: SHA512.hash(data: message)).rawRepresentation
    }
}
