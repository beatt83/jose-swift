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

import Foundation

/// A key that does its own cryptographic operations, so that whoever uses it never needs its private part.
///
/// Software keys, platform keys and keys held by a hardware security module (HSM), a smart card or YubiKey, or a key
/// management service (KMS) can all be one. A key adopts the roles its device supports:
/// - ``SigningKey`` signs.
/// - ``VerificationKey`` verifies a signature.
/// - ``KeyAgreementKey`` computes a shared secret with another party's public key.
/// - ``KeyDecryptionKey`` decrypts a key.
/// - ``KeyEncryptionKey`` encrypts a key.
///
/// A secret key, such as an HMAC or AES key wrapping key, adopts ``MACKey`` or ``KeyWrappingKey`` instead.
///
/// A key is asked whether it supports an algorithm before every operation, and is never asked for one it refuses.
public protocol CryptographicKey {
    /// The public part of the key, or `nil` for a symmetric key.
    var publicKeyMaterial: PublicKeyMaterial? { get throws }
}
