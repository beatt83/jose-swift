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

/// The private part of an asymmetric key pair.
///
/// Only a private key can sign, with ``SigningKey``, agree on a key, with ``KeyAgreementKey``, or decrypt a key,
/// with ``KeyDecryptionKey``.
public protocol PrivateKey: Key {
    /// The type of the key's public key.
    associatedtype PublicKeyType: PublicKey

    /// The public key of this private key.
    var publicKey: PublicKeyType { get throws }
}
