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

/// A key that encrypts another key, such as an RSA public key.
public protocol KeyEncryptionKey: CryptographicKey {
    /// Whether the key can be used with `algorithm`.
    func supports(_ algorithm: KeyEncryptionAlgorithm) -> Bool

    /// Encrypts or wraps a key. `nonce` is given for an algorithm that uses one; when it is `nil`, the key chooses
    /// it and returns it in the result.
    func wrapKey(_ key: Data, using algorithm: KeyEncryptionAlgorithm, nonce: Data?) throws -> WrappedKey
}
