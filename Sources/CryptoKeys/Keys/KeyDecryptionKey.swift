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

/// A key that decrypts another key, such as an RSA private key.
public protocol KeyDecryptionKey: PrivateKey {
    /// Whether the key can be used with `algorithm`.
    func supports(_ algorithm: KeyEncryptionAlgorithm) -> Bool

    /// Decrypts an encrypted key and returns the key.
    func decryptKey(_ encryptedKey: Data, using algorithm: KeyEncryptionAlgorithm) throws -> Data
}
