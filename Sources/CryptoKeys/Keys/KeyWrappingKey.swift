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

/// A secret key that wraps and unwraps other keys, such as an AES key wrapping key.
public protocol KeyWrappingKey: SecretKey {
    /// Whether the key can be used with `algorithm`.
    func supports(_ algorithm: KeyWrappingAlgorithm) -> Bool

    /// Wraps a key. `nonce` is given for an algorithm that uses one; when it is `nil`, the key chooses it and returns
    /// it in the result.
    func wrapKey(_ key: Data, using algorithm: KeyWrappingAlgorithm, nonce: Data?) throws -> WrappedKey

    /// Unwraps a key.
    func unwrapKey(_ wrappedKey: WrappedKey, using algorithm: KeyWrappingAlgorithm) throws -> Data
}
