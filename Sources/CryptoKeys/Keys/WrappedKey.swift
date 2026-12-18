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

/// A key encrypted or wrapped by another key.
public struct WrappedKey: Hashable, Sendable {
    /// The encrypted key.
    public let encryptedKey: Data
    /// The nonce, for an algorithm that uses one, such as AES-GCM.
    public let nonce: Data?
    /// The authentication tag, for an algorithm that has one, such as AES-GCM.
    public let tag: Data?

    /// Creates a wrapped key.
    public init(encryptedKey: Data, nonce: Data? = nil, tag: Data? = nil) {
        self.encryptedKey = encryptedKey
        self.nonce = nonce
        self.tag = tag
    }
}
