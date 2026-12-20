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

/// An algorithm that wraps a key with a symmetric key.
public struct KeyWrappingAlgorithm: Hashable, Sendable {
    /// The name of the algorithm.
    public let name: String

    /// Creates an algorithm with its name.
    public init(name: String) {
        self.name = name
    }

    /// AES-128 key wrap, RFC 3394.
    public static let aes128KeyWrap = KeyWrappingAlgorithm(name: "AES-128-KW")
    /// AES-192 key wrap, RFC 3394.
    public static let aes192KeyWrap = KeyWrappingAlgorithm(name: "AES-192-KW")
    /// AES-256 key wrap, RFC 3394.
    public static let aes256KeyWrap = KeyWrappingAlgorithm(name: "AES-256-KW")
    /// AES-128-GCM, with a 96-bit nonce and a 128-bit tag.
    public static let aes128GCM = KeyWrappingAlgorithm(name: "AES-128-GCM")
    /// AES-192-GCM, with a 96-bit nonce and a 128-bit tag.
    public static let aes192GCM = KeyWrappingAlgorithm(name: "AES-192-GCM")
    /// AES-256-GCM, with a 96-bit nonce and a 128-bit tag.
    public static let aes256GCM = KeyWrappingAlgorithm(name: "AES-256-GCM")
}
