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

/// An algorithm that encrypts or wraps a key with another key.
public struct KeyEncryptionAlgorithm: Hashable, Sendable {
    /// The name of the algorithm.
    public let name: String

    /// Creates an algorithm with its name.
    public init(name: String) {
        self.name = name
    }

    /// RSAES-PKCS1-v1_5.
    public static let rsaPKCS1 = KeyEncryptionAlgorithm(name: "RSA-PKCS1")
    /// RSAES-OAEP with SHA-1 and MGF1 with SHA-1.
    public static let rsaOAEPSHA1 = KeyEncryptionAlgorithm(name: "RSA-OAEP-SHA1")
    /// RSAES-OAEP with SHA-256 and MGF1 with SHA-256.
    public static let rsaOAEPSHA256 = KeyEncryptionAlgorithm(name: "RSA-OAEP-SHA256")
    /// AES-128 key wrap, RFC 3394.
    public static let aes128KeyWrap = KeyEncryptionAlgorithm(name: "AES-128-KW")
    /// AES-192 key wrap, RFC 3394.
    public static let aes192KeyWrap = KeyEncryptionAlgorithm(name: "AES-192-KW")
    /// AES-256 key wrap, RFC 3394.
    public static let aes256KeyWrap = KeyEncryptionAlgorithm(name: "AES-256-KW")
    /// AES-128-GCM, with a 96-bit nonce and a 128-bit tag.
    public static let aes128GCM = KeyEncryptionAlgorithm(name: "AES-128-GCM")
    /// AES-192-GCM, with a 96-bit nonce and a 128-bit tag.
    public static let aes192GCM = KeyEncryptionAlgorithm(name: "AES-192-GCM")
    /// AES-256-GCM, with a 96-bit nonce and a 128-bit tag.
    public static let aes256GCM = KeyEncryptionAlgorithm(name: "AES-256-GCM")
}
