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

/// A signature or message authentication algorithm.
///
/// A key that signs with ECDSA returns `r` and `s` concatenated, each as long as the curve's order, or a DER encoded
/// `ECDSA-Sig-Value`. The curve is the key's own.
public struct SignatureAlgorithm: Hashable, Sendable {
    /// The name of the algorithm.
    public let name: String

    /// Creates an algorithm with its name.
    public init(name: String) {
        self.name = name
    }

    /// ECDSA with SHA-256.
    public static let ecdsaSHA256 = SignatureAlgorithm(name: "ECDSA-SHA256")
    /// ECDSA with SHA-384.
    public static let ecdsaSHA384 = SignatureAlgorithm(name: "ECDSA-SHA384")
    /// ECDSA with SHA-512.
    public static let ecdsaSHA512 = SignatureAlgorithm(name: "ECDSA-SHA512")
    /// RSASSA-PKCS1-v1_5 with SHA-256.
    public static let rsaPKCS1SHA256 = SignatureAlgorithm(name: "RSA-PKCS1-SHA256")
    /// RSASSA-PKCS1-v1_5 with SHA-384.
    public static let rsaPKCS1SHA384 = SignatureAlgorithm(name: "RSA-PKCS1-SHA384")
    /// RSASSA-PKCS1-v1_5 with SHA-512.
    public static let rsaPKCS1SHA512 = SignatureAlgorithm(name: "RSA-PKCS1-SHA512")
    /// RSASSA-PSS with SHA-256 and MGF1 with SHA-256.
    public static let rsaPSSSHA256 = SignatureAlgorithm(name: "RSA-PSS-SHA256")
    /// RSASSA-PSS with SHA-384 and MGF1 with SHA-384.
    public static let rsaPSSSHA384 = SignatureAlgorithm(name: "RSA-PSS-SHA384")
    /// RSASSA-PSS with SHA-512 and MGF1 with SHA-512.
    public static let rsaPSSSHA512 = SignatureAlgorithm(name: "RSA-PSS-SHA512")
    /// Ed25519.
    public static let ed25519 = SignatureAlgorithm(name: "Ed25519")
    /// ML-DSA-65.
    public static let mlDSA65 = SignatureAlgorithm(name: "ML-DSA-65")
    /// ML-DSA-87.
    public static let mlDSA87 = SignatureAlgorithm(name: "ML-DSA-87")
    /// HMAC with SHA-256.
    public static let hmacSHA256 = SignatureAlgorithm(name: "HMAC-SHA256")
    /// HMAC with SHA-384.
    public static let hmacSHA384 = SignatureAlgorithm(name: "HMAC-SHA384")
    /// HMAC with SHA-512.
    public static let hmacSHA512 = SignatureAlgorithm(name: "HMAC-SHA512")
}
