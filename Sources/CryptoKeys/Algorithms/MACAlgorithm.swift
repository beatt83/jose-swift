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

/// A message authentication code algorithm.
public struct MACAlgorithm: Hashable, Sendable {
    /// The name of the algorithm.
    public let name: String

    /// Creates an algorithm with its name.
    public init(name: String) {
        self.name = name
    }

    /// HMAC with SHA-256.
    public static let hmacSHA256 = MACAlgorithm(name: "HMAC-SHA256")
    /// HMAC with SHA-384.
    public static let hmacSHA384 = MACAlgorithm(name: "HMAC-SHA384")
    /// HMAC with SHA-512.
    public static let hmacSHA512 = MACAlgorithm(name: "HMAC-SHA512")
}
