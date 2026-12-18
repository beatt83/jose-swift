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

/// A key agreement algorithm.
public struct KeyAgreementAlgorithm: Hashable, Sendable {
    /// The name of the algorithm.
    public let name: String

    /// Creates an algorithm with its name.
    public init(name: String) {
        self.name = name
    }

    /// Elliptic curve Diffie-Hellman. The shared secret is the raw `Z`: the x-coordinate of the shared point, as long
    /// as the curve's field.
    public static let ecdh = KeyAgreementAlgorithm(name: "ECDH")
}
