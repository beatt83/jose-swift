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

/// An elliptic curve, named as in its standard.
public struct EllipticCurve: Hashable, Sendable {
    /// The name of the curve.
    public let name: String

    /// Creates a curve with its name.
    public init(name: String) {
        self.name = name
    }

    /// NIST P-256 (secp256r1).
    public static let p256 = EllipticCurve(name: "P-256")
    /// NIST P-384 (secp384r1).
    public static let p384 = EllipticCurve(name: "P-384")
    /// NIST P-521 (secp521r1).
    public static let p521 = EllipticCurve(name: "P-521")
    /// secp256k1.
    public static let secp256k1 = EllipticCurve(name: "secp256k1")
    /// Ed25519, for signatures.
    public static let ed25519 = EllipticCurve(name: "Ed25519")
    /// X25519, for key agreement.
    public static let x25519 = EllipticCurve(name: "X25519")
}
