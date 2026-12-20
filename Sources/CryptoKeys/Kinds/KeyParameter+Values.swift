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

extension KeyParameter {
    /// The curve of an elliptic curve key, or `nil` for another kind of key.
    public var curve: EllipticCurve? {
        guard case let .ellipticCurve(curve) = self else { return nil }
        return curve
    }

    /// The modulus length in bytes of an RSA key, or `nil` for another kind of key.
    public var modulusLength: Int? {
        guard case let .rsa(modulusLength) = self else { return nil }
        return modulusLength
    }

    /// The algorithm of a single-algorithm key, such as ML-DSA, or `nil` for another kind of key.
    public var algorithm: SignatureAlgorithm? {
        guard case let .algorithmKey(algorithm) = self else { return nil }
        return algorithm
    }

    /// The length in bytes of a symmetric key, or `nil` for another kind of key.
    public var keyLength: Int? {
        guard case let .symmetric(keyLength) = self else { return nil }
        return keyLength
    }
}
