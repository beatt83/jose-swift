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

/// The public part of an asymmetric key, as its raw components.
public enum PublicKeyMaterial: Hashable, Sendable {
    /// A key on a short Weierstrass curve, such as P-256: its point's coordinates, each as long as the curve's field.
    case ellipticCurve(curve: EllipticCurve, x: Data, y: Data)
    /// A key on a curve given by one coordinate, such as Ed25519 or X25519.
    case octetKeyPair(curve: EllipticCurve, x: Data)
    /// An RSA key: its modulus and public exponent, as unsigned big-endian integers.
    case rsa(modulus: Data, exponent: Data)
    /// A key of a single algorithm, such as ML-DSA, as the encoding that algorithm defines.
    case algorithmKey(algorithm: SignatureAlgorithm, publicKey: Data)
}
