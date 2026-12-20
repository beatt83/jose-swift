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

/// Public key material is a public key that holds only data: it does no cryptography itself, so a key that has no
/// public key type of its own, such as a key in a hardware security module, can return it as its public key.
extension PublicKeyMaterial: PublicKey {
    /// The curve, modulus length or algorithm of the key, read from its components.
    public var parameter: KeyParameter? {
        switch self {
        case let .ellipticCurve(curve, _, _), let .octetKeyPair(curve, _):
            return .ellipticCurve(curve)
        case let .rsa(modulus, _):
            return .rsa(modulusLength: modulus.drop { $0 == 0 }.count)
        case let .algorithmKey(algorithm, _):
            return .algorithmKey(algorithm)
        }
    }

    /// The material itself.
    public var material: PublicKeyMaterial { self }
}
