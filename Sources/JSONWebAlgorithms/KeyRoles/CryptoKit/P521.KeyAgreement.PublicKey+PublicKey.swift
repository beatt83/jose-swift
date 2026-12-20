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

import Crypto
import CryptoKeys
import Foundation

/// A P-521 key agreement public key is a public key that holds only data: the library verifies and agrees with
/// it in software.
extension P521.KeyAgreement.PublicKey: CryptoKeys.PublicKey {
    /// The key's curve, P-521.
    public var parameter: KeyParameter? { .ellipticCurve(.p521) }

    /// The point's coordinates.
    public var material: PublicKeyMaterial {
        .ellipticCurve(curve: .p521, x: rawRepresentation.prefix(66), y: rawRepresentation.suffix(66))
    }
}
