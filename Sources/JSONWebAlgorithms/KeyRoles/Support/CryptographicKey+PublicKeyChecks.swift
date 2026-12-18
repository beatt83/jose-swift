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

import CryptoKeys
import Foundation
import JSONWebKey

extension CryptographicKey {
    package func isOn(_ curve: EllipticCurve?) throws -> Bool {
        guard let curve else { return true }
        switch try publicKeyMaterial {
        case let .ellipticCurve(keyCurve, _, _), let .octetKeyPair(keyCurve, _):
            return keyCurve == curve
        default:
            return false
        }
    }

    package var modulusLength: Int? {
        get throws {
            guard case let .rsa(modulus, _) = try publicKeyMaterial else { return nil }
            return Data(modulus.drop { $0 == 0 }).count
        }
    }
}
