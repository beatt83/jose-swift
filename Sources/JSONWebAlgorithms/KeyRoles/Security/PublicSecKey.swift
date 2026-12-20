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

#if canImport(Security)
import CryptoKeys
import Foundation
import JSONWebKey
import Security

struct PublicSecKey: CryptoKeys.PublicKey, KeyRepresentable {
    let secKey: SecKey

    var parameter: KeyParameter? {
        SecKeyRoles.parameter(of: secKey)
    }

    var material: PublicKeyMaterial {
        get throws {
            guard let material = try SecKeyExtended(secKey: secKey).jwk().publicKeyMaterial else {
                throw CryptoError.notValidPublicKey
            }
            return material
        }
    }
}
#endif
