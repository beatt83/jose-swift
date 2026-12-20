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

// A private key written against `CryptoKeys` alone, as a device key would be: its public key is plain material.
struct ContractOnlyPrivateKey: PrivateKey {
    let parameter: KeyParameter? = .ellipticCurve(.p256)

    var publicKey: PublicKeyMaterial {
        .ellipticCurve(curve: .p256, x: Data(repeating: 1, count: 32), y: Data(repeating: 2, count: 32))
    }
}
