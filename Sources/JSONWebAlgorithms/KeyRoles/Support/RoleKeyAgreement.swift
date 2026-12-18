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

struct RoleKeyAgreement<Key: KeyAgreementKey>: SharedKeyAgreement {
    let key: Key

    func sharedSecretFromKeyAgreement(publicKeyShare: JWK) throws -> Data {
        guard let publicKey = publicKeyShare.publicKeyMaterial else {
            throw CryptoError.notValidPublicKey
        }
        guard let peerCurve = publicKeyShare.curve, try key.isOn(EllipticCurve(name: peerCurve.rawValue)) else {
            throw CryptoError.notValidPrivateKey
        }
        let secret = try key.sharedSecret(with: publicKey, using: .ecdh)
        return try RoleKeyOutput.checkedSharedSecret(secret, curve: publicKeyShare.curve)
    }
}
