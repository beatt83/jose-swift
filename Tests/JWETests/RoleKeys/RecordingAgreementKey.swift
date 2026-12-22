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
import JSONWebAlgorithms
import JSONWebKey

/// A key that computes shared secrets through the role protocol, in software underneath, and records every call.
final class RecordingAgreementKey: KeyAgreementKey, KeyRepresentable {
    let privateJWK: JWK
    let supportsECDH: Bool
    let truncatesSecret: Bool
    private(set) var agreementCalls = 0

    init(privateJWK: JWK, supportsECDH: Bool = true, truncatesSecret: Bool = false) {
        self.privateJWK = privateJWK
        self.supportsECDH = supportsECDH
        self.truncatesSecret = truncatesSecret
    }

    var parameter: KeyParameter? {
        privateJWK.publicKeyMaterial?.parameter
    }

    var publicKey: PublicKeyMaterial {
        get throws {
            guard let material = privateJWK.publicKeyMaterial else { throw CryptoError.notValidPublicKey }
            return material
        }
    }

    var publicJWK: JWK {
        get throws {
            try JWK(publicKey: publicKey)
        }
    }

    func supports(_ algorithm: KeyAgreementAlgorithm) -> Bool {
        supportsECDH && algorithm == .ecdh
    }

    func sharedSecret(with publicKey: PublicKeyMaterial, using algorithm: KeyAgreementAlgorithm) throws -> Data {
        agreementCalls += 1
        let secret = try privateJWK.keyAgreement!.sharedSecretFromKeyAgreement(
            publicKeyShare: JWK(publicKeyMaterial: publicKey)
        )
        return truncatesSecret ? secret.dropLast() : secret
    }
}
