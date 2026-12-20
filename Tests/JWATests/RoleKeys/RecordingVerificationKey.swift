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

/// A public key that verifies through the role protocol, in software underneath, and records every call.
final class RecordingVerificationKey: VerificationKey, KeyRepresentable {
    let publicJWK: JWK
    let signatureAlgorithm: SignatureAlgorithm
    let softwareAlgorithm: SigningAlgorithm
    let parameter: KeyParameter?
    private(set) var verifyCalls = 0

    /// `parameter` defaults to the one read from `publicJWK`; pass `.some(nil)` for a key that can't tell.
    init(
        publicJWK: JWK,
        signatureAlgorithm: SignatureAlgorithm,
        softwareAlgorithm: SigningAlgorithm,
        parameter: KeyParameter?? = nil
    ) {
        self.publicJWK = publicJWK
        self.signatureAlgorithm = signatureAlgorithm
        self.softwareAlgorithm = softwareAlgorithm
        self.parameter = parameter ?? publicJWK.publicKeyMaterial?.parameter
    }

    var material: PublicKeyMaterial {
        get throws {
            guard let material = publicJWK.publicKeyMaterial else { throw CryptoError.notValidPublicKey }
            return material
        }
    }

    func supports(_ algorithm: SignatureAlgorithm) -> Bool {
        algorithm == signatureAlgorithm
    }

    func verify(_ signature: Data, for message: Data, using algorithm: SignatureAlgorithm) throws -> Bool {
        verifyCalls += 1
        return try softwareAlgorithm.cryptoVerifier!.verify(data: message, signature: signature, key: publicJWK)
    }
}
