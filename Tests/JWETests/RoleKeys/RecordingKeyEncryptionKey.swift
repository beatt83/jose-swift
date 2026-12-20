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

/// An RSA public key that encrypts keys through the role protocol, in software underneath, and records every call.
final class RecordingKeyEncryptionKey: KeyEncryptionKey, KeyRepresentable {
    let publicJWK: JWK
    let keyEncryptionAlgorithm: KeyEncryptionAlgorithm
    let softwareAlgorithm: KeyManagementAlgorithm
    private(set) var wrapCalls = 0

    init(publicJWK: JWK, keyEncryptionAlgorithm: KeyEncryptionAlgorithm, softwareAlgorithm: KeyManagementAlgorithm) {
        self.publicJWK = publicJWK
        self.keyEncryptionAlgorithm = keyEncryptionAlgorithm
        self.softwareAlgorithm = softwareAlgorithm
    }

    var parameter: KeyParameter? {
        publicJWK.publicKeyMaterial?.parameter
    }

    var material: PublicKeyMaterial {
        get throws {
            guard let material = publicJWK.publicKeyMaterial else { throw CryptoError.notValidPublicKey }
            return material
        }
    }

    func supports(_ algorithm: KeyEncryptionAlgorithm) -> Bool {
        algorithm == keyEncryptionAlgorithm
    }

    func wrapKey(_ key: Data, using algorithm: KeyEncryptionAlgorithm, nonce: Data?) throws -> WrappedKey {
        wrapCalls += 1
        let result = try softwareAlgorithm.wrapper!.contentKeyEncrypt(cek: key, using: publicJWK, arguments: [])
        return WrappedKey(encryptedKey: result.encryptedKey)
    }
}
