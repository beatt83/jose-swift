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

/// An RSA private key that decrypts keys through the role protocol, in software underneath, and records every call.
/// Its public key encrypts the same way.
final class RecordingKeyDecryptionKey: KeyDecryptionKey, KeyRepresentable {
    let privateJWK: JWK
    let keyEncryptionAlgorithm: KeyEncryptionAlgorithm
    let softwareAlgorithm: KeyManagementAlgorithm
    private(set) var unwrapCalls = 0
    private(set) var lastUnwrappedKey: WrappedKey?
    private(set) lazy var publicKey = RecordingKeyEncryptionKey(
        publicJWK: try! JWK(publicKeyMaterial: privateJWK.publicKeyMaterial),
        keyEncryptionAlgorithm: keyEncryptionAlgorithm,
        softwareAlgorithm: softwareAlgorithm
    )

    init(privateJWK: JWK, keyEncryptionAlgorithm: KeyEncryptionAlgorithm, softwareAlgorithm: KeyManagementAlgorithm) {
        self.privateJWK = privateJWK
        self.keyEncryptionAlgorithm = keyEncryptionAlgorithm
        self.softwareAlgorithm = softwareAlgorithm
    }

    var publicKeyMaterial: PublicKeyMaterial? {
        privateJWK.publicKeyMaterial
    }

    func supports(_ algorithm: KeyEncryptionAlgorithm) -> Bool {
        algorithm == keyEncryptionAlgorithm
    }

    func unwrapKey(_ wrappedKey: WrappedKey, using algorithm: KeyEncryptionAlgorithm) throws -> Data {
        unwrapCalls += 1
        lastUnwrappedKey = wrappedKey
        return try softwareAlgorithm.unwrapper!.contentKeyDecrypt(
            encryptedKey: wrappedKey.encryptedKey,
            using: privateJWK,
            arguments: []
        )
    }
}
