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

/// A key that wraps and unwraps keys through the role protocols, in software underneath, and records every call.
final class RecordingKeyWrappingKey: KeyEncryptionKey, KeyDecryptionKey, KeyRepresentable {
    let privateJWK: JWK
    let keyEncryptionAlgorithm: KeyEncryptionAlgorithm
    let softwareAlgorithm: KeyManagementAlgorithm
    private(set) var wrapCalls = 0
    private(set) var unwrapCalls = 0
    private(set) var lastUnwrappedKey: WrappedKey?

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

    func wrapKey(_ key: Data, using algorithm: KeyEncryptionAlgorithm, nonce: Data?) throws -> WrappedKey {
        wrapCalls += 1
        let result = try softwareAlgorithm.wrapper!.contentKeyEncrypt(
            cek: key,
            using: privateJWK,
            arguments: nonce.map { [.initializationVector($0)] } ?? []
        )
        return WrappedKey(
            encryptedKey: result.encryptedKey,
            nonce: result.initializationVector,
            tag: result.authenticationTag
        )
    }

    func unwrapKey(_ wrappedKey: WrappedKey, using algorithm: KeyEncryptionAlgorithm) throws -> Data {
        unwrapCalls += 1
        lastUnwrappedKey = wrappedKey
        let arguments: [KeyEncryptionArguments] = [
            wrappedKey.nonce.map { .initializationVector($0) },
            wrappedKey.tag.map { .authenticationTag($0) },
        ].compactMap { $0 }
        return try softwareAlgorithm.unwrapper!.contentKeyDecrypt(
            encryptedKey: wrappedKey.encryptedKey,
            using: privateJWK,
            arguments: arguments
        )
    }
}
