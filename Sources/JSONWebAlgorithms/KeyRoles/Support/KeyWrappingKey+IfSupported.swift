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

extension KeyWrappingKey {
    package func wrapIfSupported(
        _ cek: Data,
        using algorithm: KeyWrappingAlgorithm?,
        arguments: [KeyEncryptionArguments]
    ) throws -> KeyEncriptionResultMetadata {
        guard let algorithm, supports(algorithm), hasLength(of: algorithm) else {
            throw CryptoError.notValidPublicKey
        }
        let wrappedKey = try wrapKey(cek, using: algorithm, nonce: arguments.initializationVector)
        return KeyEncriptionResultMetadata(
            encryptedKey: wrappedKey.encryptedKey,
            initializationVector: wrappedKey.nonce,
            authenticationTag: wrappedKey.tag
        )
    }

    package func unwrapIfSupported(
        _ encryptedKey: Data,
        using algorithm: KeyWrappingAlgorithm?,
        arguments: [KeyEncryptionArguments]
    ) throws -> Data {
        guard let algorithm, supports(algorithm), hasLength(of: algorithm) else {
            throw CryptoError.notValidPrivateKey
        }
        let wrappedKey = WrappedKey(
            encryptedKey: encryptedKey,
            nonce: arguments.initializationVector,
            tag: arguments.authenticationTag
        )
        return try unwrapKey(wrappedKey, using: algorithm)
    }

    private func hasLength(of algorithm: KeyWrappingAlgorithm) -> Bool {
        guard let length = parameter?.keyLength, let expected = algorithm.keyLength else {
            return true
        }
        return length == expected
    }
}
