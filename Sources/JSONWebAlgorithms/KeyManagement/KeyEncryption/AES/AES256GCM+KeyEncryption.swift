/*
 * Copyright 2024 Gonçalo Frade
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

import Crypto
import CryptoKeys
import Foundation
import JSONWebKey

/// Extension to make `AES256GCM` conform to `KeyWrapping`.
extension AES256GCM: KeyWrapping {
    
    /// Encrypts the content encryption key (CEK) using the provided JWK and key encryption arguments.
    /// - Parameters:
    ///   - cek: The content encryption key to be encrypted.
    ///   - using: The `JWK` to use for encryption.
    ///   - arguments: An array of `KeyEncryptionArguments` containing the necessary parameters for key encryption.
    /// - Throws: An error if required arguments are missing or if the encryption fails.
    /// - Returns: A `KeyEncriptionResultMetadata` object containing the encrypted key, initialization vector, authentication tag, and other metadata.
    public func contentKeyEncrypt(
        cek: Data,
        using: some KeyRepresentable,
        arguments: [KeyEncryptionArguments]
    ) throws -> KeyEncriptionResultMetadata {
        if let encryptionKey = using as? any KeyEncryptionKey {
            return try encryptionKey.wrapIfSupported(cek, using: .aes256GCM, arguments: arguments)
        }
        return try contentKeyEncrypt(cek: cek, jwk: using.jwk, arguments: arguments)
    }

    private func contentKeyEncrypt(
        cek: Data,
        jwk using: JWK,
        arguments: [KeyEncryptionArguments]
    ) throws -> KeyEncriptionResultMetadata {
        guard using.keyType == .octetSequence else {
            throw CryptoError.keyFormatNotSupported(format: using.keyType.rawValue, supportedFormats: [JWK.KeyType.octetSequence.rawValue])
        }
        guard let key = using.key else {
            throw CryptoError.missingArguments(["JWK.Key"])
        }

        let initializationVector = try arguments.initializationVector ?? generateInitializationVector()
        let (cipher, authenticationTag) = try AESGCM.encrypt(
            payload: cek,
            cek: key,
            initializationVector: initializationVector
        )

        return .init(
            encryptedKey: cipher,
            initializationVector: initializationVector,
            authenticationTag: authenticationTag,
            pbs2saltInput: nil,
            pbs2saltCount: nil,
            otherMetadata: [:]
        )
    }
}
