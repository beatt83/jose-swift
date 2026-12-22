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

@preconcurrency import CryptoSwift
import _CryptoExtras
import CryptoKeys
import Foundation
import JSONWebKey

/// `RSA15KeyUnwrap` provides methods to decrypt content encryption keys (CEKs) using RSAES-PKCS1-v1_5.
public struct RSA15KeyUnwrap: KeyUnwrapping {
    
    /// Decrypts the content encryption key (CEK) using the provided JWK and key encryption arguments.
    /// - Parameters:
    ///   - encryptedKey: The encrypted content encryption key to be decrypted.
    ///   - using: The `JWK` to use for decryption.
    ///   - arguments: An array of `KeyEncryptionArguments` containing the necessary parameters for key decryption.
    /// - Throws: An error if the decryption fails or if required components are missing from the JWK.
    /// - Returns: The decrypted key as a `Data` object.
    public func contentKeyDecrypt(
        encryptedKey: Data,
        using: some KeyRepresentable,
        arguments: [KeyEncryptionArguments]
    ) throws -> Data {
        if let decryptionKey = using.roleKey as? any KeyDecryptionKey {
            return try decryptionKey.unwrapIfSupported(encryptedKey, using: .rsaPKCS1, arguments: arguments)
        }
        return try contentKeyDecrypt(encryptedKey: encryptedKey, jwk: using.jwk, arguments: arguments)
    }

    private func contentKeyDecrypt(
        encryptedKey: Data,
        jwk using: JWK,
        arguments: [KeyEncryptionArguments]
    ) throws -> Data {
        guard let n = using.n else {
            throw JWK.Error.missingNComponent
        }
        guard let e = using.e else {
            throw JWK.Error.missingEComponent
        }
        
        if let decryptionKey = try SwiftCryptoRSAKey.encryptionPrivateKey(using) {
            guard let decryptedData = try? decryptionKey.decrypt(encryptedKey, padding: ._WEAK_AND_INSECURE_PKCS_V1_5) else {
                throw CryptoError.securityLayerError(internalStatus: nil, internalError: nil)
            }
            return Data(decryptedData)
        }

        let rsaPrivateKey = try makeRSAKey(n: n, e: e, d: using.d, p: using.p, q: using.q)

        guard let decryptedData = try? Data(rsaPrivateKey.decrypt(encryptedKey.bytes,variant: .pksc1v15)) else {
            throw CryptoError.securityLayerError(internalStatus: nil, internalError: nil)
        }
        
        return decryptedData
    }
}
