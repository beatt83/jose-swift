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

#if canImport(Security)
import CryptoKeys
import Foundation
import Security

extension RSAPrivateSecKey: KeyDecryptionKey {
    func supports(_ algorithm: KeyEncryptionAlgorithm) -> Bool {
        guard let secAlgorithm = SecKeyRoles.encryptionAlgorithm(algorithm) else { return false }
        return SecKeyIsAlgorithmSupported(secKey, .decrypt, secAlgorithm)
    }

    func unwrapKey(_ wrappedKey: WrappedKey, using algorithm: KeyEncryptionAlgorithm) throws -> Data {
        guard let secAlgorithm = SecKeyRoles.encryptionAlgorithm(algorithm) else {
            throw CryptoError.notValidPrivateKey
        }
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateDecryptedData(secKey, secAlgorithm, wrappedKey.encryptedKey as CFData, &error) else {
            throw algorithm == .rsaPKCS1
                ? CryptoError.securityLayerError(internalStatus: nil, internalError: nil)
                : CryptoError.failedRSAKeyUnwrap
        }
        return key as Data
    }
}
#endif
