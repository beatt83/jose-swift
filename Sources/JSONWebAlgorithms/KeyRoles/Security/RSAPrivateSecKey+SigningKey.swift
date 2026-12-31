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

extension RSAPrivateSecKey: SigningKey {
    func supports(_ algorithm: SignatureAlgorithm) -> Bool {
        guard let secAlgorithm = SecKeyRoles.rsaSignatureAlgorithm(algorithm) else { return false }
        return SecKeyIsAlgorithmSupported(secKey, .sign, secAlgorithm)
    }

    func sign(_ message: Data, using algorithm: SignatureAlgorithm) throws -> Data {
        guard let secAlgorithm = SecKeyRoles.rsaSignatureAlgorithm(algorithm) else {
            throw CryptoError.notValidPrivateKey
        }
        return try SecKeyRoles.signature(for: message, with: secKey, using: secAlgorithm)
    }
}
#endif
