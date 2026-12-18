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

/// A private `SecKey` signs ES256, ES384, ES512, RS256, RS384, RS512, PS256, PS384 and PS512 through the Security
/// framework.
extension SecKey: SigningKey {
    /// Whether the key is private and can sign with `algorithm`, as `SecKeyIsAlgorithmSupported` says.
    public func supports(_ algorithm: SignatureAlgorithm) -> Bool {
        guard
            SecKeyRoles.isPrivate(self),
            let secAlgorithm = SecKeyRoles.signatureAlgorithm(algorithm, isRSA: SecKeyRoles.isRSA(self))
        else {
            return false
        }
        return SecKeyIsAlgorithmSupported(self, .sign, secAlgorithm)
    }

    /// Signs with `SecKeyCreateSignature`. An ECDSA signature is returned in DER, as the Security framework gives it.
    public func sign(_ message: Data, using algorithm: SignatureAlgorithm) throws -> Data {
        guard let secAlgorithm = SecKeyRoles.signatureAlgorithm(algorithm, isRSA: SecKeyRoles.isRSA(self)) else {
            throw CryptoError.notValidPrivateKey
        }
        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(self, secAlgorithm, message as CFData, &error) else {
            throw SecKeyRoles.securityLayerError(error)
        }
        return signature as Data
    }
}
#endif
