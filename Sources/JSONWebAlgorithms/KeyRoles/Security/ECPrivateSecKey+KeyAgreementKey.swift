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

extension ECPrivateSecKey: KeyAgreementKey {
    func supports(_ algorithm: KeyAgreementAlgorithm) -> Bool {
        guard algorithm == .ecdh else { return false }
        return SecKeyIsAlgorithmSupported(secKey, .keyExchange, .ecdhKeyExchangeStandard)
    }

    func sharedSecret(with publicKey: PublicKeyMaterial, using algorithm: KeyAgreementAlgorithm) throws -> Data {
        guard algorithm == .ecdh, case let .ellipticCurve(_, x, y) = publicKey else {
            throw CryptoError.notValidPublicKey
        }
        let peerKey = try SecKeyRoles.ellipticCurvePublicKey(x: x, y: y)
        var error: Unmanaged<CFError>?
        guard
            let secret = SecKeyCopyKeyExchangeResult(secKey, .ecdhKeyExchangeStandard, peerKey, [:] as CFDictionary, &error)
        else {
            throw SecKeyRoles.securityLayerError(error)
        }
        return secret as Data
    }
}
#endif
