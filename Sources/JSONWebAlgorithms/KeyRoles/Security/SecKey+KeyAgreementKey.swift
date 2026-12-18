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
import JSONWebKey
import Security

/// A private elliptic curve `SecKey` computes ECDH shared secrets through the Security framework.
extension SecKey: KeyAgreementKey {
    /// Whether the key is a private elliptic curve key that can compute ECDH shared secrets. A key created with
    /// `kSecAttrCanDerive` set to false computes them in software if it can be exported, and can't otherwise.
    public func supports(_ algorithm: KeyAgreementAlgorithm) -> Bool {
        guard algorithm == .ecdh, SecKeyRoles.isPrivate(self), !SecKeyRoles.isRSA(self) else { return false }
        guard SecKeyRoles.canDerive(self) else { return !SecKeyRoles.cannotBeExported(self) }
        return SecKeyIsAlgorithmSupported(self, .keyExchange, .ecdhKeyExchangeStandard)
    }

    /// Computes the shared secret with `SecKeyCopyKeyExchangeResult`, or in software from the exported key when the key
    /// was created with `kSecAttrCanDerive` set to false.
    public func sharedSecret(with publicKey: PublicKeyMaterial, using algorithm: KeyAgreementAlgorithm) throws -> Data {
        guard algorithm == .ecdh, case let .ellipticCurve(_, x, y) = publicKey else {
            throw CryptoError.notValidPublicKey
        }
        guard SecKeyRoles.canDerive(self) else {
            guard let keyAgreement = try jwk.keyAgreement else { throw CryptoError.notValidPrivateKey }
            return try keyAgreement.sharedSecretFromKeyAgreement(publicKeyShare: JWK(publicKeyMaterial: publicKey))
        }
        let peerKey = try SecKeyRoles.ellipticCurvePublicKey(x: x, y: y)
        var error: Unmanaged<CFError>?
        guard
            let secret = SecKeyCopyKeyExchangeResult(self, .ecdhKeyExchangeStandard, peerKey, [:] as CFDictionary, &error)
        else {
            throw SecKeyRoles.securityLayerError(error)
        }
        return secret as Data
    }
}
#endif
