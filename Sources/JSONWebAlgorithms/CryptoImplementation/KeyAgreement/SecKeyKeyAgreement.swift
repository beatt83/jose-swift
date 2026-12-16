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
import Foundation
import JSONWebKey
import Security

/// Key agreement with a private elliptic curve `SecKey`, such as a Secure Enclave key whose
/// private scalar cannot be exported.
package struct SecKeyKeyAgreement: SharedKeyAgreement {
    private static let uncompressedPointPrefix: UInt8 = 0x04

    let privateKey: SecKey

    /// A `JWK` that holds `privateKey` for decryption, with its curve and without `d`, `x` or `y`.
    /// Returns nil when `privateKey` is not a private key on P-256, P-384 or P-521.
    package static func operationJWK(for privateKey: SecKey) -> JWK? {
        guard
            let attributes = SecKeyCopyAttributes(privateKey) as? [String: Any],
            attributes[kSecAttrKeyType as String] as? String == kSecAttrKeyTypeECSECPrimeRandom as String,
            attributes[kSecAttrKeyClass as String] as? String == kSecAttrKeyClassPrivate as String,
            let curve = curve(sizeInBits: attributes[kSecAttrKeySizeInBits as String] as? Int)
        else {
            return nil
        }
        return JWK(keyType: .ellipticCurve, curve: curve)
            .holding(nativeKey: SecKeyKeyAgreement(privateKey: privateKey))
    }

    private static func curve(sizeInBits: Int?) -> JWK.CryptographicCurve? {
        switch sizeInBits {
        case 256: return .p256
        case 384: return .p384
        case 521: return .p521
        default: return nil
        }
    }

    package func sharedSecretFromKeyAgreement(publicKeyShare: JWK) throws -> Data {
        guard let x = publicKeyShare.x, let y = publicKeyShare.y else {
            throw CryptoError.notValidPublicKey
        }
        let publicKeyAttributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic
        ]
        var error: Unmanaged<CFError>?
        guard
            let publicKey = SecKeyCreateWithData(
                (Data([Self.uncompressedPointPrefix]) + x + y) as CFData,
                publicKeyAttributes as CFDictionary,
                &error
            )
        else {
            throw Self.securityLayerError(error)
        }
        guard
            let secret = SecKeyCopyKeyExchangeResult(
                privateKey,
                .ecdhKeyExchangeStandard,
                publicKey,
                [:] as CFDictionary,
                &error
            ) as Data?
        else {
            throw Self.securityLayerError(error)
        }
        return secret
    }

    private static func securityLayerError(_ error: Unmanaged<CFError>?) -> CryptoError {
        let cfError = error?.takeRetainedValue() as? NSError
        return .securityLayerError(internalStatus: cfError?.code, internalError: cfError)
    }
}
#endif
