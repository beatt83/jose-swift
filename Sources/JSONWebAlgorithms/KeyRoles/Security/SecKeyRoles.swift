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

enum SecKeyRoles {
    static func isPrivate(_ key: SecKey) -> Bool {
        attribute(kSecAttrKeyClass, of: key) == kSecAttrKeyClassPrivate as String
    }

    static func isRSA(_ key: SecKey) -> Bool {
        attribute(kSecAttrKeyType, of: key) == kSecAttrKeyTypeRSA as String
    }

    static func parameter(of key: SecKey) -> KeyParameter? {
        let attributes = SecKeyCopyAttributes(key) as? [String: Any]
        guard let bits = (attributes?[kSecAttrKeySizeInBits as String] as? NSNumber)?.intValue else { return nil }
        if isRSA(key) {
            return .rsa(modulusLength: (bits + 7) / 8)
        }
        switch bits {
        case 256: return .ellipticCurve(.p256)
        case 384: return .ellipticCurve(.p384)
        case 521: return .ellipticCurve(.p521)
        default: return nil
        }
    }

    static func canDerive(_ key: SecKey) -> Bool {
        let attributes = SecKeyCopyAttributes(key) as? [String: Any]
        return (attributes?[kSecAttrCanDerive as String] as? Bool) ?? true
    }

    static func cannotBeExported(_ key: SecKey) -> Bool {
        isPrivate(key) && SecKeyCopyExternalRepresentation(key, nil) == nil
    }

    static func signatureAlgorithm(_ algorithm: SignatureAlgorithm, isRSA: Bool) -> SecKeyAlgorithm? {
        switch (algorithm, isRSA) {
        case (.ecdsaSHA256, false): return .ecdsaSignatureMessageX962SHA256
        case (.ecdsaSHA384, false): return .ecdsaSignatureMessageX962SHA384
        case (.ecdsaSHA512, false): return .ecdsaSignatureMessageX962SHA512
        case (.rsaPKCS1SHA256, true): return .rsaSignatureMessagePKCS1v15SHA256
        case (.rsaPKCS1SHA384, true): return .rsaSignatureMessagePKCS1v15SHA384
        case (.rsaPKCS1SHA512, true): return .rsaSignatureMessagePKCS1v15SHA512
        case (.rsaPSSSHA256, true): return .rsaSignatureMessagePSSSHA256
        case (.rsaPSSSHA384, true): return .rsaSignatureMessagePSSSHA384
        case (.rsaPSSSHA512, true): return .rsaSignatureMessagePSSSHA512
        default: return nil
        }
    }

    static func encryptionAlgorithm(_ algorithm: KeyEncryptionAlgorithm) -> SecKeyAlgorithm? {
        switch algorithm {
        case .rsaPKCS1: return .rsaEncryptionPKCS1
        case .rsaOAEPSHA1: return .rsaEncryptionOAEPSHA1
        case .rsaOAEPSHA256: return .rsaEncryptionOAEPSHA256
        default: return nil
        }
    }

    static func ellipticCurvePublicKey(x: Data, y: Data) throws -> SecKey {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateWithData((Data([0x04]) + x + y) as CFData, attributes as CFDictionary, &error) else {
            throw securityLayerError(error)
        }
        return key
    }

    static func securityLayerError(_ error: Unmanaged<CFError>?) -> CryptoError {
        let nsError = error?.takeRetainedValue() as? NSError
        return .securityLayerError(internalStatus: nsError?.code, internalError: nsError)
    }

    private static func attribute(_ name: CFString, of key: SecKey) -> String? {
        let attributes = SecKeyCopyAttributes(key) as? [String: Any]
        return attributes?[name as String] as? String
    }
}
#endif
