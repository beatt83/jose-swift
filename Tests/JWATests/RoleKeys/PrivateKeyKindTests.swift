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

import _CryptoExtras
import Crypto
import CryptoKeys
import Foundation
import JSONWebAlgorithms
import JSONWebKey
#if canImport(Security)
import Security
#endif
import XCTest

final class PrivateKeyKindTests: XCTestCase {
    private func assertDescribesItsPublicKey(
        _ key: some CryptoKeys.PrivateKey & KeyRepresentable,
        _ parameter: KeyParameter,
        file: StaticString = #filePath,
        line: UInt = #line
    ) throws {
        XCTAssertEqual(key.parameter, parameter, file: file, line: line)
        XCTAssertEqual(try key.publicKey.parameter, parameter, file: file, line: line)
        XCTAssertEqual(try key.publicKey.material, try key.jwk.publicKeyMaterial, file: file, line: line)
        XCTAssertNil(try JWK(publicKey: key.publicKey).d, file: file, line: line)
    }

    func testEveryKeyAgreementKeyDescribesItsPublicKey() throws {
        try assertDescribesItsPublicKey(P256.KeyAgreement.PrivateKey(), .ellipticCurve(.p256))
        try assertDescribesItsPublicKey(P384.KeyAgreement.PrivateKey(), .ellipticCurve(.p384))
        try assertDescribesItsPublicKey(P521.KeyAgreement.PrivateKey(), .ellipticCurve(.p521))
        try assertDescribesItsPublicKey(Curve25519.KeyAgreement.PrivateKey(), .ellipticCurve(.x25519))
    }

    func testEveryKeyDecryptionKeyDescribesItsPublicKey() throws {
        try assertDescribesItsPublicKey(_RSA.Encryption.PrivateKey(keySize: .bits2048), .rsa(modulusLength: 256))
    }

    #if canImport(Security)
    func testASecKeyIsUsedAsAPrivateOrPublicKeyThatReadsItsParameterFromItsAttributes() throws {
        let ecKey = try XCTUnwrap(SecKeyCreateRandomKey([
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits: 384,
        ] as CFDictionary, nil))
        let rsaKey = try XCTUnwrap(SecKeyCreateRandomKey([
            kSecAttrKeyType: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits: 2048,
        ] as CFDictionary, nil))

        let ecPrivateKey = try XCTUnwrap(ecKey.roleKey as? any CryptoKeys.PrivateKey)
        let rsaPrivateKey = try XCTUnwrap(rsaKey.roleKey as? any CryptoKeys.PrivateKey)
        let ecPublicKey = try XCTUnwrap(XCTUnwrap(SecKeyCopyPublicKey(ecKey)).roleKey as? any CryptoKeys.PublicKey)

        XCTAssertEqual(ecPrivateKey.parameter, .ellipticCurve(.p384))
        XCTAssertEqual(try ecPrivateKey.publicKey.parameter, .ellipticCurve(.p384))
        XCTAssertEqual(try ecPrivateKey.publicKey.material, try ecKey.jwk.publicKeyMaterial)
        XCTAssertEqual(ecPublicKey.parameter, .ellipticCurve(.p384))
        XCTAssertEqual(try ecPublicKey.material, try ecKey.jwk.publicKeyMaterial)
        XCTAssertEqual(rsaPrivateKey.parameter, .rsa(modulusLength: 256))
        XCTAssertEqual(try rsaPrivateKey.publicKey.parameter, .rsa(modulusLength: 256))
    }

    func testASecKeyIsNeverAKeyRoleItself() throws {
        let key = try XCTUnwrap(SecKeyCreateRandomKey([
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits: 256,
        ] as CFDictionary, nil))
        let anyKey: Any = key

        XCTAssertFalse(anyKey is any CryptoKeys.Key)
        XCTAssertTrue(key.roleKey is any SigningKey)
        XCTAssertTrue(key.roleKey is any KeyAgreementKey)
        XCTAssertEqual(try key.roleKey.jwk, try key.jwk)
    }

    func testEachKindOfSecKeyGetsOnlyTheRolesItCanDo() throws {
        let ecKey = try XCTUnwrap(SecKeyCreateRandomKey([
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits: 256,
        ] as CFDictionary, nil))
        let rsaKey = try XCTUnwrap(SecKeyCreateRandomKey([
            kSecAttrKeyType: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits: 2048,
        ] as CFDictionary, nil))
        let ecPublicKey = try XCTUnwrap(SecKeyCopyPublicKey(ecKey))
        let rsaPublicKey = try XCTUnwrap(SecKeyCopyPublicKey(rsaKey))

        XCTAssertTrue(ecKey.roleKey is any SigningKey)
        XCTAssertTrue(ecKey.roleKey is any KeyAgreementKey)
        XCTAssertFalse(ecKey.roleKey is any KeyDecryptionKey)

        XCTAssertTrue(rsaKey.roleKey is any SigningKey)
        XCTAssertTrue(rsaKey.roleKey is any KeyDecryptionKey)
        XCTAssertFalse(rsaKey.roleKey is any KeyAgreementKey)

        for publicKey in [ecPublicKey, rsaPublicKey] {
            XCTAssertTrue(publicKey.roleKey is any CryptoKeys.PublicKey)
            XCTAssertFalse(publicKey.roleKey is any CryptoKeys.PrivateKey)
            XCTAssertFalse(publicKey.roleKey is any VerificationKey)
            XCTAssertFalse(publicKey.roleKey is any KeyEncryptionKey)
        }
    }

    func testAPublicSecKeyIsRefusedToSignBeforeTheSecurityFrameworkIsAsked() throws {
        let key = try XCTUnwrap(SecKeyCreateRandomKey([
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits: 256,
        ] as CFDictionary, nil))
        let publicKey = try XCTUnwrap(SecKeyCopyPublicKey(key))

        XCTAssertFalse(publicKey.roleKey is any SigningKey)
        XCTAssertThrowsError(
            try XCTUnwrap(SigningAlgorithm.ES256.cryptoSigner).sign(data: Data("message".utf8), key: publicKey)
        ) { error in
            XCTAssertFalse("\(error)".contains("securityLayerError"), "\(error)")
        }
    }
    #endif
}
