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
    func testASecKeyReadsItsParameterFromItsAttributes() throws {
        let ecKey = try XCTUnwrap(SecKeyCreateRandomKey([
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits: 384,
        ] as CFDictionary, nil))
        let rsaKey = try XCTUnwrap(SecKeyCreateRandomKey([
            kSecAttrKeyType: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits: 2048,
        ] as CFDictionary, nil))

        XCTAssertEqual(ecKey.parameter, .ellipticCurve(.p384))
        XCTAssertEqual(try ecKey.publicKey.parameter, .ellipticCurve(.p384))
        XCTAssertEqual(rsaKey.parameter, .rsa(modulusLength: 256))
        XCTAssertEqual(try rsaKey.publicKey.parameter, .rsa(modulusLength: 256))
    }
    #endif
}
