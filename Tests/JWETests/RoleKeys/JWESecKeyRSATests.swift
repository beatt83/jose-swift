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
import JSONWebAlgorithms
import JSONWebEncryption
import JSONWebKey
import Security
import XCTest

final class JWESecKeyRSATests: XCTestCase {
    private let payload = Data("The quick brown fox".utf8)

    private func makeNonExportableKey(type: CFString, sizeInBits: Int) throws -> SecKey {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: type,
            kSecAttrKeySizeInBits as String: sizeInBits,
            kSecAttrIsExtractable as String: false
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw error!.takeRetainedValue()
        }
        if SecKeyCopyExternalRepresentation(key, nil) != nil {
            throw XCTSkip("A key created with kSecAttrIsExtractable set to false can still be exported here")
        }
        return key
    }

    func testANonExportableRSASecKeyDecryptsEveryRSAAlgorithm() throws {
        let key = try makeNonExportableKey(type: kSecAttrKeyTypeRSA, sizeInBits: 2048)
        let publicJWK = try XCTUnwrap(SecKeyCopyPublicKey(key)).jwk

        XCTAssertNil(try key.jwk.d)
        for keyManagementAlg in [KeyManagementAlgorithm.rsa1_5, .rsaOAEP, .rsaOAEP256] {
            let jwe = try JWE(
                payload: payload,
                keyManagementAlg: keyManagementAlg,
                encryptionAlgorithm: .a256GCM,
                recipientKey: publicJWK
            )

            XCTAssertEqual(
                try JWE.decrypt(compactString: jwe.compactSerialization, recipientKey: key),
                payload,
                keyManagementAlg.rawValue
            )
        }
    }
}
#endif
