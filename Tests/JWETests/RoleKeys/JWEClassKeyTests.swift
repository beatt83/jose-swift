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

import Foundation
import JSONWebAlgorithms
import JSONWebEncryption
import JSONWebKey
import Tools
import XCTest

final class JWEClassKeyTests: XCTestCase {
    private let payload = Data("The quick brown fox jumps over the lazy dog".utf8)

    func testAKeyWrittenAsAClassIsNotMistakenForASecKey() throws {
        let jwk = JWK.generateKek(sizeInBits: 128)
        let key = ClassBackedKey(jwk)

        let json = try JSONEncoder.jose.encode(try JWE.jsonSerialization(
            payload: payload,
            protectedHeader: DefaultJWEHeaderImpl(keyManagementAlgorithm: .a128KW, encodingAlgorithm: .a128GCM),
            recipientKeys: [key]
        ))
        let jwe = try JWE(payload: payload, keyManagementAlg: .a128KW, encryptionAlgorithm: .a128GCM, recipientKey: key)

        XCTAssertEqual(try JWE.decrypt(jweJson: json, recipientKey: key, tryAllRecipients: true), payload)
        XCTAssertEqual(try JWE(compactString: jwe.compactSerialization).decrypt(recipientKey: key), payload)
    }
}
