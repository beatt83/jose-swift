/*
 * Copyright 2024 Gonçalo Frade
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

import Crypto
import XCTest
@testable import JSONWebEncryption
import JSONWebAlgorithms
import JSONWebKey
import Tools

final class DirectTests: XCTestCase {
    func testDirectCycle() throws {
        let payload = try "Test".tryToData()
        
        let keyAlg = KeyManagementAlgorithm.direct
        let encAlg = ContentEncryptionAlgorithm.a256CBCHS512
        
        let header = DefaultJWEHeaderImpl(
            keyManagementAlgorithm: keyAlg,
            encodingAlgorithm: encAlg
        )
        
        let secretKey = try encAlg.encryptor.generateCEK()
        
        let jwe = try DirectJWEEncryptor().encrypt(
            payload: payload,
            protectedHeader: header,
            cek: secretKey
        )
        
        let decrypted = try DirectJWEDecryptor().decrypt(
            protectedHeader: jwe.protectedHeader!,
            cipher: jwe.cipherText,
            encryptedKey: jwe.encryptedKey,
            initializationVector: jwe.initializationVector,
            authenticationTag: jwe.authenticationTag,
            additionalAuthenticationData: jwe.additionalAuthenticationData,
            recipientKey: .init(keyType: .octetSequence, key: secretKey)
        )
        
        XCTAssertEqual(payload, decrypted)
    }

    private let key = Data(repeating: 0x2A, count: 32)
    private let payload = Data("Test".utf8)

    func testRecipientKeyAloneEncrypts() throws {
        let jwe = try JWE(
            payload: payload,
            keyManagementAlg: .direct,
            encryptionAlgorithm: .a256GCM,
            recipientKey: SymmetricKey(data: key)
        )

        XCTAssertEqual(try JWE.decrypt(compactString: jwe.compactSerialization, recipientKey: SymmetricKey(data: key)), payload)
    }

    func testCEKAloneEncrypts() throws {
        let jwe = try JWE(payload: payload, keyManagementAlg: .direct, encryptionAlgorithm: .a256GCM, cek: key)

        XCTAssertEqual(try JWE.decrypt(compactString: jwe.compactSerialization, recipientKey: JWK(keyType: .octetSequence, key: key)), payload)
    }

    func testEqualCEKAndRecipientKeyEncrypt() throws {
        let jwe = try JWE(
            payload: payload,
            keyManagementAlg: .direct,
            encryptionAlgorithm: .a256GCM,
            recipientKey: JWK(keyType: .octetSequence, key: key),
            cek: key
        )

        XCTAssertEqual(try JWE.decrypt(compactString: jwe.compactSerialization, recipientKey: SymmetricKey(data: key)), payload)
    }

    func testDifferentCEKAndRecipientKeyAreRefused() {
        XCTAssertThrowsError(try JWE(
            payload: payload,
            keyManagementAlg: .direct,
            encryptionAlgorithm: .a256GCM,
            recipientKey: JWK(keyType: .octetSequence, key: key),
            cek: Data(repeating: 0x2B, count: 32)
        )) {
            guard case JWE.JWEError.cekDoesNotMatchRecipientKey = $0 else { return XCTFail("\($0)") }
        }
    }

    func testNoKeyIsRefused() {
        XCTAssertThrowsError(try JWE(payload: payload, keyManagementAlg: .direct, encryptionAlgorithm: .a256GCM)) {
            guard case JWE.JWEError.missingCek = $0 else { return XCTFail("\($0)") }
        }
    }
}
