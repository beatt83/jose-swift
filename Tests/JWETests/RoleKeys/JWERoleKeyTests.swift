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
import CryptoKeys
import Foundation
import JSONWebAlgorithms
import JSONWebEncryption
import JSONWebKey
import Tools
import XCTest

final class JWERoleKeyTests: XCTestCase {
    private let payload = Data("The quick brown fox jumps over the lazy dog".utf8)

    private static let rsaJWK: JWK = {
        try! JWK(pem: _RSA.Encryption.PrivateKey(keySize: .bits2048).pemRepresentation)
    }()

    private func rsaKey() throws -> RecordingKeyWrappingKey {
        RecordingKeyWrappingKey(
            privateJWK: Self.rsaJWK,
            keyEncryptionAlgorithm: .rsaOAEPSHA256,
            softwareAlgorithm: .rsaOAEP256
        )
    }

    private func aesKey(
        bits: Int,
        _ keyEncryptionAlgorithm: KeyEncryptionAlgorithm,
        _ softwareAlgorithm: KeyManagementAlgorithm
    ) -> RecordingKeyWrappingKey {
        RecordingKeyWrappingKey(
            privateJWK: JWK.generateKek(sizeInBits: bits),
            keyEncryptionAlgorithm: keyEncryptionAlgorithm,
            softwareAlgorithm: softwareAlgorithm
        )
    }

    func testAKeyThatUnwrapsItselfDecryptsRSAOAEP256() throws {
        let key = try rsaKey()
        let jwe = try JWE(
            payload: payload,
            keyManagementAlg: .rsaOAEP256,
            encryptionAlgorithm: .a256GCM,
            recipientKey: try JWK(publicKeyMaterial: key.publicKeyMaterial)
        )

        let decrypted = try JWE(compactString: jwe.compactSerialization).decrypt(recipientKey: key)

        XCTAssertEqual(decrypted, payload)
        XCTAssertEqual(key.unwrapCalls, 1)
    }

    func testAKeyThatWrapsItselfEncryptsRSAOAEP256() throws {
        let key = try rsaKey()

        let jwe = try JWE(payload: payload, keyManagementAlg: .rsaOAEP256, encryptionAlgorithm: .a256GCM, recipientKey: key)

        XCTAssertEqual(key.wrapCalls, 1)
        XCTAssertEqual(try JWE(compactString: jwe.compactSerialization).decrypt(recipientKey: key.privateJWK), payload)
    }

    func testAKeyThatUnwrapsItselfDecryptsA256GCMKWAndGetsTheNonceAndTag() throws {
        let key = aesKey(bits: 256, .aes256GCM, .a256GCMKW)
        let jwe = try JWE(
            payload: payload,
            keyManagementAlg: .a256GCMKW,
            encryptionAlgorithm: .a256GCM,
            recipientKey: key.privateJWK
        )

        let decrypted = try JWE(compactString: jwe.compactSerialization).decrypt(recipientKey: key)

        XCTAssertEqual(decrypted, payload)
        XCTAssertEqual(key.unwrapCalls, 1)
        XCTAssertEqual(key.lastUnwrappedKey?.nonce, jwe.protectedHeader.initializationVector)
        XCTAssertEqual(key.lastUnwrappedKey?.tag, jwe.protectedHeader.authenticationTag)
        XCTAssertEqual(key.lastUnwrappedKey?.nonce?.count, 12)
        XCTAssertEqual(key.lastUnwrappedKey?.tag?.count, 16)
    }

    func testAKeyThatWrapsItselfEncryptsA256GCMKWWithItsNonceAndTagInTheHeader() throws {
        let key = aesKey(bits: 256, .aes256GCM, .a256GCMKW)

        let jwe = try JWE(payload: payload, keyManagementAlg: .a256GCMKW, encryptionAlgorithm: .a256GCM, recipientKey: key)

        XCTAssertEqual(key.wrapCalls, 1)
        XCTAssertEqual(jwe.protectedHeader.initializationVector?.count, 12)
        XCTAssertEqual(jwe.protectedHeader.authenticationTag?.count, 16)
        XCTAssertEqual(try JWE(compactString: jwe.compactSerialization).decrypt(recipientKey: key.privateJWK), payload)
    }

    func testAKeyThatWrapsItselfEncryptsA128KW() throws {
        let key = aesKey(bits: 128, .aes128KeyWrap, .a128KW)

        let jwe = try JWE(payload: payload, keyManagementAlg: .a128KW, encryptionAlgorithm: .a128GCM, recipientKey: key)

        XCTAssertEqual(key.wrapCalls, 1)
        XCTAssertEqual(try JWE(compactString: jwe.compactSerialization).decrypt(recipientKey: key.privateJWK), payload)
        XCTAssertEqual(try JWE(compactString: jwe.compactSerialization).decrypt(recipientKey: key), payload)
        XCTAssertEqual(key.unwrapCalls, 1)
    }

    func testAKeyIsRefusedForAnAlgorithmItDoesNotSupportWithoutBeingCalled() throws {
        let key = aesKey(bits: 128, .aes256GCM, .a256GCMKW)
        let jwe = try JWE(
            payload: payload,
            keyManagementAlg: .a128KW,
            encryptionAlgorithm: .a128GCM,
            recipientKey: key.privateJWK
        )

        XCTAssertThrowsError(try JWE(compactString: jwe.compactSerialization).decrypt(recipientKey: key))
        XCTAssertThrowsError(
            try JWE(payload: payload, keyManagementAlg: .a128KW, encryptionAlgorithm: .a128GCM, recipientKey: key)
        )
        XCTAssertEqual(key.wrapCalls + key.unwrapCalls, 0)
    }

    func testAKeyThatWrapsItselfIsOneOfSeveralRecipients() throws {
        let key = try rsaKey()
        let other = try JWK(pem: _RSA.Encryption.PrivateKey(keySize: .bits2048).pemRepresentation)

        let json = try JSONEncoder.jose.encode(try JWE.jsonSerialization(
            payload: payload,
            protectedHeader: DefaultJWEHeaderImpl(keyManagementAlgorithm: .rsaOAEP256, encodingAlgorithm: .a256GCM),
            recipientKeys: [key, other]
        ))

        XCTAssertEqual(key.wrapCalls, 1)
        XCTAssertEqual(try JWE.decrypt(jweJson: json, recipientKey: key, tryAllRecipients: true), payload)
        XCTAssertEqual(try JWE.decrypt(jweJson: json, recipientKey: other, tryAllRecipients: true), payload)
        XCTAssertGreaterThan(key.unwrapCalls, 0)
    }
}
