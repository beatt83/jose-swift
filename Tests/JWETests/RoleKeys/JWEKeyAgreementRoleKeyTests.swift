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

import CryptoKeys
import Foundation
import JSONWebAlgorithms
import JSONWebEncryption
import JSONWebKey
import XCTest

final class JWEKeyAgreementRoleKeyTests: XCTestCase {
    private let payload = Data("The quick brown fox jumps over the lazy dog".utf8)

    private func decrypt(_ jwe: JWE, senderKey: KeyRepresentable? = nil, recipientKey: KeyRepresentable) throws -> Data {
        try JWE(compactString: jwe.compactSerialization).decrypt(senderKey: senderKey, recipientKey: recipientKey)
    }

    func testAKeyThatAgreesItselfDecryptsECDHESOnEveryCurve() throws {
        let curves: [(String, JWK)] = [
            ("P-256", .testingES256Pair), ("P-384", .testingES384Pair), ("P-521", .testingES521Pair),
            ("X25519", .testingCurve25519KPair),
        ]
        for (name, privateJWK) in curves {
            let key = RecordingAgreementKey(privateJWK: privateJWK)
            for keyManagementAlg in [KeyManagementAlgorithm.ecdhES, .ecdhESA128KW] {
                let jwe = try JWE(
                    payload: payload,
                    keyManagementAlg: keyManagementAlg,
                    encryptionAlgorithm: .a256GCM,
                    recipientKey: try key.publicJWK
                )

                XCTAssertEqual(try decrypt(jwe, recipientKey: key), payload, "\(name) \(keyManagementAlg.rawValue)")
            }
            XCTAssertEqual(key.agreementCalls, 2, name)
        }
    }

    func testAKeyThatAgreesItselfDecryptsECDH1PUAsTheRecipient() throws {
        let sender = JWK.testingES256Pair
        let recipient = RecordingAgreementKey(privateJWK: .testingES256Pair)
        let jwe = try JWE(
            payload: payload,
            keyManagementAlg: .ecdh1PU,
            encryptionAlgorithm: .a256GCM,
            senderKey: sender,
            recipientKey: try recipient.publicJWK
        )

        let decrypted = try decrypt(jwe, senderKey: try JWK(publicKeyMaterial: sender.publicKeyMaterial), recipientKey: recipient)

        XCTAssertEqual(decrypted, payload)
        XCTAssertEqual(recipient.agreementCalls, 2)
    }

    func testAKeyThatAgreesItselfEncryptsECDH1PUAsTheSender() throws {
        let sender = RecordingAgreementKey(privateJWK: .testingES256Pair)
        let recipient = JWK.testingES256Pair
        let jwe = try JWE(
            payload: payload,
            keyManagementAlg: .ecdh1PU,
            encryptionAlgorithm: .a256GCM,
            senderKey: sender,
            recipientKey: try JWK(publicKeyMaterial: recipient.publicKeyMaterial)
        )

        XCTAssertEqual(sender.agreementCalls, 1)
        XCTAssertEqual(try decrypt(jwe, senderKey: try sender.publicJWK, recipientKey: recipient), payload)
    }

    func testASharedSecretOfTheWrongLengthIsRejected() throws {
        let key = RecordingAgreementKey(privateJWK: .testingES384Pair, truncatesSecret: true)
        let jwe = try JWE(
            payload: payload,
            keyManagementAlg: .ecdhES,
            encryptionAlgorithm: .a256GCM,
            recipientKey: try key.publicJWK
        )

        XCTAssertThrowsError(try decrypt(jwe, recipientKey: key)) { error in
            guard case let .invalidKeyOutput(_, expected, found)? = error as? JSONWebAlgorithms.CryptoError else {
                return XCTFail("\(error)")
            }
            XCTAssertEqual(expected, 48)
            XCTAssertEqual(found, 47)
        }
    }

    func testAKeyOnAnotherCurveOrWithoutECDHIsRefusedWithoutBeingCalled() throws {
        let jwe = try JWE(
            payload: payload,
            keyManagementAlg: .ecdhES,
            encryptionAlgorithm: .a256GCM,
            recipientKey: try JWK(publicKeyMaterial: JWK.testingES256Pair.publicKeyMaterial)
        )
        let otherCurve = RecordingAgreementKey(privateJWK: .testingES384Pair)
        let noECDH = RecordingAgreementKey(privateJWK: .testingES256Pair, supportsECDH: false)

        XCTAssertThrowsError(try decrypt(jwe, recipientKey: otherCurve))
        XCTAssertThrowsError(try decrypt(jwe, recipientKey: noECDH))
        XCTAssertEqual(otherCurve.agreementCalls + noECDH.agreementCalls, 0)
    }
}
