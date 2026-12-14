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

import JSONWebAlgorithms
@testable import JSONWebEncryption
import JSONWebKey
import Tools
import XCTest

/// Tests for the pre-shared key mode of HPKE and for the application `info`, in the primitive and in JWE.
///
/// The draft has no examples for either, so these are round trips and refusals.
final class HPKEParametersTests: XCTestCase {

    private typealias Header = DefaultJWEHeaderImpl

    private let payload = Data("Nine for Mortal Men doomed to die".utf8)
    private let presharedKey = Data((0..<32).map { UInt8($0) })
    private let otherPresharedKey = Data((0..<32).map { UInt8(255 - $0) })
    private let presharedKeyID = Data("our-psk".utf8)
    private let privateKey = JWK.testingES256Pair

    private var psk: HPKEParameters { HPKEParameters(presharedKey: presharedKey) }

    override func setUpWithError() throws {
        guard #available(iOS 17.0, macOS 14.0, watchOS 10.0, tvOS 17.0, macCatalyst 17.0, visionOS 1.0, *) else {
            throw XCTSkip("HPKE needs iOS 17, macOS 14, watchOS 10 or tvOS 17")
        }
    }

    private func assertThrows<T>(
        _ expression: @autoclosure () throws -> T,
        _ expected: JWE.JWEError,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertThrowsError(try expression(), file: file, line: line) {
            XCTAssertEqual(String(describing: $0), String(describing: expected), file: file, line: line)
        }
    }

    // MARK: - Primitive

    func testPrimitiveRoundTripWithAPresharedKey() throws {
        for algorithm in [KeyManagementAlgorithm.hpke0, .hpke3, .hpke1KE] {
            let key: JWK
            switch algorithm {
            case .hpke3: key = JWK.testingCurve25519KPair
            case .hpke1KE: key = JWK.testingES384Pair
            default: key = privateKey
            }
            let hpke = try HPKEEncryption(algorithm: algorithm)
            let sealed = try hpke.seal(payload, to: key.publicKey, presharedKey: presharedKey, presharedKeyID: presharedKeyID)

            XCTAssertEqual(
                try hpke.open(sealed.ciphertext, encapsulatedKey: sealed.encapsulatedKey, using: key, presharedKey: presharedKey, presharedKeyID: presharedKeyID),
                payload,
                algorithm.rawValue
            )
            XCTAssertThrowsError(
                try hpke.open(sealed.ciphertext, encapsulatedKey: sealed.encapsulatedKey, using: key, presharedKey: otherPresharedKey, presharedKeyID: presharedKeyID),
                algorithm.rawValue
            )
            XCTAssertThrowsError(
                try hpke.open(sealed.ciphertext, encapsulatedKey: sealed.encapsulatedKey, using: key, presharedKey: presharedKey, presharedKeyID: Data("other".utf8)),
                algorithm.rawValue
            )
            // Base mode does not open what the pre-shared key mode sealed.
            XCTAssertThrowsError(
                try hpke.open(sealed.ciphertext, encapsulatedKey: sealed.encapsulatedKey, using: key),
                algorithm.rawValue
            )
        }
    }

    func testPrimitiveRefusesIncompleteOrShortPresharedKeys() throws {
        let hpke = try HPKEEncryption(algorithm: .hpke0)
        let inputs: [(Data?, Data?)] = [
            (presharedKey, nil),
            (nil, presharedKeyID),
            (presharedKey, Data()),
            (Data(count: 31), presharedKeyID),
            (Data(), presharedKeyID)
        ]
        for (key, id) in inputs {
            XCTAssertThrowsError(try hpke.seal(payload, to: privateKey.publicKey, presharedKey: key, presharedKeyID: id)) {
                guard case CryptoError.invalidPresharedKey = $0 else { return XCTFail("Unexpected error: \($0)") }
            }
            XCTAssertThrowsError(
                try hpke.open(Data(count: 32), encapsulatedKey: Data(count: 65), using: privateKey, presharedKey: key, presharedKeyID: id)
            ) {
                guard case CryptoError.invalidPresharedKey = $0 else { return XCTFail("Unexpected error: \($0)") }
            }
        }
    }

    // MARK: - Pre-shared key with Key Encryption

    func testKeyEncryptionWithAPresharedKey() throws {
        let jwe = try JWE(
            payload: payload,
            protectedHeader: Header(keyManagementAlgorithm: .hpke0KE, encodingAlgorithm: .a256GCM, presharedKeyID: presharedKeyID),
            recipientKey: privateKey.publicKey,
            hpkeParameters: psk
        )

        let header = try XCTUnwrap(JSONSerialization.jsonObject(with: jwe.protectedHeaderData) as? [String: Any])
        XCTAssertEqual(Set(header.keys), ["alg", "enc", "ek", "psk_id"])
        XCTAssertEqual(header["psk_id"] as? String, Base64URL.encode(presharedKeyID))

        let parsed = try JWE(compactString: jwe.compactSerialization)
        XCTAssertEqual(try parsed.decrypt(recipientKey: privateKey, hpkeParameters: psk), payload)
        XCTAssertEqual(
            try JWE.decrypt(compactString: jwe.compactSerialization, recipientKey: privateKey, hpkeParameters: psk),
            payload
        )

        assertThrows(try parsed.decrypt(recipientKey: privateKey), .missingPresharedKey)
        XCTAssertThrowsError(
            try parsed.decrypt(recipientKey: privateKey, hpkeParameters: HPKEParameters(presharedKey: otherPresharedKey))
        )
    }

    func testKeyEncryptionNeedsBothThePresharedKeyAndItsID() throws {
        let recipient = privateKey.publicKey

        assertThrows(
            try JWE(payload: payload, keyManagementAlg: .hpke0KE, encryptionAlgorithm: .a128GCM, recipientKey: recipient, hpkeParameters: psk),
            .missingPresharedKeyID
        )
        assertThrows(
            try JWE(
                payload: payload,
                protectedHeader: Header(keyManagementAlgorithm: .hpke0KE, encodingAlgorithm: .a128GCM, presharedKeyID: presharedKeyID),
                recipientKey: recipient
            ),
            .missingPresharedKey
        )
        XCTAssertThrowsError(
            try JWE(
                payload: payload,
                protectedHeader: Header(keyManagementAlgorithm: .hpke0KE, encodingAlgorithm: .a128GCM, presharedKeyID: presharedKeyID),
                recipientKey: recipient,
                hpkeParameters: HPKEParameters(presharedKey: Data(count: 16))
            )
        ) {
            guard case CryptoError.invalidPresharedKey = $0 else { return XCTFail("Unexpected error: \($0)") }
        }
    }

    // A recipient that expects a pre-shared key must not accept a JWE made without one.
    func testJWEWithoutAPresharedKeyIsRefusedWhenOneIsExpected() throws {
        let keyEncryption = try JWE(payload: payload, keyManagementAlg: .hpke0KE, encryptionAlgorithm: .a128GCM, recipientKey: privateKey.publicKey)
        assertThrows(try keyEncryption.decrypt(recipientKey: privateKey, hpkeParameters: psk), .missingPresharedKeyID)
        XCTAssertEqual(try keyEncryption.decrypt(recipientKey: privateKey), payload)

        let integrated = try JWE(payload: payload, keyManagementAlg: .hpke0, recipientKey: privateKey.publicKey)
        assertThrows(try integrated.decrypt(recipientKey: privateKey, hpkeParameters: psk), .missingPresharedKeyID)
        XCTAssertEqual(try integrated.decrypt(recipientKey: privateKey), payload)
    }

    func testSeveralRecipientsShareThePresharedKey() throws {
        var p256 = privateKey
        p256.keyID = "p256"
        var x25519 = JWK.testingCurve25519KPair
        x25519.keyID = "x25519"
        var ecdh = JWK.testingES384Pair
        ecdh.keyID = "ecdh"

        let json = try JWE.jsonSerialization(
            payload: payload,
            protectedHeader: Header(encodingAlgorithm: .a256GCM, presharedKeyID: presharedKeyID),
            recipients: [
                (Header(keyManagementAlgorithm: .hpke0KE, keyID: "p256"), p256.publicKey),
                (Header(keyManagementAlgorithm: .hpke3KE, keyID: "x25519"), x25519.publicKey),
                (Header(keyManagementAlgorithm: .ecdhESA256KW, keyID: "ecdh"), ecdh.publicKey)
            ],
            hpkeParameters: psk
        )
        let data = try JSONEncoder.jose.encode(json)

        XCTAssertEqual(try JWE.decrypt(jweJson: data, recipientKey: p256, hpkeParameters: psk), payload)
        XCTAssertEqual(try JWE.decrypt(jweJson: data, recipientKey: x25519, hpkeParameters: psk), payload)
        XCTAssertEqual(try JWE.decrypt(jweJson: data, recipientKey: ecdh), payload)
        assertThrows(try JWE.decrypt(jweJson: data, recipientKey: p256), .missingPresharedKey)
    }

    func testPresharedKeyIDInTheRecipientHeader() throws {
        var key = privateKey
        key.keyID = "p256"

        let json = try JWE.jsonSerialization(
            payload: payload,
            protectedHeader: Header(encodingAlgorithm: .a128GCM),
            recipients: [(Header(keyManagementAlgorithm: .hpke0KE, keyID: "p256", presharedKeyID: presharedKeyID), key.publicKey)],
            hpkeParameters: psk
        )

        XCTAssertNil(json.protected?.presharedKeyID)
        XCTAssertEqual(json.recipients[0].header?.presharedKeyID, presharedKeyID)
        XCTAssertEqual(try JWE.decrypt(jweJson: try JSONEncoder.jose.encode(json), recipientKey: key, hpkeParameters: psk), payload)
    }

    // MARK: - Pre-shared key with Integrated Encryption

    func testIntegratedEncryptionWithAPresharedKey() throws {
        let jwe = try JWE(
            payload: payload,
            protectedHeader: Header(keyManagementAlgorithm: .hpke0, presharedKeyID: presharedKeyID),
            recipientKey: privateKey.publicKey,
            hpkeParameters: psk
        )

        XCTAssertEqual(
            String(decoding: jwe.protectedHeaderData, as: UTF8.self),
            #"{"alg":"HPKE-0","psk_id":"\#(Base64URL.encode(presharedKeyID))"}"#
        )

        let parsed = try JWE(compactString: jwe.compactSerialization)
        XCTAssertEqual(try parsed.decrypt(recipientKey: privateKey, hpkeParameters: psk), payload)
        assertThrows(try parsed.decrypt(recipientKey: privateKey), .missingPresharedKey)
        XCTAssertThrowsError(
            try parsed.decrypt(recipientKey: privateKey, hpkeParameters: HPKEParameters(presharedKey: otherPresharedKey))
        )

        assertThrows(
            try JWE(payload: payload, keyManagementAlg: .hpke0, recipientKey: privateKey.publicKey, hpkeParameters: psk),
            .missingPresharedKeyID
        )
    }

    // The draft allows "psk_id" for Integrated Encryption only in the protected header.
    func testIntegratedEncryptionKeepsThePresharedKeyIDInTheProtectedHeader() throws {
        var key = privateKey
        key.keyID = "p256"

        let json = try JWE.jsonSerialization(
            payload: payload,
            protectedHeader: Header(keyManagementAlgorithm: .hpke0),
            recipients: [(Header(keyID: "p256", presharedKeyID: presharedKeyID), key.publicKey)],
            hpkeParameters: psk
        )
        XCTAssertEqual(json.protected?.presharedKeyID, presharedKeyID)
        XCTAssertNil(json.recipients[0].header?.presharedKeyID)
        XCTAssertEqual(try JWE.decrypt(jweJson: try JSONEncoder.jose.encode(json), recipientKey: key, hpkeParameters: psk), payload)

        let baseMode = try JWE(payload: payload, keyManagementAlg: .hpke0, recipientKey: key.publicKey)
        let parts = baseMode.compactSerialization.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        let unprotected = """
        {"protected":"\(parts[0])","unprotected":{"psk_id":"\(Base64URL.encode(presharedKeyID))"},\
        "encrypted_key":"\(parts[1])","ciphertext":"\(parts[3])"}
        """
        assertThrows(
            try JWE.decrypt(jweJson: Data(unprotected.utf8), recipientKey: key, hpkeParameters: psk),
            .headerParameterMustBeProtected(name: "psk_id", alg: .hpke0)
        )
    }

    // MARK: - Info

    func testRecipientExtraInfoIsAppendedToTheRecipientStructure() {
        XCTAssertEqual(
            HPKEInputs.keyEncryptionInfo(enc: .a128GCM, recipientExtraInfo: Data("invoice 42".utf8)),
            Data("JOSE-HPKE rcpt".utf8) + [0xFF] + Data("A128GCM".utf8) + [0xFF] + Data("invoice 42".utf8)
        )
    }

    func testInfoMustMatchForKeyEncryption() throws {
        let key = JWK.testingCurve25519KPair
        let info = HPKEParameters(info: Data("invoice 42".utf8))
        let jwe = try JWE(payload: payload, keyManagementAlg: .hpke3KE, encryptionAlgorithm: .a128GCM, recipientKey: key.publicKey, hpkeParameters: info)

        XCTAssertEqual(try jwe.decrypt(recipientKey: key, hpkeParameters: info), payload)
        XCTAssertThrowsError(try jwe.decrypt(recipientKey: key))
        XCTAssertThrowsError(try jwe.decrypt(recipientKey: key, hpkeParameters: HPKEParameters(info: Data("invoice 43".utf8))))
    }

    func testInfoMustMatchForIntegratedEncryption() throws {
        let info = HPKEParameters(info: Data("invoice 42".utf8))
        let jwe = try JWE(payload: payload, keyManagementAlg: .hpke7, recipientKey: privateKey.publicKey, hpkeParameters: info)

        XCTAssertEqual(String(decoding: jwe.protectedHeaderData, as: UTF8.self), #"{"alg":"HPKE-7"}"#)
        XCTAssertEqual(try jwe.decrypt(recipientKey: privateKey, hpkeParameters: info), payload)
        XCTAssertThrowsError(try jwe.decrypt(recipientKey: privateKey))
        XCTAssertThrowsError(try jwe.decrypt(recipientKey: privateKey, hpkeParameters: HPKEParameters(info: Data("invoice 43".utf8))))
    }

    func testPresharedKeyAndInfoTogether() throws {
        let parameters = HPKEParameters(presharedKey: presharedKey, info: Data("invoice 42".utf8))
        let jwe = try JWE(
            payload: payload,
            protectedHeader: Header(keyManagementAlgorithm: .hpke0, presharedKeyID: presharedKeyID),
            recipientKey: privateKey.publicKey,
            hpkeParameters: parameters
        )

        XCTAssertEqual(try jwe.decrypt(recipientKey: privateKey, hpkeParameters: parameters), payload)
        XCTAssertThrowsError(try jwe.decrypt(recipientKey: privateKey, hpkeParameters: psk))
    }

    // MARK: - Other algorithms

    func testOtherAlgorithmsIgnoreTheParameters() throws {
        let parameters = HPKEParameters(presharedKey: presharedKey, info: Data("unused".utf8))
        let jwe = try JWE(
            payload: payload,
            keyManagementAlg: .ecdhESA256KW,
            encryptionAlgorithm: .a256GCM,
            recipientKey: privateKey.publicKey,
            hpkeParameters: parameters
        )

        XCTAssertEqual(try jwe.decrypt(recipientKey: privateKey), payload)
        XCTAssertEqual(try jwe.decrypt(recipientKey: privateKey, hpkeParameters: parameters), payload)
    }
}
