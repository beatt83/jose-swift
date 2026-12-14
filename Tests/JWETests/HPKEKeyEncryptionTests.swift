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
import JSONWebAlgorithms
@testable import JSONWebEncryption
import JSONWebKey
import Tools
import XCTest

/// Tests for the HPKE Key Encryption algorithms in JWE, where HPKE encrypts the content encryption key.
final class HPKEKeyEncryptionTests: XCTestCase {

    private typealias Header = DefaultJWEHeaderImpl

    private let payload = Data("Three Rings for the Elven-kings under the sky".utf8)

    private let algorithms: [KeyManagementAlgorithm] = [.hpke0KE, .hpke1KE, .hpke2KE, .hpke3KE, .hpke7KE]

    private func key(for algorithm: KeyManagementAlgorithm, keyID: String? = nil) -> JWK {
        var key: JWK
        switch algorithm {
        case .hpke1KE: key = JWK.testingES384Pair
        case .hpke2KE: key = JWK.testingES521Pair
        case .hpke3KE: key = JWK.testingCurve25519KPair
        default: key = JWK.testingES256Pair
        }
        key.keyID = keyID
        return key
    }

    override func setUpWithError() throws {
        guard #available(iOS 17.0, macOS 14.0, watchOS 10.0, tvOS 17.0, macCatalyst 17.0, visionOS 1.0, *) else {
            throw XCTSkip("HPKE needs iOS 17, macOS 14, watchOS 10 or tvOS 17")
        }
    }

    // MARK: - Draft examples

    func testDecryptsTheCompactExamples() throws {
        for vector in HPKEDraftVector.keyEncryption {
            let plaintext = try JWE(compactString: vector.compact).decrypt(recipientKey: try vector.jwk)
            XCTAssertEqual(String(decoding: plaintext, as: UTF8.self), HPKEDraftVector.plaintext, vector.algorithm.rawValue)

            let withStaticMethod = try JWE.decrypt(compactString: vector.compact, recipientKey: try vector.jwk)
            XCTAssertEqual(withStaticMethod, plaintext, vector.algorithm.rawValue)
        }
    }

    func testDecryptsTheFlattenedExamplesWithAdditionalAuthenticatedData() throws {
        for vector in HPKEDraftVector.keyEncryption {
            let plaintext = try JWE.decrypt(jweJson: Data(vector.flattenedJSON.utf8), recipientKey: try vector.jwk)
            XCTAssertEqual(String(decoding: plaintext, as: UTF8.self), HPKEDraftVector.plaintext, vector.algorithm.rawValue)
        }
    }

    func testExampleIsRefusedWithAnotherKey() throws {
        let vector = HPKEDraftVector.hpke0KE
        var otherKey = JWK.testingES256Pair
        otherKey.keyID = try vector.jwk.keyID

        XCTAssertThrowsError(try JWE(compactString: vector.compact).decrypt(recipientKey: otherKey))
        XCTAssertThrowsError(try JWE.decrypt(jweJson: Data(vector.flattenedJSON.utf8), recipientKey: otherKey))
    }

    // MARK: - Compact serialization

    func testCompactRoundTripForEveryAlgorithm() throws {
        let encryptions: [ContentEncryptionAlgorithm] = [.a128GCM, .a256GCM, .a128CBCHS256, .a256CBCHS512, .c20P]
        for algorithm in algorithms {
            for enc in encryptions {
                let name = "\(algorithm.rawValue) \(enc.rawValue)"
                let privateKey = key(for: algorithm)

                let jwe = try JWE(
                    payload: payload,
                    keyManagementAlg: algorithm,
                    encryptionAlgorithm: enc,
                    recipientKey: privateKey.publicKey
                )

                XCTAssertEqual(jwe.protectedHeader.keyManagementAlgorithm, algorithm, name)
                XCTAssertEqual(jwe.protectedHeader.encodingAlgorithm, enc, name)
                XCTAssertNotNil(jwe.protectedHeader.encapsulatedKey, name)
                // The JWE Encrypted Key is the content key with the 16 byte tag of HPKE.
                XCTAssertEqual(jwe.encryptedKey?.count, enc.keySizeInBits / 8 + 16, name)

                let parsed = try JWE(compactString: jwe.compactSerialization)
                XCTAssertEqual(parsed.protectedHeader.encapsulatedKey, jwe.protectedHeader.encapsulatedKey, name)
                XCTAssertEqual(try parsed.decrypt(recipientKey: privateKey), payload, name)
            }
        }
    }

    func testEncapsulatedKeyIsInTheProtectedHeaderJSON() throws {
        let jwe = try JWE(
            payload: payload,
            keyManagementAlg: .hpke0KE,
            encryptionAlgorithm: .a128GCM,
            recipientKey: key(for: .hpke0KE).publicKey
        )

        let header = try XCTUnwrap(JSONSerialization.jsonObject(with: jwe.protectedHeaderData) as? [String: Any])
        XCTAssertEqual(Set(header.keys), ["alg", "enc", "ek"])
        let ek = try Base64URL.decode(try XCTUnwrap(header["ek"] as? String))
        XCTAssertEqual(ek.count, 65)
        XCTAssertEqual(ek, jwe.protectedHeader.encapsulatedKey)
    }

    func testEveryEncryptionUsesANewEncapsulatedKey() throws {
        let recipient = key(for: .hpke3KE).publicKey
        let first = try JWE(payload: payload, keyManagementAlg: .hpke3KE, encryptionAlgorithm: .a256GCM, recipientKey: recipient)
        let second = try JWE(payload: payload, keyManagementAlg: .hpke3KE, encryptionAlgorithm: .a256GCM, recipientKey: recipient)

        XCTAssertNotEqual(first.protectedHeader.encapsulatedKey, second.protectedHeader.encapsulatedKey)
        XCTAssertNotEqual(first.encryptedKey, second.encryptedKey)
    }

    func testCustomProtectedHeaderKeepsItsFields() throws {
        let privateKey = key(for: .hpke0KE)
        let jwe = try JWE(
            payload: payload,
            protectedHeader: Header(
                keyManagementAlgorithm: .hpke0KE,
                encodingAlgorithm: .a256GCM,
                compressionAlgorithm: .deflate,
                keyID: "recipient-1",
                type: "example"
            ),
            recipientKey: privateKey.publicKey
        )

        XCTAssertEqual(jwe.protectedHeader.keyID, "recipient-1")
        XCTAssertEqual(jwe.protectedHeader.type, "example")
        XCTAssertEqual(jwe.protectedHeader.compressionAlgorithm, .deflate)
        XCTAssertNotNil(jwe.protectedHeader.encapsulatedKey)
        XCTAssertEqual(try JWE(compactString: jwe.compactSerialization).decrypt(recipientKey: privateKey), payload)
    }

    func testCryptoKitKeysAreAccepted() throws {
        let p256 = P256.KeyAgreement.PrivateKey()
        let jwe = try JWE(payload: payload, keyManagementAlg: .hpke7KE, encryptionAlgorithm: .a256GCM, recipientKey: p256.publicKey)
        XCTAssertEqual(try JWE(compactString: jwe.compactSerialization).decrypt(recipientKey: p256), payload)

        let x25519 = Curve25519.KeyAgreement.PrivateKey()
        let jweX25519 = try JWE(payload: payload, keyManagementAlg: .hpke3KE, encryptionAlgorithm: .a128GCM, recipientKey: x25519.publicKey)
        XCTAssertEqual(try JWE(compactString: jweX25519.compactSerialization).decrypt(recipientKey: x25519), payload)
    }

    // MARK: - JSON serialization

    func testJSONRoundTripWithAdditionalAuthenticatedData() throws {
        let privateKey = key(for: .hpke0KE, keyID: "hpke")
        let aad = Data("not encrypted, but authenticated".utf8)

        let json = try JWE.jsonSerialization(
            payload: payload,
            protectedHeader: Header(encodingAlgorithm: .a256GCM),
            recipients: [(Header(keyManagementAlgorithm: .hpke0KE, keyID: "hpke"), privateKey.publicKey)],
            additionalAuthenticationData: aad
        )

        XCTAssertNil(json.protected?.encapsulatedKey)
        XCTAssertEqual(json.recipients.first?.header?.encapsulatedKey?.count, 65)

        let data = try JSONEncoder.jose.encode(json)
        XCTAssertEqual(try JWE.decrypt(jweJson: data, recipientKey: privateKey), payload)

        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        object["aad"] = Base64URL.encode(Data("something else".utf8))
        let changed = try JSONSerialization.data(withJSONObject: object)
        XCTAssertThrowsError(try JWE.decrypt(jweJson: changed, recipientKey: privateKey))
    }

    func testHPKERecipientNextToOtherAlgorithms() throws {
        let hpkeKey = key(for: .hpke0KE, keyID: "hpke-p256")
        let hpkeX25519Key = key(for: .hpke3KE, keyID: "hpke-x25519")
        var ecdhKey = JWK.testingES256Pair
        ecdhKey.keyID = "ecdh"
        var aesKey = JWK(keyType: .octetSequence, key: Data((0..<32).map { UInt8($0) }))
        aesKey.keyID = "aes"

        let json = try JWE.jsonSerialization(
            payload: payload,
            protectedHeader: Header(encodingAlgorithm: .a256GCM),
            recipients: [
                (Header(keyManagementAlgorithm: .hpke0KE, keyID: "hpke-p256"), hpkeKey.publicKey),
                (Header(keyManagementAlgorithm: .ecdhESA256KW, keyID: "ecdh"), ecdhKey.publicKey),
                (Header(keyManagementAlgorithm: .hpke3KE, keyID: "hpke-x25519"), hpkeX25519Key.publicKey),
                (Header(keyManagementAlgorithm: .a256KW, keyID: "aes"), aesKey)
            ]
        )

        XCTAssertEqual(json.recipients.count, 4)
        XCTAssertNil(json.protected?.encapsulatedKey)
        XCTAssertEqual(json.recipients[0].header?.encapsulatedKey?.count, 65)
        XCTAssertNil(json.recipients[1].header?.encapsulatedKey)
        XCTAssertEqual(json.recipients[2].header?.encapsulatedKey?.count, 32)
        XCTAssertNil(json.recipients[3].header?.encapsulatedKey)

        let data = try JSONEncoder.jose.encode(json)
        for recipientKey in [hpkeKey, ecdhKey, hpkeX25519Key, aesKey] {
            XCTAssertEqual(try JWE.decrypt(jweJson: data, recipientKey: recipientKey), payload, recipientKey.keyID ?? "")
        }
    }

    func testOtherAlgorithmFirstThenHPKE() throws {
        let hpkeKey = key(for: .hpke7KE, keyID: "hpke")
        var ecdhKey = JWK.testingCurve25519KPair
        ecdhKey.keyID = "ecdh"

        let json = try JWE.jsonSerialization(
            payload: payload,
            protectedHeader: Header(encodingAlgorithm: .a128CBCHS256),
            recipients: [
                (Header(keyManagementAlgorithm: .ecdhESA128KW, keyID: "ecdh"), ecdhKey.publicKey),
                (Header(keyManagementAlgorithm: .hpke7KE, keyID: "hpke"), hpkeKey.publicKey)
            ]
        )

        let data = try JSONEncoder.jose.encode(json)
        XCTAssertEqual(try JWE.decrypt(jweJson: data, recipientKey: hpkeKey), payload)
        XCTAssertEqual(try JWE.decrypt(jweJson: data, recipientKey: ecdhKey), payload)
    }

    func testTryAllRecipientsFindsTheHPKERecipient() throws {
        let hpkeKey = key(for: .hpke0KE)
        var ecdhKey = JWK.testingES384Pair
        ecdhKey.keyID = "ecdh"

        let json = try JWE.jsonSerialization(
            payload: payload,
            protectedHeader: Header(encodingAlgorithm: .a256GCM),
            recipients: [
                (Header(keyManagementAlgorithm: .ecdhESA256KW, keyID: "ecdh"), ecdhKey.publicKey),
                (Header(keyManagementAlgorithm: .hpke0KE), hpkeKey.publicKey)
            ]
        )

        let data = try JSONEncoder.jose.encode(json)
        XCTAssertEqual(try JWE.decrypt(jweJson: data, recipientKey: hpkeKey, tryAllRecipients: true), payload)
    }

    // MARK: - Refusals

    func testMissingEncapsulatedKeyIsRefused() throws {
        let privateKey = key(for: .hpke0KE)
        let jwe = try JWE(payload: payload, keyManagementAlg: .hpke0KE, encryptionAlgorithm: .a128GCM, recipientKey: privateKey.publicKey)

        let withoutEncapsulatedKey = try JWE(
            protectedHeader: Data(#"{"alg":"HPKE-0-KE","enc":"A128GCM"}"#.utf8),
            encryptedKey: try XCTUnwrap(jwe.encryptedKey),
            initializationVector: try XCTUnwrap(jwe.initializationVector),
            cipher: jwe.cipher,
            authenticationTag: try XCTUnwrap(jwe.authenticationTag)
        )

        XCTAssertThrowsError(try withoutEncapsulatedKey.decrypt(recipientKey: privateKey)) {
            guard case JWE.JWEError.missingEncapsulatedKey = $0 else { return XCTFail("Unexpected error: \($0)") }
        }
    }

    func testMissingContentEncryptionAlgorithmIsRefused() throws {
        let privateKey = key(for: .hpke0KE)

        XCTAssertThrowsError(
            try JWE(payload: payload, protectedHeader: Header(keyManagementAlgorithm: .hpke0KE), recipientKey: privateKey.publicKey)
        ) {
            guard case JWE.JWEError.missingContentEncryptionAlgorithm = $0 else { return XCTFail("Unexpected error: \($0)") }
        }

        let withoutEnc = try JWE(
            protectedHeader: Data(#"{"alg":"HPKE-0-KE","ek":"AAAA"}"#.utf8),
            encryptedKey: Data(count: 32),
            initializationVector: Data(count: 12),
            cipher: Data(count: 8),
            authenticationTag: Data(count: 16)
        )
        XCTAssertThrowsError(try withoutEnc.decrypt(recipientKey: privateKey)) {
            guard case JWE.JWEError.missingContentEncryptionAlgorithm = $0 else { return XCTFail("Unexpected error: \($0)") }
        }
    }

    // The content encryption algorithm is bound into the HPKE info, so the content key does not
    // open under another "enc" even when it has the same key size.
    func testContentKeyIsBoundToTheContentEncryptionAlgorithm() throws {
        let privateKey = key(for: .hpke0KE)
        let jwe = try JWE(payload: payload, keyManagementAlg: .hpke0KE, encryptionAlgorithm: .a256GCM, recipientKey: privateKey.publicKey)
        let hpke = try HPKEEncryption(algorithm: .hpke0KE)
        let encryptedKey = try XCTUnwrap(jwe.encryptedKey)
        let encapsulatedKey = try XCTUnwrap(jwe.protectedHeader.encapsulatedKey)

        XCTAssertEqual(
            try hpke.open(
                encryptedKey,
                encapsulatedKey: encapsulatedKey,
                using: privateKey,
                info: HPKERecipientInfo.keyEncryption(enc: .a256GCM)
            ).count,
            32
        )
        XCTAssertThrowsError(
            try hpke.open(
                encryptedKey,
                encapsulatedKey: encapsulatedKey,
                using: privateKey,
                info: HPKERecipientInfo.keyEncryption(enc: .c20P)
            )
        )
        XCTAssertEqual(
            HPKERecipientInfo.keyEncryption(enc: .a128GCM).map { String(format: "%02x", $0) }.joined(),
            "4a4f53452d48504b452072637074ff4131323847434dff"
        )
    }

    func testTamperedPartsAreRefused() throws {
        let privateKey = key(for: .hpke3KE)
        let jwe = try JWE(payload: payload, keyManagementAlg: .hpke3KE, encryptionAlgorithm: .a256GCM, recipientKey: privateKey.publicKey)
        var parts = jwe.compactSerialization.split(separator: ".", omittingEmptySubsequences: false).map(String.init)

        var encryptedKey = try Base64URL.decode(parts[1])
        encryptedKey[encryptedKey.startIndex] ^= 0x01
        let original = parts[1]
        parts[1] = Base64URL.encode(encryptedKey)
        XCTAssertThrowsError(try JWE(compactString: parts.joined(separator: ".")).decrypt(recipientKey: privateKey))
        parts[1] = original

        var header = try JSONDecoder().decode(Header.self, from: try Base64URL.decode(parts[0]))
        var encapsulatedKey = try XCTUnwrap(header.encapsulatedKey)
        encapsulatedKey[encapsulatedKey.startIndex] ^= 0x01
        header.encapsulatedKey = encapsulatedKey
        parts[0] = Base64URL.encode(try JSONEncoder.jose.encode(header))
        XCTAssertThrowsError(try JWE(compactString: parts.joined(separator: ".")).decrypt(recipientKey: privateKey))
    }

    func testWrongKeysAreRefused() throws {
        let privateKey = key(for: .hpke0KE)
        let jwe = try JWE(payload: payload, keyManagementAlg: .hpke0KE, encryptionAlgorithm: .a128GCM, recipientKey: privateKey.publicKey)

        XCTAssertThrowsError(try jwe.decrypt(recipientKey: P256.KeyAgreement.PrivateKey()))
        XCTAssertThrowsError(try jwe.decrypt(recipientKey: JWK.testingES384Pair)) {
            guard case JSONWebAlgorithms.CryptoError.notValidPrivateKey = $0 else { return XCTFail("Unexpected error: \($0)") }
        }
        XCTAssertThrowsError(try jwe.decrypt()) {
            guard case JWE.JWEError.missingRecipientKey = $0 else { return XCTFail("Unexpected error: \($0)") }
        }

        XCTAssertThrowsError(
            try JWE(payload: payload, keyManagementAlg: .hpke0KE, encryptionAlgorithm: .a128GCM, recipientKey: JWK.testingCurve25519KPair)
        ) {
            guard case JSONWebAlgorithms.CryptoError.notValidPublicKey = $0 else { return XCTFail("Unexpected error: \($0)") }
        }

        var keyForAnotherAlgorithm = privateKey
        keyForAnotherAlgorithm.algorithm = "ECDH-ES"
        XCTAssertThrowsError(
            try JWE(payload: payload, keyManagementAlg: .hpke0KE, encryptionAlgorithm: .a128GCM, recipientKey: keyForAnotherAlgorithm)
        ) {
            guard case JSONWebAlgorithms.CryptoError.keyAlgorithmMismatch(expected: "HPKE-0-KE", found: "ECDH-ES") = $0 else {
                return XCTFail("Unexpected error: \($0)")
            }
        }
    }

    func testDefaultModulesBothProvideHPKE() throws {
        for module in [JWEEncryptionModule.default, .defaultWithMasterEphemeralKey] {
            XCTAssertTrue(module.registeredEncryptions.contains { $0.family == .hpke })
            XCTAssertNoThrow(try module.encryptor(alg: .hpke0KE))
            XCTAssertNoThrow(try module.decryptor(alg: .hpke3KE))
        }
    }
}
