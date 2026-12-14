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

/// Tests for the HPKE Integrated Encryption algorithms in JWE, where HPKE encrypts the payload itself
/// and the JWE has no "enc", initialization vector or authentication tag.
final class HPKEIntegratedEncryptionTests: XCTestCase {

    private typealias Header = DefaultJWEHeaderImpl
    private typealias JSON = JWEJson<Header, Header, Header>

    private let payload = Data("Seven for the Dwarf-lords in their halls of stone".utf8)

    private let algorithms: [(KeyManagementAlgorithm, encapsulatedKeySize: Int)] = [
        (.hpke0, 65), (.hpke1, 97), (.hpke2, 133), (.hpke3, 32), (.hpke4, 32), (.hpke7, 65)
    ]

    private func key(for algorithm: KeyManagementAlgorithm, keyID: String? = nil) -> JWK {
        var key: JWK
        switch algorithm {
        case .hpke1: key = JWK.testingES384Pair
        case .hpke2: key = JWK.testingES521Pair
        case .hpke3, .hpke4: key = JWK.testingCurve25519KPair
        default: key = JWK.testingES256Pair
        }
        key.keyID = keyID
        return key
    }

    private func parts(of jwe: JWE) -> [String] {
        jwe.compactSerialization.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
    }

    override func setUpWithError() throws {
        guard #available(iOS 17.0, macOS 14.0, watchOS 10.0, tvOS 17.0, macCatalyst 17.0, visionOS 1.0, *) else {
            throw XCTSkip("HPKE needs iOS 17, macOS 14, watchOS 10 or tvOS 17")
        }
    }

    // MARK: - Draft examples

    func testDecryptsTheCompactExamples() throws {
        for vector in HPKEDraftVector.integrated {
            let plaintext = try JWE(compactString: vector.compact).decrypt(recipientKey: try vector.jwk)
            XCTAssertEqual(String(decoding: plaintext, as: UTF8.self), HPKEDraftVector.plaintext, vector.algorithm.rawValue)

            let withStaticMethod = try JWE.decrypt(compactString: vector.compact, recipientKey: try vector.jwk)
            XCTAssertEqual(withStaticMethod, plaintext, vector.algorithm.rawValue)
        }
    }

    func testDecryptsTheFlattenedExamplesWithAdditionalAuthenticatedData() throws {
        for vector in HPKEDraftVector.integrated {
            let plaintext = try JWE.decrypt(jweJson: Data(vector.flattenedJSON.utf8), recipientKey: try vector.jwk)
            XCTAssertEqual(String(decoding: plaintext, as: UTF8.self), HPKEDraftVector.plaintext, vector.algorithm.rawValue)
        }
    }

    func testExampleIsRefusedWithAnotherKey() throws {
        let vector = HPKEDraftVector.hpke0
        var otherKey = JWK.testingES256Pair
        otherKey.keyID = try vector.jwk.keyID

        XCTAssertThrowsError(try JWE(compactString: vector.compact).decrypt(recipientKey: otherKey))
        XCTAssertThrowsError(try JWE.decrypt(jweJson: Data(vector.flattenedJSON.utf8), recipientKey: otherKey))
    }

    // MARK: - Compact serialization

    func testCompactRoundTripForEveryAlgorithm() throws {
        for (algorithm, encapsulatedKeySize) in algorithms {
            let name = algorithm.rawValue
            let privateKey = key(for: algorithm)

            let jwe = try JWE(payload: payload, keyManagementAlg: algorithm, recipientKey: privateKey.publicKey)

            XCTAssertEqual(jwe.protectedHeader.keyManagementAlgorithm, algorithm, name)
            XCTAssertNil(jwe.protectedHeader.encodingAlgorithm, name)
            XCTAssertNil(jwe.protectedHeader.encapsulatedKey, name)
            XCTAssertEqual(String(decoding: jwe.protectedHeaderData, as: UTF8.self), #"{"alg":"\#(name)"}"#)
            // The JWE Encrypted Key is the encapsulated secret and the ciphertext carries the HPKE tag.
            XCTAssertEqual(jwe.encryptedKey?.count, encapsulatedKeySize, name)
            XCTAssertEqual(jwe.cipher.count, payload.count + 16, name)

            let compact = parts(of: jwe)
            XCTAssertEqual(compact.count, 5, name)
            XCTAssertEqual(compact[2], "", name)
            XCTAssertEqual(compact[4], "", name)

            XCTAssertEqual(try JWE(compactString: jwe.compactSerialization).decrypt(recipientKey: privateKey), payload, name)
        }
    }

    func testHeaderInitializerWithCompressionAndKeyID() throws {
        let privateKey = key(for: .hpke3)
        let longPayload = Data(String(repeating: "One Ring to rule them all. ", count: 40).utf8)

        let jwe = try JWE(
            payload: longPayload,
            protectedHeader: Header(keyManagementAlgorithm: .hpke3, compressionAlgorithm: .deflate, keyID: "recipient-1"),
            recipientKey: privateKey.publicKey
        )

        XCTAssertEqual(jwe.protectedHeader.keyID, "recipient-1")
        XCTAssertLessThan(jwe.cipher.count, longPayload.count)
        XCTAssertEqual(try JWE(compactString: jwe.compactSerialization).decrypt(recipientKey: privateKey), longPayload)

        let withConvenience = try JWE(
            payload: longPayload,
            keyManagementAlg: .hpke3,
            compressionAlgorithm: .deflate,
            recipientKey: privateKey.publicKey
        )
        XCTAssertEqual(withConvenience.protectedHeader.compressionAlgorithm, .deflate)
        XCTAssertEqual(try withConvenience.decrypt(recipientKey: privateKey), longPayload)
    }

    func testCryptoKitKeysAreAccepted() throws {
        let p384 = P384.KeyAgreement.PrivateKey()
        let jwe = try JWE(payload: payload, keyManagementAlg: .hpke1, recipientKey: p384.publicKey)
        XCTAssertEqual(try JWE(compactString: jwe.compactSerialization).decrypt(recipientKey: p384), payload)

        let x25519 = Curve25519.KeyAgreement.PrivateKey()
        let jweX25519 = try JWE(payload: payload, keyManagementAlg: .hpke4, recipientKey: x25519.publicKey)
        XCTAssertEqual(try JWE(compactString: jweX25519.compactSerialization).decrypt(recipientKey: x25519), payload)
    }

    func testEveryEncryptionIsDifferent() throws {
        let recipient = key(for: .hpke0).publicKey
        let first = try JWE(payload: payload, keyManagementAlg: .hpke0, recipientKey: recipient)
        let second = try JWE(payload: payload, keyManagementAlg: .hpke0, recipientKey: recipient)

        XCTAssertNotEqual(first.encryptedKey, second.encryptedKey)
        XCTAssertNotEqual(first.cipher, second.cipher)
    }

    // MARK: - JSON serialization

    func testJSONRoundTripWithAdditionalAuthenticatedData() throws {
        let privateKey = key(for: .hpke0, keyID: "hpke")
        let aad = Data("not encrypted, but authenticated".utf8)

        let json = try JWE.jsonSerialization(
            payload: payload,
            protectedHeader: Header(keyManagementAlgorithm: .hpke0),
            recipients: [(Header(keyID: "hpke"), privateKey.publicKey)],
            additionalAuthenticationData: aad
        )

        XCTAssertEqual(json.recipients.count, 1)
        XCTAssertEqual(json.recipients[0].encryptedKey?.count, 65)
        XCTAssertNil(json.initializationVector)
        XCTAssertNil(json.authenticationTag)

        let data = try JSONEncoder.jose.encode(json)
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertNil(object["iv"])
        XCTAssertNil(object["tag"])
        XCTAssertEqual(try JWE.decrypt(jweJson: data, recipientKey: privateKey), payload)

        object["aad"] = Base64URL.encode(Data("something else".utf8))
        XCTAssertThrowsError(try JWE.decrypt(jweJson: try JSONSerialization.data(withJSONObject: object), recipientKey: privateKey))
    }

    // The draft requires the algorithm in the protected header, so it is moved there.
    func testAlgorithmInTheRecipientHeaderIsMovedToTheProtectedHeader() throws {
        let privateKey = key(for: .hpke7, keyID: "hpke")

        let json = try JWE.jsonSerialization(
            payload: payload,
            recipients: [(Header(keyManagementAlgorithm: .hpke7, keyID: "hpke"), privateKey.publicKey)]
        )

        XCTAssertEqual(json.protected?.keyManagementAlgorithm, .hpke7)
        XCTAssertNil(json.recipients[0].header?.keyManagementAlgorithm)
        XCTAssertEqual(json.recipients[0].header?.keyID, "hpke")
        XCTAssertEqual(try JWE.decrypt(jweJson: try JSONEncoder.jose.encode(json), recipientKey: privateKey), payload)
    }

    func testMoreThanOneRecipientIsRefused() throws {
        let hpkeKey = key(for: .hpke0, keyID: "one")
        var other = JWK.testingES256Pair
        other.keyID = "two"

        XCTAssertThrowsError(
            try JWE.jsonSerialization(
                payload: payload,
                protectedHeader: Header(keyManagementAlgorithm: .hpke0),
                recipients: [(Header(keyID: "one"), hpkeKey.publicKey), (Header(keyID: "two"), other.publicKey)]
            )
        ) {
            guard case JWE.JWEError.algorithmSupportsOnlyOneRecipient(alg: .hpke0) = $0 else {
                return XCTFail("Unexpected error: \($0)")
            }
        }

        XCTAssertThrowsError(
            try JWE.jsonSerialization(
                payload: payload,
                protectedHeader: Header(encodingAlgorithm: .a256GCM),
                recipients: [
                    (Header(keyManagementAlgorithm: .ecdhESA256KW, keyID: "two"), other.publicKey),
                    (Header(keyManagementAlgorithm: .hpke0, keyID: "one"), hpkeKey.publicKey)
                ]
            )
        ) {
            guard case JWE.JWEError.algorithmSupportsOnlyOneRecipient(alg: .hpke0) = $0 else {
                return XCTFail("Unexpected error: \($0)")
            }
        }
    }

    func testJSONWithMoreThanOneRecipientIsRefusedOnDecryption() throws {
        let privateKey = key(for: .hpke0, keyID: "one")
        let jwe = try JWE(payload: payload, keyManagementAlg: .hpke0, recipientKey: privateKey.publicKey)
        let compact = parts(of: jwe)

        let json = """
        {"protected":"\(compact[0])","ciphertext":"\(compact[3])","recipients":[\
        {"header":{"kid":"one"},"encrypted_key":"\(compact[1])"},\
        {"header":{"kid":"two"},"encrypted_key":"\(compact[1])"}]}
        """
        XCTAssertThrowsError(try JWE.decrypt(jweJson: Data(json.utf8), recipientKey: privateKey)) {
            guard case JWE.JWEError.algorithmSupportsOnlyOneRecipient(alg: .hpke0) = $0 else {
                return XCTFail("Unexpected error: \($0)")
            }
        }

        let single = """
        {"protected":"\(compact[0])","ciphertext":"\(compact[3])","recipients":[\
        {"header":{"kid":"one"},"encrypted_key":"\(compact[1])"}]}
        """
        XCTAssertEqual(try JWE.decrypt(jweJson: Data(single.utf8), recipientKey: privateKey), payload)
    }

    // MARK: - Header rules

    func testContentEncryptionAlgorithmIsRefusedOnEncryption() throws {
        let recipient = key(for: .hpke0).publicKey

        XCTAssertThrowsError(
            try JWE(payload: payload, keyManagementAlg: .hpke0, encryptionAlgorithm: .a128GCM, recipientKey: recipient)
        ) {
            guard case JWE.JWEError.headerParameterNotAllowed(name: "enc", alg: .hpke0) = $0 else {
                return XCTFail("Unexpected error: \($0)")
            }
        }
        XCTAssertThrowsError(
            try JWE(
                payload: payload,
                protectedHeader: Header(keyManagementAlgorithm: .hpke0, encapsulatedKey: Data([1, 2, 3])),
                recipientKey: recipient
            )
        ) {
            guard case JWE.JWEError.headerParameterNotAllowed(name: "ek", alg: .hpke0) = $0 else {
                return XCTFail("Unexpected error: \($0)")
            }
        }
    }

    func testContentEncryptionAlgorithmOrEncapsulatedKeyIsRefusedOnDecryption() throws {
        let privateKey = key(for: .hpke0)
        let jwe = try JWE(payload: payload, keyManagementAlg: .hpke0, recipientKey: privateKey.publicKey)
        let encapsulatedKey = try XCTUnwrap(jwe.encryptedKey)

        let headers: [(String, String)] = [
            (#"{"alg":"HPKE-0","enc":"A128GCM"}"#, "enc"),
            (#"{"alg":"HPKE-0","ek":"AAAA"}"#, "ek")
        ]
        for (header, name) in headers {
            let changed = try JWE(
                protectedHeader: Data(header.utf8),
                encryptedKey: encapsulatedKey,
                initializationVector: Data(),
                cipher: jwe.cipher,
                authenticationTag: Data()
            )
            XCTAssertThrowsError(try changed.decrypt(recipientKey: privateKey), name) {
                guard case JWE.JWEError.headerParameterNotAllowed(name: name, alg: .hpke0) = $0 else {
                    return XCTFail("Unexpected error: \($0)")
                }
            }
        }
    }

    func testInitializationVectorOrAuthenticationTagIsRefused() throws {
        let privateKey = key(for: .hpke0)
        let jwe = try JWE(payload: payload, keyManagementAlg: .hpke0, recipientKey: privateKey.publicKey)
        var compact = parts(of: jwe)

        compact[2] = Base64URL.encode(Data(count: 12))
        XCTAssertThrowsError(try JWE(compactString: compact.joined(separator: ".")).decrypt(recipientKey: privateKey)) {
            guard case JWE.JWEError.unexpectedInitializationVectorOrAuthenticationTag(alg: .hpke0) = $0 else {
                return XCTFail("Unexpected error: \($0)")
            }
        }

        compact[2] = ""
        compact[4] = Base64URL.encode(Data(count: 16))
        XCTAssertThrowsError(try JWE(compactString: compact.joined(separator: ".")).decrypt(recipientKey: privateKey)) {
            guard case JWE.JWEError.unexpectedInitializationVectorOrAuthenticationTag(alg: .hpke0) = $0 else {
                return XCTFail("Unexpected error: \($0)")
            }
        }
    }

    func testAlgorithmOutsideTheProtectedHeaderIsRefusedOnDecryption() throws {
        let privateKey = key(for: .hpke0)
        let jwe = try JWE(payload: payload, keyManagementAlg: .hpke0, recipientKey: privateKey.publicKey)
        let compact = parts(of: jwe)

        let unprotected = """
        {"unprotected":{"alg":"HPKE-0"},"encrypted_key":"\(compact[1])","ciphertext":"\(compact[3])"}
        """
        XCTAssertThrowsError(try JWE.decrypt(jweJson: Data(unprotected.utf8), recipientKey: privateKey)) {
            guard case JWE.JWEError.headerParameterMustBeProtected(name: "alg", alg: .hpke0) = $0 else {
                return XCTFail("Unexpected error: \($0)")
            }
        }

        let perRecipient = """
        {"header":{"alg":"HPKE-0"},"encrypted_key":"\(compact[1])","ciphertext":"\(compact[3])"}
        """
        XCTAssertThrowsError(try JWE.decrypt(jweJson: Data(perRecipient.utf8), recipientKey: privateKey)) {
            guard case JWE.JWEError.headerParameterMustBeProtected(name: "alg", alg: .hpke0) = $0 else {
                return XCTFail("Unexpected error: \($0)")
            }
        }
    }

    func testInitializerWithoutContentEncryptionOnlyTakesIntegratedAlgorithms() throws {
        for algorithm in [KeyManagementAlgorithm.hpke0KE, .ecdhES, .ecdhESA256KW] {
            XCTAssertThrowsError(try JWE(payload: payload, keyManagementAlg: algorithm, recipientKey: JWK.testingES256Pair)) {
                guard case JWE.JWEError.missingContentEncryptionAlgorithm = $0 else {
                    return XCTFail("Unexpected error: \($0)")
                }
            }
        }
    }

    // MARK: - Refusals

    func testMissingEncapsulatedSecretIsRefused() throws {
        let privateKey = key(for: .hpke0)
        let jwe = try JWE(payload: payload, keyManagementAlg: .hpke0, recipientKey: privateKey.publicKey)
        var compact = parts(of: jwe)
        compact[1] = ""

        XCTAssertThrowsError(try JWE(compactString: compact.joined(separator: ".")).decrypt(recipientKey: privateKey)) {
            guard case JWE.JWEError.missingEncryptedKey = $0 else { return XCTFail("Unexpected error: \($0)") }
        }
    }

    func testTamperedPartsAreRefused() throws {
        let privateKey = key(for: .hpke4)
        let jwe = try JWE(
            payload: payload,
            protectedHeader: Header(keyManagementAlgorithm: .hpke4, keyID: "a"),
            recipientKey: privateKey.publicKey
        )
        let compact = parts(of: jwe)

        for index in [1, 3] {
            var changed = compact
            var bytes = try Base64URL.decode(compact[index])
            bytes[bytes.startIndex] ^= 0x01
            changed[index] = Base64URL.encode(bytes)
            XCTAssertThrowsError(try JWE(compactString: changed.joined(separator: ".")).decrypt(recipientKey: privateKey), "part \(index)")
        }

        // The protected header is the HPKE aad, so changing it fails the decryption.
        var changed = compact
        changed[0] = Base64URL.encode(Data(#"{"alg":"HPKE-4","kid":"b"}"#.utf8))
        XCTAssertThrowsError(try JWE(compactString: changed.joined(separator: ".")).decrypt(recipientKey: privateKey))

        XCTAssertEqual(try JWE(compactString: compact.joined(separator: ".")).decrypt(recipientKey: privateKey), payload)
    }

    func testWrongKeysAreRefused() throws {
        let privateKey = key(for: .hpke0)
        let jwe = try JWE(payload: payload, keyManagementAlg: .hpke0, recipientKey: privateKey.publicKey)

        XCTAssertThrowsError(try jwe.decrypt(recipientKey: P256.KeyAgreement.PrivateKey()))
        XCTAssertThrowsError(try jwe.decrypt(recipientKey: JWK.testingCurve25519KPair)) {
            guard case JSONWebAlgorithms.CryptoError.notValidPrivateKey = $0 else { return XCTFail("Unexpected error: \($0)") }
        }
        XCTAssertThrowsError(try jwe.decrypt()) {
            guard case JWE.JWEError.missingRecipientKey = $0 else { return XCTFail("Unexpected error: \($0)") }
        }

        // The same curve with another AEAD is another algorithm.
        var asHPKE7 = parts(of: jwe)
        asHPKE7[0] = Base64URL.encode(Data(#"{"alg":"HPKE-7"}"#.utf8))
        XCTAssertThrowsError(try JWE(compactString: asHPKE7.joined(separator: ".")).decrypt(recipientKey: privateKey))

        var keyEncryptionKey = privateKey
        keyEncryptionKey.algorithm = "HPKE-0-KE"
        XCTAssertThrowsError(try JWE(payload: payload, keyManagementAlg: .hpke0, recipientKey: keyEncryptionKey)) {
            guard case JSONWebAlgorithms.CryptoError.keyAlgorithmMismatch(expected: "HPKE-0", found: "HPKE-0-KE") = $0 else {
                return XCTFail("Unexpected error: \($0)")
            }
        }
        XCTAssertThrowsError(try jwe.decrypt(recipientKey: keyEncryptionKey)) {
            guard case JSONWebAlgorithms.CryptoError.keyAlgorithmMismatch = $0 else { return XCTFail("Unexpected error: \($0)") }
        }
    }
}
