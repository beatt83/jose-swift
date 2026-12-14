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

/// Tests for the names of the HPKE algorithms and for the `ek` and `psk_id` header parameters of
/// [Use of HPKE with JWE](https://datatracker.ietf.org/doc/draft-ietf-jose-hpke-encrypt/).
///
/// The two JWE are the HPKE-0 and HPKE-0-KE examples of appendix A of draft 22.
final class HPKEHeaderTests: XCTestCase {

    private typealias Header = DefaultJWEHeaderImpl

    private let integrated: [(KeyManagementAlgorithm, String)] = [
        (.hpke0, "HPKE-0"), (.hpke1, "HPKE-1"), (.hpke2, "HPKE-2"),
        (.hpke3, "HPKE-3"), (.hpke4, "HPKE-4"), (.hpke7, "HPKE-7")
    ]

    private let keyEncryption: [(KeyManagementAlgorithm, String)] = [
        (.hpke0KE, "HPKE-0-KE"), (.hpke1KE, "HPKE-1-KE"), (.hpke2KE, "HPKE-2-KE"),
        (.hpke3KE, "HPKE-3-KE"), (.hpke7KE, "HPKE-7-KE")
    ]

    // MARK: - Algorithms

    func testAlgorithmNames() throws {
        for (algorithm, name) in integrated + keyEncryption {
            XCTAssertEqual(algorithm.rawValue, name)
            XCTAssertEqual(KeyManagementAlgorithm(rawValue: name), algorithm)

            let header = try JSONDecoder().decode(Header.self, from: Data(#"{"alg":"\#(name)"}"#.utf8))
            XCTAssertEqual(header.keyManagementAlgorithm, algorithm)
            XCTAssertEqual(
                String(decoding: try JSONEncoder.jose.encode(header), as: UTF8.self),
                #"{"alg":"\#(name)"}"#
            )
        }
    }

    func testAlgorithmsBelongToTheHPKEFamily() {
        for (algorithm, name) in integrated + keyEncryption {
            XCTAssertEqual(algorithm.family, .hpke, name)
        }
    }

    func testOnlyTheIntegratedAlgorithmsAreIntegratedEncryption() {
        for (algorithm, name) in integrated {
            XCTAssertTrue(algorithm.isIntegratedEncryption, name)
        }
        for (algorithm, name) in keyEncryption {
            XCTAssertFalse(algorithm.isIntegratedEncryption, name)
        }
        let others: [KeyManagementAlgorithm] = [.direct, .ecdhES, .ecdhESA256KW, .rsaOAEP256, .a256KW, .ecdh1PU]
        for algorithm in others {
            XCTAssertFalse(algorithm.isIntegratedEncryption, algorithm.rawValue)
        }
    }

    // X448 is not available, and the draft has no Key Encryption algorithm for ChaCha20Poly1305.
    func testAlgorithmsThatAreNotSupportedAreNotDecoded() {
        for name in ["HPKE-5", "HPKE-6", "HPKE-5-KE", "HPKE-4-KE", "HPKE-6-KE"] {
            XCTAssertNil(KeyManagementAlgorithm(rawValue: name), name)
            XCTAssertThrowsError(
                try JSONDecoder().decode(Header.self, from: Data(#"{"alg":"\#(name)"}"#.utf8)),
                name
            )
        }
    }

    // MARK: - Header parameters

    func testEncapsulatedKeyAndPresharedKeyIDAreBase64URL() throws {
        let encapsulatedKey = Data([0xFB, 0xFF, 0xFE, 0x01])
        let presharedKeyID = Data("our-psk".utf8)
        let header = Header(
            keyManagementAlgorithm: .hpke0KE,
            encodingAlgorithm: .a128GCM,
            encapsulatedKey: encapsulatedKey,
            presharedKeyID: presharedKeyID
        )

        let json = String(decoding: try JSONEncoder.jose.encode(header), as: UTF8.self)
        XCTAssertEqual(json, #"{"alg":"HPKE-0-KE","ek":"-__-AQ","enc":"A128GCM","psk_id":"b3VyLXBzaw"}"#)

        let decoded = try JSONDecoder().decode(Header.self, from: Data(json.utf8))
        XCTAssertEqual(decoded.encapsulatedKey, encapsulatedKey)
        XCTAssertEqual(decoded.presharedKeyID, presharedKeyID)
    }

    func testHeaderWithoutTheParametersDoesNotWriteThem() throws {
        let header = Header(keyManagementAlgorithm: .hpke0)

        XCTAssertNil(header.encodingAlgorithm)
        XCTAssertNil(header.encapsulatedKey)
        XCTAssertNil(header.presharedKeyID)
        XCTAssertEqual(String(decoding: try JSONEncoder.jose.encode(header), as: UTF8.self), #"{"alg":"HPKE-0"}"#)
    }

    func testCopyingAHeaderKeepsTheParameters() {
        let header = Header(
            keyManagementAlgorithm: .hpke3KE,
            encodingAlgorithm: .a128GCM,
            encapsulatedKey: Data([1, 2, 3]),
            presharedKeyID: Data([4, 5])
        )

        let copy = Header(from: header)
        XCTAssertEqual(copy.encapsulatedKey, Data([1, 2, 3]))
        XCTAssertEqual(copy.presharedKeyID, Data([4, 5]))

        let withKey = Header(key: JWK(keyType: .octetKeyPair, keyID: "recipient"), header: header)
        XCTAssertEqual(withKey.keyID, "recipient")
        XCTAssertEqual(withKey.encapsulatedKey, Data([1, 2, 3]))
        XCTAssertEqual(withKey.presharedKeyID, Data([4, 5]))
    }

    func testTheMostSpecificHeaderWins() {
        let protected = Header(encapsulatedKey: Data([1]), presharedKeyID: Data([1]))
        let unprotected = Header(encapsulatedKey: Data([2]), presharedKeyID: Data([2]))
        let recipient = Header(encapsulatedKey: Data([3]), presharedKeyID: Data([3]))

        XCTAssertEqual(
            getEncapsulatedKey(protectedHeader: protected, unprotectedHeader: unprotected, recipientHeader: recipient),
            Data([3])
        )
        XCTAssertEqual(
            getEncapsulatedKey(protectedHeader: protected, unprotectedHeader: unprotected, recipientHeader: nil),
            Data([1])
        )
        XCTAssertEqual(
            getPresharedKeyID(protectedHeader: nil, unprotectedHeader: unprotected, recipientHeader: nil),
            Data([2])
        )
        XCTAssertNil(getPresharedKeyID(protectedHeader: Header(), unprotectedHeader: nil, recipientHeader: nil))
    }

    // MARK: - Draft examples

    func testIntegratedEncryptionExampleParses() throws {
        let jwe = try JWE(compactString: Self.hpke0Compact)

        XCTAssertEqual(jwe.protectedHeader.keyManagementAlgorithm, .hpke0)
        XCTAssertNil(jwe.protectedHeader.encodingAlgorithm)
        XCTAssertNil(jwe.protectedHeader.encapsulatedKey)
        // The JWE Encrypted Key is the encapsulated secret, an uncompressed P-256 point.
        XCTAssertEqual(jwe.encryptedKey?.count, 65)
        XCTAssertEqual(jwe.initializationVector ?? Data(), Data())
        XCTAssertEqual(jwe.authenticationTag ?? Data(), Data())
        XCTAssertEqual(jwe.compactSerialization, Self.hpke0Compact)
    }

    func testKeyEncryptionExampleParses() throws {
        let jwe = try JWE(compactString: Self.hpke0KECompact)

        XCTAssertEqual(jwe.protectedHeader.keyManagementAlgorithm, .hpke0KE)
        XCTAssertEqual(jwe.protectedHeader.encodingAlgorithm, .a128GCM)
        XCTAssertEqual(jwe.protectedHeader.encapsulatedKey?.count, 65)
        // The JWE Encrypted Key is the 16 byte content key with the 16 byte tag of HPKE.
        XCTAssertEqual(jwe.encryptedKey?.count, 32)
        XCTAssertEqual(jwe.initializationVector?.count, 12)
        XCTAssertEqual(jwe.authenticationTag?.count, 16)
        XCTAssertEqual(jwe.compactSerialization, Self.hpke0KECompact)
    }

    func testRecipientHeaderOfTheJSONSerializationKeepsTheEncapsulatedKey() throws {
        let json = #"""
        {"protected":"eyJlbmMiOiJBMTI4R0NNIn0","iv":"AAAAAAAAAAAAAAAA","ciphertext":"AAAA","tag":"AAAAAAAAAAAAAAAAAAAAAA",\#
        "recipients":[{"header":{"alg":"HPKE-0-KE","kid":"one","ek":"-__-AQ","psk_id":"b3VyLXBzaw"},"encrypted_key":"AAAA"}]}
        """#
        typealias JSON = JWEJson<Header, Header, Header>

        let decoded = try JSONDecoder().decode(JSON.self, from: Data(json.utf8))
        let recipient = try XCTUnwrap(decoded.recipients.first)
        XCTAssertEqual(recipient.header?.keyManagementAlgorithm, .hpke0KE)
        XCTAssertEqual(recipient.header?.encapsulatedKey, Data([0xFB, 0xFF, 0xFE, 0x01]))
        XCTAssertEqual(recipient.header?.presharedKeyID, Data("our-psk".utf8))

        let again = try JSONDecoder().decode(JSON.self, from: try JSONEncoder.jose.encode(decoded))
        XCTAssertEqual(again.recipients.first?.header?.encapsulatedKey, Data([0xFB, 0xFF, 0xFE, 0x01]))
        XCTAssertEqual(again.recipients.first?.header?.presharedKeyID, Data("our-psk".utf8))
    }

    // MARK: - Until the HPKE provider exists

    func testEncryptingAndDecryptingAreNotSupportedYet() throws {
        let key = try XCTUnwrap(JWK.testingCurve25519KPair.publicKey as JWK?)

        XCTAssertThrowsError(
            try JWE(payload: Data("payload".utf8), keyManagementAlg: .hpke3KE, encryptionAlgorithm: .a128GCM, recipientKey: key)
        ) {
            guard case JWE.JWEError.unsupportedEncryption(alg: .hpke3KE) = $0 else {
                return XCTFail("Unexpected error: \($0)")
            }
        }
        XCTAssertThrowsError(try JWE(compactString: Self.hpke0Compact).decrypt(recipientKey: key)) {
            guard case JWE.JWEError.unsupportedEncryption(alg: .hpke0) = $0 else {
                return XCTFail("Unexpected error: \($0)")
            }
        }
    }
}

// MARK: - Draft examples

private extension HPKEHeaderTests {
    static let hpke0Compact = """
    eyJhbGciOiJIUEtFLTAiLCJraWQiOiJLZnZELWVZYXluVUtiYTBvdy12OXVvRVYtdHdWNm1ZRHlpQU9XTzZMb1BNIn0.BKqU\
    aiyoPbH1jnjApcpjGqswg7npGSSXFcFv1nGaL6YYs3S27c8Yi5V5rsds91bV_UjdqzLlj2zuuAPWetLMab8..fO8VQt1Dsdg\
    tijGci90sO8sNvws6im8Yko4NnMWXVAM5GaHbHYRSGnjs6M7GnkcaTrEjy8cxDDLZFKTwMdYGOjYBsbTVVAoIImVd8tXZNjQ\
    swaPU8t8OP1jCwo6iw8t4-Hm6hCE61uzhEd_r9XkN4blHjrcAoCICcwqn_5lgJCTPQezJtiTAhrtHpC1quPA3aO2Pyhui5Cz\
    Otk967IC8v28jq6K7C3mbu-m10bo0aWqdybibCiiS5A89PXFWurW83HNnJFdoiqZRTtF4d_OAQ2Jq9FCrahrh43Xqp1z3HYj\
    f73_rOHYWXzv8jGorDAKjsPgxYN_9TgGUstjiRIMLj9dJXxqrPkRLQ4VSAzVWCNe5MabAR1sFFB5tx_gA.
    """

    static let hpke0KECompact = """
    eyJhbGciOiJIUEtFLTAtS0UiLCJraWQiOiIyM2lfN3RRWGlMeGloNDdrUXRFMnlIeTdkOHEyNTNLcDlSOWk2YUR5SG5nIiwi\
    ZW5jIjoiQTEyOEdDTSIsImVrIjoiQk4xRWI1bVFCZTgyLVRpWTJYc0xjWEhmb3ZjNWFxajRIRW5Ick10aFFoMDhqUDl5Vjd2\
    U3VBZjZuYjNLQ3pSUWJmbHlGV2k3bDlrR3BtTm1xaTNYaW1RIn0.lnz6tY7OMgEqr2dUBFLhbRV5SV5NnnE75YoGf8fdCdQ.\
    B01l-CsTkWGSh-8o.n33IRmokhNrqtaG5AL9COw-bVmYiPqCLBgludwQF3hyMYuagt4xxbKA2YdLHzgYk4ZCZQRdK5UJJcIK\
    UsBsWNyDYhS0oZVcxq3wXOeG6jkEqUCzTU3PS0JeLW8uihm9gSjlW42dKUiYjqXL8kIJuWbCxqYs-Dslm5hfx4u_a06hvIRv\
    JjVVQ4eWZMtUo5nIumyyid9qKwFFo_BLXaSxRZ7sa4TSRpu1Qywl8t3HcnnKThFfCSc6jIcJ3O9GIFXMDKqzBiciaxjim3xf\
    v6A3qMHmIkF_rTT0dj9qmlolOfZeElX7sseq0EpOe9MPwcpFR3mZVUCe74FGUJNj4szJTb8pVgaZ9Yo5rXFKKn9s.MCd0fKM\
    DwsgD6MW2XKzWWg
    """
}
