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

/// Tests for ECDH-1PU messages with several recipients. Each wrapped key depends on the authentication tag,
/// so it has to be made for the tag that is in the message.
final class ECDH1PUSeveralRecipientsTests: XCTestCase {

    private typealias Header = DefaultJWEHeaderImpl

    private let payload = Data("Three is a magic number.".utf8)

    private let algorithms: [KeyManagementAlgorithm] = [.ecdh1PUA128KW, .ecdh1PUA192KW, .ecdh1PUA256KW]

    private let encodings: [ContentEncryptionAlgorithm] = [.a128CBCHS256, .a192CBCHS384, .a256CBCHS512]

    private func key(_ keyID: String) -> JWK {
        var key = JWK.testingES256Pair
        key.keyID = keyID
        return key
    }

    /// Encrypts for all recipients and decrypts as each of them, by key ID and by trying every recipient.
    private func assertEveryRecipientDecrypts(
        _ recipients: [(header: Header, key: JWK)],
        encoding: ContentEncryptionAlgorithm = .a256CBCHS512,
        initializationVector: Data? = nil,
        line: UInt = #line
    ) throws {
        let senderKey = JWK.testingES256Pair
        let json = try JWE.jsonSerialization(
            payload: payload,
            protectedHeader: Header(encodingAlgorithm: encoding),
            senderKey: senderKey,
            recipients: recipients.map { ($0.header, $0.key as KeyRepresentable) },
            initializationVector: initializationVector
        )
        if let initializationVector {
            XCTAssertEqual(json.initializationVector, initializationVector, line: line)
        }
        let data = try JSONEncoder.jose.encode(json)

        for (header, key) in recipients {
            for tryAllRecipients in [false, true] {
                XCTAssertEqual(
                    try JWE.decrypt(
                        jweJson: data,
                        senderKey: senderKey,
                        recipientKey: key,
                        tryAllRecipients: tryAllRecipients
                    ),
                    payload,
                    "\(header.keyID ?? "") \(header.keyManagementAlgorithm?.rawValue ?? "") \(encoding.rawValue), "
                    + "try all recipients: \(tryAllRecipients)",
                    line: line
                )
            }
        }
    }

    func testEveryRecipientDecrypts() throws {
        for algorithm in algorithms {
            for encoding in encodings {
                try assertEveryRecipientDecrypts(
                    ["first", "second", "third"].map {
                        (Header(keyManagementAlgorithm: algorithm, keyID: $0), key($0))
                    },
                    encoding: encoding
                )
            }
        }
    }

    func testEveryRecipientDecryptsWithAMasterEphemeralKey() throws {
        let container = JWE.encryptionModuleContainer
        let original = container.encryptionModule
        defer { container.setEncryptionModule(original) }
        container.setEncryptionModule(.defaultWithMasterEphemeralKey)

        try testEveryRecipientDecrypts()
    }

    func testEveryRecipientDecryptsWithAPassedInitializationVector() throws {
        try assertEveryRecipientDecrypts(
            ["first", "second"].map { (Header(keyManagementAlgorithm: .ecdh1PUA256KW, keyID: $0), key($0)) },
            initializationVector: Data(0..<16)
        )
    }

    func testEveryRecipientDecryptsWhenTheirHeadersDiffer() throws {
        var aesKey = JWK.generateKek(sizeInBits: 256)
        aesKey.keyID = "aes"

        try assertEveryRecipientDecrypts([
            (Header(keyManagementAlgorithm: .a256KW, keyID: "aes"), aesKey),
            (Header(keyManagementAlgorithm: .ecdh1PUA128KW, keyID: "plain"), key("plain")),
            (Header(keyManagementAlgorithm: .ecdhESA256KW, keyID: "es"), key("es")),
            (
                Header(
                    keyManagementAlgorithm: .ecdh1PUA256KW,
                    keyID: "party",
                    agreementPartyUInfo: Data("Alice".utf8),
                    agreementPartyVInfo: Data("Bob".utf8)
                ),
                key("party")
            )
        ])
    }

    /// Derives each wrapping key from the tag in the message, as draft-madden-jose-ecdh-1pu-04 describes in section 2.3
    /// and appendix B. All recipients must get the same key, and it must be the one that gives this ciphertext and tag.
    func testWrappedKeysBelongToTheContentInTheMessage() throws {
        let senderKey = Curve25519.KeyAgreement.PrivateKey()
        let recipientKeys = (0..<3).map { _ in Curve25519.KeyAgreement.PrivateKey() }

        for (algorithm, unwrapping, bits) in [
            (KeyManagementAlgorithm.ecdh1PUA128KW, KeyManagementAlgorithm.a128KW, 128),
            (.ecdh1PUA192KW, .a192KW, 192),
            (.ecdh1PUA256KW, .a256KW, 256)
        ] {
            let json = try JWE.jsonSerialization(
                payload: payload,
                protectedHeader: Header(encodingAlgorithm: .a256CBCHS512),
                senderKey: senderKey,
                recipients: recipientKeys.map {
                    (Header(keyManagementAlgorithm: algorithm), $0.publicKey as KeyRepresentable)
                }
            )
            let tag = try XCTUnwrap(json.authenticationTag)

            let contentKeys = try zip(json.recipients, recipientKeys).map { recipient, key in
                let ephemeralKey = try Curve25519.KeyAgreement.PublicKey(
                    rawRepresentation: XCTUnwrap(recipient.header?.ephemeralPublicKey?.x)
                )
                var input = bigEndian(1)
                input += try key.sharedSecretFromKeyAgreement(with: ephemeralKey).withUnsafeBytes { Data($0) }
                input += try key.sharedSecretFromKeyAgreement(with: senderKey.publicKey).withUnsafeBytes { Data($0) }
                input += bigEndian(algorithm.rawValue.utf8.count) + Data(algorithm.rawValue.utf8)
                input += bigEndian(0) + bigEndian(0)
                input += bigEndian(bits) + bigEndian(tag.count) + tag
                let wrappingKey = Data(SHA256.hash(data: input).prefix(bits / 8))

                return try XCTUnwrap(unwrapping.unwrapper).contentKeyDecrypt(
                    encryptedKey: XCTUnwrap(recipient.encryptedKey),
                    using: JWK(keyType: .octetSequence, key: wrappingKey),
                    arguments: []
                )
            }
            XCTAssertEqual(contentKeys.count, recipientKeys.count)
            XCTAssertEqual(Set(contentKeys).count, 1, algorithm.rawValue)

            let content = try ContentEncryptionAlgorithm.a256CBCHS512.encryptor.encrypt(
                payload: payload,
                using: contentKeys[0],
                arguments: [
                    .initializationVector(XCTUnwrap(json.initializationVector)),
                    .additionalAuthenticationData(Data(Base64URL.encode(XCTUnwrap(json.protectedData)).utf8))
                ]
            )
            XCTAssertEqual(content.cipher, json.cipherText, algorithm.rawValue)
            XCTAssertEqual(content.authenticationData, tag, algorithm.rawValue)
        }
    }

    private func bigEndian(_ value: Int) -> Data {
        withUnsafeBytes(of: UInt32(value).bigEndian) { Data($0) }
    }
}
