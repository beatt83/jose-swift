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

/// Tests for `HPKEEncryption`, the HPKE seal and open the JWE modes are built on.
///
/// The draft examples are opened here with the inputs each mode prescribes, without going through JWE.
final class HPKEEncryptionTests: XCTestCase {

    private struct Flattened: Decodable {
        let protected: String
        let aad: String?
        let encrypted_key: String
        let ciphertext: String
    }

    private let allAlgorithms: [KeyManagementAlgorithm] = [
        .hpke0, .hpke1, .hpke2, .hpke3, .hpke4, .hpke7,
        .hpke0KE, .hpke1KE, .hpke2KE, .hpke3KE, .hpke7KE
    ]

    private func key(for algorithm: KeyManagementAlgorithm) -> JWK {
        switch algorithm {
        case .hpke1, .hpke1KE: return JWK.testingES384Pair
        case .hpke2, .hpke2KE: return JWK.testingES521Pair
        case .hpke3, .hpke3KE, .hpke4: return JWK.testingCurve25519KPair
        default: return JWK.testingES256Pair
        }
    }

    private func skipIfHPKEIsNotAvailable() throws {
        guard #available(iOS 17.0, macOS 14.0, watchOS 10.0, tvOS 17.0, macCatalyst 17.0, visionOS 1.0, *) else {
            throw XCTSkip("HPKE needs iOS 17, macOS 14, watchOS 10 or tvOS 17")
        }
    }

    // MARK: - Draft examples

    // Integrated Encryption: the JWE Encrypted Key is the encapsulated secret, the HPKE aad is the
    // JWE AAD and the info is empty.
    func testOpensTheIntegratedEncryptionExamples() throws {
        try skipIfHPKEIsNotAvailable()
        for vector in HPKEDraftVector.integrated {
            let name = vector.algorithm.rawValue
            let hpke = try HPKEEncryption(algorithm: vector.algorithm)

            let flattened = try JSONDecoder().decode(Flattened.self, from: Data(vector.flattenedJSON.utf8))
            let aad = try XCTUnwrap(flattened.aad)
            let plaintext = try hpke.open(
                try Base64URL.decode(flattened.ciphertext),
                encapsulatedKey: try Base64URL.decode(flattened.encrypted_key),
                using: try vector.jwk,
                additionalAuthenticatedData: Data("\(flattened.protected).\(aad)".utf8)
            )
            XCTAssertEqual(String(decoding: plaintext, as: UTF8.self), HPKEDraftVector.plaintext, name)

            let parts = vector.compact.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
            let compactPlaintext = try hpke.open(
                try Base64URL.decode(parts[3]),
                encapsulatedKey: try Base64URL.decode(parts[1]),
                using: try vector.jwk,
                additionalAuthenticatedData: Data(parts[0].utf8)
            )
            XCTAssertEqual(String(decoding: compactPlaintext, as: UTF8.self), HPKEDraftVector.plaintext, name)
        }
    }

    // Key Encryption: the encapsulated secret is the "ek" header, the HPKE plaintext is the content
    // key, the aad is empty and the info is "JOSE-HPKE rcpt" || 0xFF || enc || 0xFF.
    func testOpensTheContentKeyOfTheKeyEncryptionExamples() throws {
        try skipIfHPKEIsNotAvailable()
        for vector in HPKEDraftVector.keyEncryption {
            let name = vector.algorithm.rawValue
            let hpke = try HPKEEncryption(algorithm: vector.algorithm)
            let flattened = try JSONDecoder().decode(Flattened.self, from: Data(vector.flattenedJSON.utf8))
            let compactParts = vector.compact.split(separator: ".", omittingEmptySubsequences: false).map(String.init)

            for (protected, encryptedKey) in [(flattened.protected, flattened.encrypted_key), (compactParts[0], compactParts[1])] {
                let header = try JSONDecoder().decode(DefaultJWEHeaderImpl.self, from: try Base64URL.decode(protected))
                let enc = try XCTUnwrap(header.encodingAlgorithm, name)
                let info = Data("JOSE-HPKE rcpt".utf8) + [0xFF] + Data(enc.rawValue.utf8) + [0xFF]

                let contentKey = try hpke.open(
                    try Base64URL.decode(encryptedKey),
                    encapsulatedKey: try XCTUnwrap(header.encapsulatedKey, name),
                    using: try vector.jwk,
                    info: info
                )
                XCTAssertEqual(contentKey.count * 8, enc.keySizeInBits, name)
            }
        }
    }

    // MARK: - Round trips

    func testSealThenOpenForEveryAlgorithm() throws {
        try skipIfHPKEIsNotAvailable()
        let message = Data("a message for the recipient".utf8)
        let info = Data("info".utf8)
        let aad = Data("aad".utf8)

        for algorithm in allAlgorithms {
            let name = algorithm.rawValue
            let hpke = try HPKEEncryption(algorithm: algorithm)
            let privateKey = key(for: algorithm)

            let sealed = try hpke.seal(message, to: privateKey.publicKey, info: info, additionalAuthenticatedData: aad)
            XCTAssertEqual(sealed.ciphertext.count, message.count + 16, name)
            XCTAssertEqual(
                try hpke.open(
                    sealed.ciphertext,
                    encapsulatedKey: sealed.encapsulatedKey,
                    using: privateKey,
                    info: info,
                    additionalAuthenticatedData: aad
                ),
                message,
                name
            )

            let again = try hpke.seal(message, to: privateKey.publicKey, info: info, additionalAuthenticatedData: aad)
            XCTAssertNotEqual(again.encapsulatedKey, sealed.encapsulatedKey, name)
            XCTAssertNotEqual(again.ciphertext, sealed.ciphertext, name)
        }
    }

    func testEncapsulatedKeySizeFollowsTheKEM() throws {
        try skipIfHPKEIsNotAvailable()
        let sizes: [(KeyManagementAlgorithm, Int)] = [(.hpke0, 65), (.hpke1, 97), (.hpke2, 133), (.hpke3, 32), (.hpke7, 65)]
        for (algorithm, size) in sizes {
            let sealed = try HPKEEncryption(algorithm: algorithm).seal(Data([1]), to: key(for: algorithm).publicKey)
            XCTAssertEqual(sealed.encapsulatedKey.count, size, algorithm.rawValue)
        }
    }

    func testOpenFailsWhenAnythingChanges() throws {
        try skipIfHPKEIsNotAvailable()
        let hpke = try HPKEEncryption(algorithm: .hpke0)
        let privateKey = JWK.testingES256Pair
        let info = Data("info".utf8)
        let aad = Data("aad".utf8)
        let sealed = try hpke.seal(Data("message".utf8), to: privateKey.publicKey, info: info, additionalAuthenticatedData: aad)

        var tampered = sealed.ciphertext
        tampered[tampered.startIndex] ^= 0x01
        XCTAssertThrowsError(
            try hpke.open(tampered, encapsulatedKey: sealed.encapsulatedKey, using: privateKey, info: info, additionalAuthenticatedData: aad)
        )
        XCTAssertThrowsError(
            try hpke.open(sealed.ciphertext, encapsulatedKey: sealed.encapsulatedKey, using: privateKey, info: Data("other".utf8), additionalAuthenticatedData: aad)
        )
        XCTAssertThrowsError(
            try hpke.open(sealed.ciphertext, encapsulatedKey: sealed.encapsulatedKey, using: privateKey, info: info, additionalAuthenticatedData: Data("other".utf8))
        )

        let otherSealed = try hpke.seal(Data("message".utf8), to: privateKey.publicKey, info: info, additionalAuthenticatedData: aad)
        XCTAssertThrowsError(
            try hpke.open(sealed.ciphertext, encapsulatedKey: otherSealed.encapsulatedKey, using: privateKey, info: info, additionalAuthenticatedData: aad)
        )

        let otherKey = try XCTUnwrap(HPKEDraftVector.hpke0.jwk)
        var otherKeyWithoutAlgorithm = otherKey
        otherKeyWithoutAlgorithm.algorithm = nil
        XCTAssertThrowsError(
            try hpke.open(sealed.ciphertext, encapsulatedKey: sealed.encapsulatedKey, using: otherKeyWithoutAlgorithm, info: info, additionalAuthenticatedData: aad)
        )

        // The same KEM and KDF with another AEAD is another algorithm.
        XCTAssertThrowsError(
            try HPKEEncryption(algorithm: .hpke7)
                .open(sealed.ciphertext, encapsulatedKey: sealed.encapsulatedKey, using: privateKey, info: info, additionalAuthenticatedData: aad)
        )
    }

    // MARK: - Keys

    func testKeyOfAnotherCurveOrTypeIsRefused() throws {
        let hpke = try HPKEEncryption(algorithm: .hpke0)
        let wrongKeys = [JWK.testingES384Pair, JWK.testingES521Pair, JWK.testingES256KPair, JWK.testingCurve25519KPair, JWK.testingRSAKPair]

        for key in wrongKeys {
            XCTAssertThrowsError(try hpke.seal(Data([1]), to: key)) {
                guard case CryptoError.notValidPublicKey = $0 else { return XCTFail("Unexpected error: \($0)") }
            }
            XCTAssertThrowsError(try hpke.open(Data(count: 17), encapsulatedKey: Data(count: 65), using: key)) {
                guard case CryptoError.notValidPrivateKey = $0 else { return XCTFail("Unexpected error: \($0)") }
            }
        }

        XCTAssertThrowsError(try HPKEEncryption(algorithm: .hpke3).seal(Data([1]), to: JWK.testingES256Pair)) {
            guard case CryptoError.notValidPublicKey = $0 else { return XCTFail("Unexpected error: \($0)") }
        }
    }

    func testKeyThatNamesAnotherAlgorithmIsRefused() throws {
        try skipIfHPKEIsNotAvailable()
        var key = JWK.testingES256Pair
        key.algorithm = "HPKE-0"

        let sealed = try HPKEEncryption(algorithm: .hpke0).seal(Data([1]), to: key)
        XCTAssertEqual(try HPKEEncryption(algorithm: .hpke0).open(sealed.ciphertext, encapsulatedKey: sealed.encapsulatedKey, using: key), Data([1]))

        for algorithm in [KeyManagementAlgorithm.hpke7, .hpke0KE] {
            let hpke = try HPKEEncryption(algorithm: algorithm)
            XCTAssertThrowsError(try hpke.seal(Data([1]), to: key)) {
                guard case CryptoError.keyAlgorithmMismatch(expected: algorithm.rawValue, found: "HPKE-0") = $0 else {
                    return XCTFail("Unexpected error: \($0)")
                }
            }
            XCTAssertThrowsError(try hpke.open(sealed.ciphertext, encapsulatedKey: sealed.encapsulatedKey, using: key)) {
                guard case CryptoError.keyAlgorithmMismatch = $0 else { return XCTFail("Unexpected error: \($0)") }
            }
        }

        key.algorithm = "ECDH-ES"
        XCTAssertThrowsError(try HPKEEncryption(algorithm: .hpke0).seal(Data([1]), to: key)) {
            guard case CryptoError.keyAlgorithmMismatch = $0 else { return XCTFail("Unexpected error: \($0)") }
        }
    }

    func testOpeningNeedsThePrivateKey() throws {
        try skipIfHPKEIsNotAvailable()
        let hpke = try HPKEEncryption(algorithm: .hpke3)
        let privateKey = JWK.testingCurve25519KPair
        let sealed = try hpke.seal(Data([1]), to: privateKey.publicKey)

        XCTAssertThrowsError(try hpke.open(sealed.ciphertext, encapsulatedKey: sealed.encapsulatedKey, using: privateKey.publicKey)) {
            guard case JWK.Error.missingDComponent = $0 else { return XCTFail("Unexpected error: \($0)") }
        }
    }

    func testOnlyHPKEAlgorithmsAreAccepted() {
        for algorithm in [KeyManagementAlgorithm.ecdhES, .ecdhESA256KW, .rsaOAEP256, .direct, .a256KW] {
            XCTAssertThrowsError(try HPKEEncryption(algorithm: algorithm)) {
                guard case CryptoError.algorithmNotSupported(alg: algorithm.rawValue) = $0 else {
                    return XCTFail("Unexpected error: \($0)")
                }
            }
        }
    }
}
