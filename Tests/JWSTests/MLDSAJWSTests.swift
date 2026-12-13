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
import JSONWebKey
@testable import JSONWebSignature
import Tools
import XCTest

/// Tests for JWS signed with ML-DSA-65 and ML-DSA-87, [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html).
///
/// Every test runs for both parameter sets. On Apple platforms older than version 26 the tests are skipped,
/// the operating system has no ML-DSA there.
final class MLDSAJWSTests: XCTestCase {

    private struct ParameterSetCase {
        let algorithm: SigningAlgorithm
        /// The AKP key with the seed.
        let key: JWK
        /// The 32 byte seed.
        let rawPrivateKey: Data
        /// The encoded public key.
        let rawPublicKey: Data
    }

    private let payload = Data(#"{"iss":"joe"}"#.utf8)

    private func parameterSets() throws -> [ParameterSetCase] {
        guard #available(iOS 26.0, macOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *) else {
            throw XCTSkip("ML-DSA needs version 26 of the Apple operating systems")
        }
        let key65 = try MLDSA65.PrivateKey()
        let key87 = try MLDSA87.PrivateKey()
        return [
            ParameterSetCase(
                algorithm: .MLDSA65,
                key: key65.jwkRepresentation,
                rawPrivateKey: key65.seedRepresentation,
                rawPublicKey: key65.publicKey.rawRepresentation
            ),
            ParameterSetCase(
                algorithm: .MLDSA87,
                key: key87.jwkRepresentation,
                rawPrivateKey: key87.seedRepresentation,
                rawPublicKey: key87.publicKey.rawRepresentation
            )
        ]
    }

    // MARK: - Algorithm of the key

    func testAKPKeyResolvesItsAlgorithmFromAlg() throws {
        let pub = Data(repeating: 1, count: 8)
        XCTAssertEqual(
            try JWK(keyType: .algorithmKeyPair, algorithm: "ML-DSA-65", pub: pub).signingAlgorithm(),
            .MLDSA65
        )
        XCTAssertEqual(
            try JWK(keyType: .algorithmKeyPair, algorithm: "ML-DSA-87", pub: pub).signingAlgorithm(),
            .MLDSA87
        )
    }

    func testAKPKeyWithoutAlgOrWithAnotherAlgHasNoSigningAlgorithm() {
        let pub = Data(repeating: 1, count: 8)
        for algorithm in [nil, "ML-DSA-44", "ES256", "EdDSA"] {
            let key = JWK(keyType: .algorithmKeyPair, algorithm: algorithm, pub: pub)
            XCTAssertThrowsError(try key.signingAlgorithm(), algorithm ?? "no alg") {
                guard case .unsupportedAlgorithm? = $0 as? JWS.JWSError else {
                    return XCTFail("\(algorithm ?? "no alg"): \($0)")
                }
            }
        }
    }

    // MARK: - Compact serialization

    func testCompactSignedWithHeaderVerifies() throws {
        for set in try parameterSets() {
            let jws = try JWS(
                payload: payload,
                protectedHeader: DefaultJWSHeaderImpl(algorithm: set.algorithm),
                key: set.key
            )
            let header = try XCTUnwrap(
                JSONSerialization.jsonObject(with: jws.protectedHeaderData) as? [String: String]
            )
            XCTAssertEqual(header["alg"], set.algorithm.rawValue)

            let parsed = try JWS(jwsString: jws.compactSerialization)
            XCTAssertEqual(parsed.protectedHeader.algorithm, set.algorithm)
            XCTAssertEqual(parsed.payload, payload)
            XCTAssertTrue(try parsed.verify(key: set.key.publicKey), set.algorithm.rawValue)
        }
    }

    func testAlgorithmIsTakenFromTheKeyWhenNoHeaderIsGiven() throws {
        for set in try parameterSets() {
            let jws = try JWS(payload: payload, key: set.key)

            XCTAssertEqual(jws.protectedHeader.algorithm, set.algorithm)
            XCTAssertTrue(try jws.verify(key: set.key.publicKey), set.algorithm.rawValue)
        }
    }

    func testSignsAndVerifiesWithNativeKeys() throws {
        guard #available(iOS 26.0, macOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *) else {
            throw XCTSkip("ML-DSA needs version 26 of the Apple operating systems")
        }
        let key65 = try MLDSA65.PrivateKey()
        let jws65 = try JWS(payload: payload, key: key65)
        XCTAssertEqual(jws65.protectedHeader.algorithm, .MLDSA65)
        XCTAssertTrue(try jws65.verify(key: key65.publicKey))

        let key87 = try MLDSA87.PrivateKey()
        let jws87 = try JWS(payload: payload, key: key87)
        XCTAssertEqual(jws87.protectedHeader.algorithm, .MLDSA87)
        XCTAssertTrue(try jws87.verify(key: key87.publicKey))
    }

    func testSignsAndVerifiesWithRawDataKeys() throws {
        for set in try parameterSets() {
            let jws = try JWS(
                payload: payload,
                protectedHeader: DefaultJWSHeaderImpl(algorithm: set.algorithm),
                key: set.rawPrivateKey
            )

            XCTAssertTrue(try jws.verify(key: set.rawPublicKey), set.algorithm.rawValue)
            XCTAssertTrue(try jws.verify(key: set.key.publicKey), set.algorithm.rawValue)
        }
    }

    func testTamperedPayloadFailsVerification() throws {
        for set in try parameterSets() {
            let parts = try JWS(payload: payload, key: set.key).compactSerialization.components(separatedBy: ".")
            let tampered = parts[0] + "." + Base64URL.encode(Data(#"{"iss":"eve"}"#.utf8)) + "." + parts[2]

            XCTAssertFalse(
                try JWS(jwsString: tampered).verify(key: set.key.publicKey),
                set.algorithm.rawValue
            )
        }
    }

    func testAnotherKeyOfTheSameParameterSetFailsVerification() throws {
        for (set, other) in zip(try parameterSets(), try parameterSets()) {
            let jws = try JWS(payload: payload, key: set.key)

            XCTAssertFalse(try jws.verify(key: other.key.publicKey), set.algorithm.rawValue)
        }
    }

    // MARK: - Header and key disagree

    func testVerifyingWithAKeyOfTheOtherParameterSetThrows() throws {
        let sets = try parameterSets()
        for (set, other) in zip(sets, sets.reversed()) {
            let jws = try JWS(payload: payload, key: set.key)

            XCTAssertThrowsError(try jws.verify(key: other.key.publicKey), set.algorithm.rawValue) {
                guard case let .keyAlgorithmAndHeaderAlgorithmAreNotEqual(header, key)? = $0 as? JWS.JWSError else {
                    return XCTFail("\(set.algorithm.rawValue): \($0)")
                }
                XCTAssertEqual(header, set.algorithm.rawValue)
                XCTAssertEqual(key, other.algorithm.rawValue)
            }
        }
    }

    func testSigningWithAKeyOfTheOtherParameterSetThrows() throws {
        let sets = try parameterSets()
        for (set, other) in zip(sets, sets.reversed()) {
            XCTAssertThrowsError(
                try JWS(
                    payload: payload,
                    protectedHeader: DefaultJWSHeaderImpl(algorithm: set.algorithm),
                    key: other.key
                ),
                set.algorithm.rawValue
            )
        }
    }

    func testMLDSAHeaderWithAnEllipticCurveKeyThrows() throws {
        for set in try parameterSets() {
            let ecKey = P256.Signing.PrivateKey()
            let jws = try JWS(payload: payload, key: set.key)

            XCTAssertThrowsError(try jws.verify(key: ecKey.publicKey), set.algorithm.rawValue)
            XCTAssertThrowsError(
                try JWS(
                    payload: payload,
                    protectedHeader: DefaultJWSHeaderImpl(algorithm: set.algorithm),
                    key: ecKey
                ),
                set.algorithm.rawValue
            )
        }
    }

    func testEllipticCurveHeaderWithAnMLDSAKeyThrows() throws {
        for set in try parameterSets() {
            let jws = try JWS(payload: payload, key: P256.Signing.PrivateKey())

            XCTAssertThrowsError(try jws.verify(key: set.key.publicKey), set.algorithm.rawValue)
            XCTAssertThrowsError(
                try JWS(
                    payload: payload,
                    protectedHeader: DefaultJWSHeaderImpl(algorithm: .ES256),
                    key: set.key
                ),
                set.algorithm.rawValue
            )
        }
    }

    // MARK: - JSON serialization

    func testFlattenedJSONSignsAndVerifies() throws {
        for set in try parameterSets() {
            let jws: Data = try JWS.jsonSerializationFlattened(payload: payload, key: set.key)
            let flattened = try JSONDecoder()
                .decode(JWSJsonFlattened<DefaultJWSHeaderImpl, DefaultJWSHeaderImpl>.self, from: jws)

            XCTAssertEqual(flattened.protectedHeader?.algorithm, set.algorithm)
            XCTAssertTrue(try JWS.verify(jwsJson: jws, key: set.key.publicKey), set.algorithm.rawValue)
        }
    }

    /// A post-quantum and a classical signature over the same payload, the way a hybrid deployment signs.
    func testJSONWithAnMLDSAAndAnEllipticCurveSignatureVerifiesWithBoth() throws {
        for set in try parameterSets() {
            let ecKey = P256.Signing.PrivateKey()
            let jws: Data = try JWS.jsonSerialization(payload: payload, keys: [set.key, ecKey])

            XCTAssertTrue(try JWS.verify(jwsJson: jws, key: set.key.publicKey), set.algorithm.rawValue)
            XCTAssertTrue(try JWS.verify(jwsJson: jws, key: ecKey.publicKey), set.algorithm.rawValue)
            XCTAssertTrue(
                try JWS.verify(
                    jwsJson: jws,
                    keys: [set.key.publicKey, ecKey.publicKey] as [KeyRepresentable],
                    allNeedToVerify: true
                ),
                set.algorithm.rawValue
            )
        }
    }

    func testJSONWithBothParameterSetsNeedsBothKeysWhenAllNeedToVerify() throws {
        let sets = try parameterSets()
        let stranger = try parameterSets()[0]
        let jws: Data = try JWS.jsonSerialization(payload: payload, keys: sets.map(\.key))

        XCTAssertTrue(
            try JWS.verify(jwsJson: jws, keys: sets.map(\.key.publicKey), allNeedToVerify: true)
        )
        XCTAssertFalse(
            try JWS.verify(
                jwsJson: jws,
                keys: [sets[1].key.publicKey, stranger.key.publicKey],
                allNeedToVerify: true
            )
        )
    }
}
