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
@testable import JSONWebAlgorithms
import JSONWebKey
import XCTest

/// Tests for ML-DSA-65 and ML-DSA-87 signing and verifying, [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html).
///
/// Every test runs for both parameter sets. On Apple platforms older than version 26 the tests are skipped,
/// the operating system has no ML-DSA there.
final class MLDSATests: XCTestCase {

    /// `Crypto` has a `CryptoError` of its own, this is the one of this library.
    private typealias JWAError = JSONWebAlgorithms.CryptoError

    /// One parameter set with a freshly generated key pair and the sizes FIPS 204 gives it.
    private struct ParameterSetCase {
        let algorithm: SigningAlgorithm
        let key: JWK
        let publicKeySize: Int
        let signatureSize: Int

        var signer: Signer { algorithm.cryptoSigner! }
        var verifier: Verifier { algorithm.cryptoVerifier! }
    }

    private let payload = Data("Test".utf8)

    private func parameterSets() throws -> [ParameterSetCase] {
        guard #available(iOS 26.0, macOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *) else {
            throw XCTSkip("ML-DSA needs version 26 of the Apple operating systems")
        }
        return [
            ParameterSetCase(
                algorithm: .MLDSA65,
                key: try MLDSA65.PrivateKey().jwkRepresentation,
                publicKeySize: 1952,
                signatureSize: 3309
            ),
            ParameterSetCase(
                algorithm: .MLDSA87,
                key: try MLDSA87.PrivateKey().jwkRepresentation,
                publicKeySize: 2592,
                signatureSize: 4627
            )
        ]
    }

    // MARK: - Algorithm registry

    func testAlgorithmNamesAreTheRegisteredOnes() {
        XCTAssertEqual(SigningAlgorithm.MLDSA65.rawValue, "ML-DSA-65")
        XCTAssertEqual(SigningAlgorithm.MLDSA87.rawValue, "ML-DSA-87")
        XCTAssertEqual(SigningAlgorithm(rawValue: "ML-DSA-65"), .MLDSA65)
        XCTAssertEqual(SigningAlgorithm(rawValue: "ML-DSA-87"), .MLDSA87)
        XCTAssertEqual(SigningAlgorithm.MLDSA65.cryptoSigner?.algorithm, "ML-DSA-65")
        XCTAssertEqual(SigningAlgorithm.MLDSA65.cryptoVerifier?.algorithm, "ML-DSA-65")
        XCTAssertEqual(SigningAlgorithm.MLDSA87.cryptoSigner?.algorithm, "ML-DSA-87")
        XCTAssertEqual(SigningAlgorithm.MLDSA87.cryptoVerifier?.algorithm, "ML-DSA-87")
    }

    func testMLDSA44IsNotSupported() {
        XCTAssertNil(SigningAlgorithm(rawValue: "ML-DSA-44"))
    }

    // MARK: - Sign and verify

    func testSignThenVerifyPasses() throws {
        for set in try parameterSets() {
            let signature = try set.signer.sign(data: payload, key: set.key)

            XCTAssertEqual(signature.count, set.signatureSize, set.algorithm.rawValue)
            XCTAssertTrue(
                try set.verifier.verify(data: payload, signature: signature, key: set.key),
                set.algorithm.rawValue
            )
        }
    }

    func testVerifiesWithThePublicKeyAlone() throws {
        for set in try parameterSets() {
            let signature = try set.signer.sign(data: payload, key: set.key)
            let publicKey = set.key.publicKey

            XCTAssertNil(publicKey.priv)
            XCTAssertTrue(
                try set.verifier.verify(data: payload, signature: signature, key: publicKey),
                set.algorithm.rawValue
            )
        }
    }

    func testSignsWithTheSeedAlone() throws {
        for set in try parameterSets() {
            var seedOnly = set.key
            seedOnly.pub = nil
            let signature = try set.signer.sign(data: payload, key: seedOnly)

            XCTAssertTrue(
                try set.verifier.verify(data: payload, signature: signature, key: set.key),
                set.algorithm.rawValue
            )
        }
    }

    func testSignaturesAreRandomised() throws {
        for set in try parameterSets() {
            let first = try set.signer.sign(data: payload, key: set.key)
            let second = try set.signer.sign(data: payload, key: set.key)

            XCTAssertNotEqual(first, second, set.algorithm.rawValue)
        }
    }

    func testTamperedPayloadFailsVerification() throws {
        for set in try parameterSets() {
            let signature = try set.signer.sign(data: payload, key: set.key)

            XCTAssertFalse(
                try set.verifier.verify(data: Data("Tesu".utf8), signature: signature, key: set.key),
                set.algorithm.rawValue
            )
        }
    }

    func testTamperedSignatureFailsVerification() throws {
        for set in try parameterSets() {
            var signature = try set.signer.sign(data: payload, key: set.key)
            signature[signature.count / 2] ^= 0x01

            XCTAssertFalse(
                try set.verifier.verify(data: payload, signature: signature, key: set.key),
                set.algorithm.rawValue
            )
        }
    }

    func testSignatureOfAnotherKeyFailsVerification() throws {
        for (set, other) in zip(try parameterSets(), try parameterSets()) {
            let signature = try set.signer.sign(data: payload, key: other.key)

            XCTAssertFalse(
                try set.verifier.verify(data: payload, signature: signature, key: set.key),
                set.algorithm.rawValue
            )
        }
    }

    // MARK: - Key rules

    func testSeedThatIsNot32BytesThrows() throws {
        for set in try parameterSets() {
            for size in [0, 31, 33] {
                var key = set.key
                key.pub = nil
                key.priv = Data(repeating: 1, count: size)

                XCTAssertThrowsError(try set.signer.sign(data: payload, key: key)) {
                    guard case .notValidPrivateKey? = $0 as? JWAError else {
                        return XCTFail("\(set.algorithm.rawValue) seed of \(size) bytes: \($0)")
                    }
                }
            }
        }
    }

    func testSigningWithoutSeedThrows() throws {
        for set in try parameterSets() {
            XCTAssertThrowsError(try set.signer.sign(data: payload, key: set.key.publicKey)) {
                guard case .notValidPrivateKey? = $0 as? JWAError else {
                    return XCTFail("\(set.algorithm.rawValue): \($0)")
                }
            }
        }
    }

    func testPubThatIsNotThePublicKeyOfTheSeedThrows() throws {
        for (set, other) in zip(try parameterSets(), try parameterSets()) {
            var key = set.key
            key.pub = other.key.pub

            XCTAssertThrowsError(try set.signer.sign(data: payload, key: key)) {
                guard case .notValidPublicKey? = $0 as? JWAError else {
                    return XCTFail("\(set.algorithm.rawValue): \($0)")
                }
            }
        }
    }

    func testPubOfTheRightSizeThatIsNotAPublicKeyThrows() throws {
        for set in try parameterSets() {
            var key = set.key
            key.pub = Data(repeating: 0xFF, count: set.publicKeySize)

            XCTAssertThrowsError(try set.signer.sign(data: payload, key: key)) {
                guard case .notValidPublicKey? = $0 as? JWAError else {
                    return XCTFail("\(set.algorithm.rawValue): \($0)")
                }
            }
        }
    }

    func testPubOfTheWrongSizeThrows() throws {
        for set in try parameterSets() {
            var key = set.key
            key.pub = set.key.pub?.dropLast()

            XCTAssertThrowsError(try set.signer.sign(data: payload, key: key)) {
                guard case .notValidPublicKey? = $0 as? JWAError else {
                    return XCTFail("\(set.algorithm.rawValue) signing: \($0)")
                }
            }
            XCTAssertThrowsError(try set.verifier.verify(data: payload, signature: Data(), key: key)) {
                guard case .notValidPublicKey? = $0 as? JWAError else {
                    return XCTFail("\(set.algorithm.rawValue) verifying: \($0)")
                }
            }
        }
    }

    func testVerifyingWithoutPubOrWithoutKeyThrows() throws {
        for set in try parameterSets() {
            var seedOnly = set.key
            seedOnly.pub = nil

            for key in [seedOnly, nil] {
                XCTAssertThrowsError(try set.verifier.verify(data: payload, signature: Data(), key: key)) {
                    guard case .notValidPublicKey? = $0 as? JWAError else {
                        return XCTFail("\(set.algorithm.rawValue): \($0)")
                    }
                }
            }
        }
    }

    func testKeyOfTheOtherParameterSetThrows() throws {
        let sets = try parameterSets()
        for (set, other) in zip(sets, sets.reversed()) {
            XCTAssertThrowsError(try set.signer.sign(data: payload, key: other.key)) {
                guard case let .keyAlgorithmMismatch(expected, found)? = $0 as? JWAError else {
                    return XCTFail("\(set.algorithm.rawValue) signing: \($0)")
                }
                XCTAssertEqual(expected, set.algorithm.rawValue)
                XCTAssertEqual(found, other.algorithm.rawValue)
            }
            XCTAssertThrowsError(try set.verifier.verify(data: payload, signature: Data(), key: other.key)) {
                guard case .keyAlgorithmMismatch? = $0 as? JWAError else {
                    return XCTFail("\(set.algorithm.rawValue) verifying: \($0)")
                }
            }
        }
    }

    func testKeyWithoutAlgThrows() throws {
        for set in try parameterSets() {
            var key = set.key
            key.algorithm = nil

            XCTAssertThrowsError(try set.signer.sign(data: payload, key: key)) {
                guard case let .keyAlgorithmMismatch(_, found)? = $0 as? JWAError else {
                    return XCTFail("\(set.algorithm.rawValue): \($0)")
                }
                XCTAssertNil(found)
            }
        }
    }

    func testKeyThatIsNotAKPThrows() throws {
        for set in try parameterSets() {
            var key = set.key
            key.keyType = .octetKeyPair

            XCTAssertThrowsError(try set.signer.sign(data: payload, key: key)) {
                guard case .notValidPrivateKey? = $0 as? JWAError else {
                    return XCTFail("\(set.algorithm.rawValue) signing: \($0)")
                }
            }
            XCTAssertThrowsError(try set.verifier.verify(data: payload, signature: Data(), key: key)) {
                guard case .notValidPublicKey? = $0 as? JWAError else {
                    return XCTFail("\(set.algorithm.rawValue) verifying: \($0)")
                }
            }
        }
    }

    // MARK: - Native keys

    func testPrivateKeyBecomesAnAKPKeyWithTheSeed() throws {
        for set in try parameterSets() {
            XCTAssertEqual(set.key.keyType, .algorithmKeyPair)
            XCTAssertEqual(set.key.algorithm, set.algorithm.rawValue)
            XCTAssertEqual(set.key.pub?.count, set.publicKeySize)
            XCTAssertEqual(set.key.priv?.count, 32)
        }
    }

    func testPublicKeyBecomesAnAKPKeyWithoutPriv() throws {
        guard #available(iOS 26.0, macOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *) else {
            throw XCTSkip("ML-DSA needs version 26 of the Apple operating systems")
        }
        let privateKey65 = try MLDSA65.PrivateKey()
        let privateKey87 = try MLDSA87.PrivateKey()

        for (jwk, algorithm, pub) in [
            (privateKey65.publicKey.jwk, "ML-DSA-65", privateKey65.publicKey.rawRepresentation),
            (privateKey87.publicKey.jwk, "ML-DSA-87", privateKey87.publicKey.rawRepresentation)
        ] {
            XCTAssertEqual(jwk.keyType, .algorithmKeyPair)
            XCTAssertEqual(jwk.algorithm, algorithm)
            XCTAssertEqual(jwk.pub, pub)
            XCTAssertNil(jwk.priv)
        }
    }

    func testSameSeedGivesTheSameKey() throws {
        guard #available(iOS 26.0, macOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *) else {
            throw XCTSkip("ML-DSA needs version 26 of the Apple operating systems")
        }
        let seed = Data(0..<32)
        let first = try MLDSA65.PrivateKey(seedRepresentation: seed, publicKey: nil).jwk
        let second = try MLDSA65.PrivateKey(seedRepresentation: seed, publicKey: nil).jwk

        XCTAssertEqual(first, second)
        XCTAssertEqual(first.priv, seed)
    }
}
