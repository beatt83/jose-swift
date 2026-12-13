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
@testable import JSONWebKey
import XCTest

/// Tests for importing ML-DSA keys from PEM ([RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html)).
///
/// The PEM keys were made with OpenSSL 3.6 from the seed of 32 zero bytes, the same key that the examples of
/// [RFC 9964, appendix A.1](https://www.rfc-editor.org/rfc/rfc9964.html#appendix-A.1) use. The thumbprints
/// expected here are the `kid` values of those examples.
///
///     openssl genpkey -algorithm ML-DSA-65 -pkeyopt hexseed:<64 zeros> \
///         -provparam ml-dsa.output_formats=<seed-only | priv-only | seed-priv>
///     openssl pkey -pubout
final class JWKMLDSAPEMTests: XCTestCase {

    private let thumbprint65 = "Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM"
    private let thumbprint87 = "tRn1JNIkgMsABVQBlXeDHxAIcclh-2IX0UdDEzPt5XU"
    private let seed = Data(repeating: 0, count: 32)

    private var hasMLDSA: Bool {
        if #available(iOS 26.0, macOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *) { return true }
        return false
    }

    // MARK: - Public keys

    func testPublicKeyBecomesAnAKPKey() throws {
        for (pem, algorithm, size, thumbprint) in [
            (Self.publicKey65, "ML-DSA-65", 1952, thumbprint65),
            (Self.publicKey87, "ML-DSA-87", 2592, thumbprint87)
        ] {
            let jwk = try JWK(pem: pem)

            XCTAssertEqual(jwk.keyType, .algorithmKeyPair, algorithm)
            XCTAssertEqual(jwk.algorithm, algorithm)
            XCTAssertEqual(jwk.pub?.count, size, algorithm)
            XCTAssertNil(jwk.priv, algorithm)
            XCTAssertEqual(try jwk.thumbprint(), thumbprint, algorithm)
        }
    }

    // MARK: - Private keys

    func testPrivateKeyWithTheSeedBecomesAnAKPKeyWithTheSeed() throws {
        for (pem, algorithm) in [(Self.seedOnly65, "ML-DSA-65"), (Self.seedOnly87, "ML-DSA-87")] {
            let jwk = try JWK(pem: pem)

            XCTAssertEqual(jwk.keyType, .algorithmKeyPair, algorithm)
            XCTAssertEqual(jwk.algorithm, algorithm)
            XCTAssertEqual(jwk.priv, seed, algorithm)
        }
    }

    func testPubOfAPrivateKeyIsDerivedFromTheSeed() throws {
        guard hasMLDSA else {
            // Without ML-DSA in the operating system there is nothing to derive it with.
            XCTAssertNil(try JWK(pem: Self.seedOnly65).pub)
            XCTAssertNil(try JWK(pem: Self.seedOnly87).pub)
            return
        }
        for (privatePEM, publicPEM, thumbprint) in [
            (Self.seedOnly65, Self.publicKey65, thumbprint65),
            (Self.seedOnly87, Self.publicKey87, thumbprint87)
        ] {
            let jwk = try JWK(pem: privatePEM)

            XCTAssertEqual(jwk.pub, try JWK(pem: publicPEM).pub)
            XCTAssertEqual(try jwk.thumbprint(), thumbprint)
        }
    }

    func testPrivateKeyWithSeedAndExpandedKeyGivesTheSameKeyAsTheSeedAlone() throws {
        XCTAssertEqual(try JWK(pem: Self.seedAndExpanded65), try JWK(pem: Self.seedOnly65))
    }

    func testPrivateKeyWithOnlyTheExpandedKeyThrows() {
        XCTAssertThrowsError(try JWK(pem: Self.expandedOnly65)) {
            XCTAssertEqual($0 as? JWK.Error, .pemExpandedPrivateKeyNotSupported)
        }
    }

    func testMLDSA44KeyThrows() {
        XCTAssertThrowsError(try JWK(pem: Self.seedOnly44)) {
            XCTAssertEqual($0 as? JWK.Error, .pemDecodingError)
        }
    }

    // MARK: - Using the imported keys

    func testImportedPrivateKeySignsAndImportedPublicKeyVerifies() throws {
        guard hasMLDSA else {
            throw XCTSkip("ML-DSA needs version 26 of the Apple operating systems")
        }
        let payload = Data("Test".utf8)
        for (privatePEM, publicPEM, algorithm) in [
            (Self.seedOnly65, Self.publicKey65, SigningAlgorithm.MLDSA65),
            (Self.seedAndExpanded65, Self.publicKey65, SigningAlgorithm.MLDSA65),
            (Self.seedOnly87, Self.publicKey87, SigningAlgorithm.MLDSA87)
        ] {
            let signature = try XCTUnwrap(algorithm.cryptoSigner).sign(data: payload, key: JWK(pem: privatePEM))

            XCTAssertTrue(
                try XCTUnwrap(algorithm.cryptoVerifier)
                    .verify(data: payload, signature: signature, key: JWK(pem: publicPEM)),
                algorithm.rawValue
            )
        }
    }
}

// MARK: - PEM keys

private extension JWKMLDSAPEMTests {

    static let seedOnly44 = """
    -----BEGIN PRIVATE KEY-----
    MDQCAQAwCwYJYIZIAWUDBAMRBCKAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
    AAAAAAAA
    -----END PRIVATE KEY-----
    """

    static let seedOnly65 = """
    -----BEGIN PRIVATE KEY-----
    MDQCAQAwCwYJYIZIAWUDBAMSBCKAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
    AAAAAAAA
    -----END PRIVATE KEY-----
    """

    static let seedOnly87 = """
    -----BEGIN PRIVATE KEY-----
    MDQCAQAwCwYJYIZIAWUDBAMTBCKAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
    AAAAAAAA
    -----END PRIVATE KEY-----
    """

    static let publicKey65 = """
    -----BEGIN PUBLIC KEY-----
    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
    b7MltSbq
    -----END PUBLIC KEY-----
    """

    static let publicKey87 = """
    -----BEGIN PUBLIC KEY-----
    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
    Pam8XbG1Ud+5Hps0PStXt2NDlobUow==
    -----END PUBLIC KEY-----
    """

    static let seedAndExpanded65 = """
    -----BEGIN PRIVATE KEY-----
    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
    KyQlPne7UzntzuTeClPzfpyg
    -----END PRIVATE KEY-----
    """

    static let expandedOnly65 = """
    -----BEGIN PRIVATE KEY-----
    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
    gFPw5tygHmB2piskJT53u1M57c7k3gpT836coA==
    -----END PRIVATE KEY-----
    """
}
