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

/// Checks this library against the JOSE examples of
/// [RFC 9964, appendix A.1](https://www.rfc-editor.org/rfc/rfc9964.html#appendix-A.1).
///
/// The examples were not produced by this library, so they show that its keys, thumbprints and signatures
/// are the ones another implementation of the RFC expects.
final class RFC9964Tests: XCTestCase {

    private func skipUnlessMLDSAIsAvailable() throws {
        guard #available(iOS 26.0, macOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *) else {
            throw XCTSkip("ML-DSA needs version 26 of the Apple operating systems")
        }
    }

    private func key(of vector: RFC9964Vector) throws -> JWK {
        try JSONDecoder().decode(JWK.self, from: Data(vector.privateJWK.utf8))
    }

    // These two tests need no ML-DSA, they run on every operating system version.

    func testExampleKeysDecode() throws {
        for vector in RFC9964Vector.all {
            let key = try key(of: vector)

            XCTAssertEqual(key.keyType, .algorithmKeyPair, vector.algorithm)
            XCTAssertEqual(key.algorithm, vector.algorithm)
            XCTAssertEqual(key.keyID, vector.keyID)
            XCTAssertEqual(key.priv, Data(repeating: 0, count: 32), vector.algorithm)
            XCTAssertEqual(key.pub, try Base64URL.decode(vector.publicKey), vector.algorithm)
            XCTAssertEqual(try key.signingAlgorithm().rawValue, vector.algorithm)
        }
    }

    func testThumbprintOfTheExampleKeysIsTheirKid() throws {
        for vector in RFC9964Vector.all {
            XCTAssertEqual(try key(of: vector).thumbprint(), vector.keyID, vector.algorithm)
            XCTAssertEqual(try key(of: vector).publicKey.thumbprint(), vector.keyID, vector.algorithm)
        }
    }

    func testTheSeedOfTheExampleKeysGivesTheirPublicKey() throws {
        try skipUnlessMLDSAIsAvailable()
        guard #available(iOS 26.0, macOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *) else { return }
        let seed = Data(repeating: 0, count: 32)

        XCTAssertEqual(
            try MLDSA65.PrivateKey(seedRepresentation: seed, publicKey: nil).jwk.pub,
            try Base64URL.decode(RFC9964Vector.mldsa65.publicKey)
        )
        XCTAssertEqual(
            try MLDSA87.PrivateKey(seedRepresentation: seed, publicKey: nil).jwk.pub,
            try Base64URL.decode(RFC9964Vector.mldsa87.publicKey)
        )
    }

    func testExampleJWSVerifies() throws {
        try skipUnlessMLDSAIsAvailable()
        for vector in RFC9964Vector.all {
            let jws = try JWS(jwsString: vector.jws)

            XCTAssertEqual(jws.protectedHeader.algorithm?.rawValue, vector.algorithm)
            XCTAssertEqual(jws.protectedHeader.keyID, vector.keyID)
            XCTAssertEqual(
                String(decoding: jws.payload, as: UTF8.self),
                "It\u{2019}s a dangerous business, Frodo, going out your door."
            )
            XCTAssertTrue(try jws.verify(key: key(of: vector).publicKey), vector.algorithm)
        }
    }

    func testExampleJWSWithAnotherPayloadFailsVerification() throws {
        try skipUnlessMLDSAIsAvailable()
        for vector in RFC9964Vector.all {
            let parts = vector.jws.components(separatedBy: ".")
            let tampered = parts[0] + "." + Base64URL.encode(Data("It is safe, Frodo.".utf8)) + "." + parts[2]

            XCTAssertFalse(
                try JWS(jwsString: tampered).verify(key: key(of: vector).publicKey),
                vector.algorithm
            )
        }
    }

    func testExampleJWSDoesNotVerifyWithTheKeyOfTheOtherExample() throws {
        try skipUnlessMLDSAIsAvailable()
        for (vector, other) in zip(RFC9964Vector.all, RFC9964Vector.all.reversed()) {
            XCTAssertThrowsError(
                try JWS(jwsString: vector.jws).verify(key: key(of: other).publicKey),
                vector.algorithm
            )
        }
    }

    func testJWSSignedWithTheExampleKeysVerifies() throws {
        try skipUnlessMLDSAIsAvailable()
        for vector in RFC9964Vector.all {
            let key = try key(of: vector)
            let jws = try JWS(payload: Data("payload".utf8), key: key)

            XCTAssertEqual(jws.protectedHeader.algorithm?.rawValue, vector.algorithm)
            XCTAssertTrue(
                try JWS(jwsString: jws.compactSerialization).verify(key: key.publicKey),
                vector.algorithm
            )
        }
    }
}
