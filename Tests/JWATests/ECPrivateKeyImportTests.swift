/*
 * Copyright 2026 Gonçalo Frade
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

/// An EC private JWK is turned into a CryptoKit key from `x`, `y` and `d` together when it has all
/// three, and from `d` alone otherwise. Both routes must give the same key.
final class ECPrivateKeyImportTests: XCTestCase {

    private let message = Data("The quick brown fox jumps over the lazy dog".utf8)

    // MARK: Signing

    func testES256SignsWithFullKeyAndWithScalarOnly() throws {
        let full = P256.Signing.PrivateKey().jwkRepresentation
        try assertBothShapesSign(full, signer: ES256Signer(), verifier: ES256Verifier())
    }

    func testES384SignsWithFullKeyAndWithScalarOnly() throws {
        let full = P384.Signing.PrivateKey().jwkRepresentation
        try assertBothShapesSign(full, signer: ES384Signer(), verifier: ES384Verifier())
    }

    func testES512SignsWithFullKeyAndWithScalarOnly() throws {
        let full = P521.Signing.PrivateKey().jwkRepresentation
        try assertBothShapesSign(full, signer: ES512Signer(), verifier: ES521Verifier())
    }

    func testSignatureComesFromScalarWhenCoordinatesBelongToAnotherKey() throws {
        let real = P256.Signing.PrivateKey().jwkRepresentation
        let other = P256.Signing.PrivateKey().jwkRepresentation
        var mismatched = real
        mismatched.x = other.x
        mismatched.y = other.y

        let signature = try ES256Signer().sign(data: message, key: mismatched)

        XCTAssertTrue(try ES256Verifier().verify(data: message, signature: signature, key: real.publicOnly))
        XCTAssertFalse(try ES256Verifier().verify(data: message, signature: signature, key: other.publicOnly))
    }

    func testSignsWhenCoordinatesHaveTheWrongSize() throws {
        let real = P256.Signing.PrivateKey().jwkRepresentation
        var malformed = real
        malformed.x = real.x.map { $0.dropFirst() }
        malformed.y = Data()

        let signature = try ES256Signer().sign(data: message, key: malformed)

        XCTAssertTrue(try ES256Verifier().verify(data: message, signature: signature, key: real.publicOnly))
    }

    func testSigningWithoutScalarStillFails() {
        let publicOnly = P256.Signing.PrivateKey().jwkRepresentation.publicOnly
        XCTAssertThrowsError(try ES256Signer().sign(data: message, key: publicOnly))
    }

    func testSigningWithScalarOfTheWrongSizeStillFails() {
        var key = P256.Signing.PrivateKey().jwkRepresentation
        key.d = Data(repeating: 1, count: 16)
        XCTAssertThrowsError(try ES256Signer().sign(data: message, key: key))
    }

    // MARK: Key conversion

    func testImportedKeyHasTheSamePublicKeyByBothRoutes() throws {
        let original = P256.Signing.PrivateKey()
        let full = original.jwkRepresentation

        let fromFull = try full.cryptoKitRepresentation(type: P256.Signing.PrivateKey.self)
        let fromScalar = try full.scalarOnly.cryptoKitRepresentation(type: P256.Signing.PrivateKey.self)

        XCTAssertEqual(fromFull.rawRepresentation, original.rawRepresentation)
        XCTAssertEqual(fromScalar.rawRepresentation, original.rawRepresentation)
        XCTAssertEqual(fromFull.publicKey.rawRepresentation, original.publicKey.rawRepresentation)
        XCTAssertEqual(fromScalar.publicKey.rawRepresentation, original.publicKey.rawRepresentation)
    }

    // MARK: Key agreement

    func testP256KeyAgreementMatchesWithFullKeyAndWithScalarOnly() throws {
        try assertBothShapesAgree(
            P256.KeyAgreement.PrivateKey().jwkRepresentation,
            peer: P256.KeyAgreement.PrivateKey().jwkRepresentation
        )
    }

    func testP384KeyAgreementMatchesWithFullKeyAndWithScalarOnly() throws {
        try assertBothShapesAgree(
            P384.KeyAgreement.PrivateKey().jwkRepresentation,
            peer: P384.KeyAgreement.PrivateKey().jwkRepresentation
        )
    }

    func testP521KeyAgreementMatchesWithFullKeyAndWithScalarOnly() throws {
        try assertBothShapesAgree(
            P521.KeyAgreement.PrivateKey().jwkRepresentation,
            peer: P521.KeyAgreement.PrivateKey().jwkRepresentation
        )
    }

    // MARK: Helpers

    private func assertBothShapesSign(
        _ full: JWK,
        signer: Signer,
        verifier: Verifier,
        file: StaticString = #filePath,
        line: UInt = #line
    ) throws {
        let fromFull = try signer.sign(data: message, key: full)
        let fromScalar = try signer.sign(data: message, key: full.scalarOnly)

        XCTAssertTrue(
            try verifier.verify(data: message, signature: fromFull, key: full.publicOnly),
            "signature made with x, y and d",
            file: file, line: line
        )
        XCTAssertTrue(
            try verifier.verify(data: message, signature: fromScalar, key: full.publicOnly),
            "signature made with d alone",
            file: file, line: line
        )
    }

    private func assertBothShapesAgree(
        _ full: JWK,
        peer: JWK,
        file: StaticString = #filePath,
        line: UInt = #line
    ) throws {
        let expected = try XCTUnwrap(peer.keyAgreement, file: file, line: line)
            .sharedSecretFromKeyAgreement(publicKeyShare: full.publicOnly)
        let fromFull = try XCTUnwrap(full.keyAgreement, file: file, line: line)
            .sharedSecretFromKeyAgreement(publicKeyShare: peer.publicOnly)
        let fromScalar = try XCTUnwrap(full.scalarOnly.keyAgreement, file: file, line: line)
            .sharedSecretFromKeyAgreement(publicKeyShare: peer.publicOnly)

        XCTAssertEqual(fromFull, expected, "secret agreed with x, y and d", file: file, line: line)
        XCTAssertEqual(fromScalar, expected, "secret agreed with d alone", file: file, line: line)
    }
}

private extension JWK {
    /// The same key without its private scalar.
    var publicOnly: JWK {
        var key = self
        key.d = nil
        return key
    }

    /// The same private key without its public coordinates.
    var scalarOnly: JWK {
        var key = self
        key.x = nil
        key.y = nil
        return key
    }
}
