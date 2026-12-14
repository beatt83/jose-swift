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

import Foundation
@testable import JSONWebAlgorithms
import JSONWebKey
import P256K
import XCTest

/// A secp256k1 public key becomes a JWK with both 32-byte coordinates, whether the key was made in
/// the compressed format (the default of secp256k1.swift) or the uncompressed one.
final class Secp256k1PublicKeyJWKTests: XCTestCase {

    private let payload = Data("Test".utf8)

    func testCompressedSigningPublicKeyHasBothCoordinates() throws {
        let privateKey = try P256K.Signing.PrivateKey(format: .compressed)
        XCTAssertEqual(privateKey.publicKey.dataRepresentation.count, 33)

        let jwk = privateKey.publicKey.jwkRepresentation

        XCTAssertEqual(jwk.x?.count, 32)
        XCTAssertEqual(jwk.y?.count, 32)
        XCTAssertEqual(jwk.x, privateKey.jwkRepresentation.x)
        XCTAssertEqual(jwk.y, privateKey.jwkRepresentation.y)
    }

    func testUncompressedSigningPublicKeyIsUnchanged() throws {
        let privateKey = try P256K.Signing.PrivateKey(format: .uncompressed)
        let raw = privateKey.publicKey.dataRepresentation

        let jwk = privateKey.publicKey.jwkRepresentation

        XCTAssertEqual(jwk.x, raw.dropFirst().prefix(32))
        XCTAssertEqual(jwk.y, raw.suffix(32))
    }

    func testCompressedKeyAgreementPublicKeyHasBothCoordinates() throws {
        let privateKey = try P256K.KeyAgreement.PrivateKey(format: .compressed)
        let uncompressed = try P256K.KeyAgreement.PrivateKey(dataRepresentation: privateKey.rawRepresentation, format: .uncompressed)

        let jwk = privateKey.publicKey.jwkRepresentation

        XCTAssertEqual(jwk.x?.count, 32)
        XCTAssertEqual(jwk.y?.count, 32)
        XCTAssertEqual(jwk.x, uncompressed.publicKey.jwkRepresentation.x)
        XCTAssertEqual(jwk.y, uncompressed.publicKey.jwkRepresentation.y)
    }

    func testCompressedKeyVerifiesES256K() throws {
        let privateKey = try P256K.Signing.PrivateKey()

        let signature = try ES256KSigner().sign(data: payload, key: privateKey.jwkRepresentation)

        XCTAssertTrue(try ES256KVerifier().verify(data: payload, signature: signature, key: privateKey.publicKey.jwkRepresentation))
    }
}
