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

import CryptoKeys
import Foundation
import JSONWebAlgorithms
import JSONWebKey
import JSONWebSignature
import XCTest

final class JWSRoleKeyTests: XCTestCase {
    private let payload = Data("The quick brown fox jumps over the lazy dog".utf8)

    func testAKeyThatSignsItselfSignsAJWSThatVerifiesWithItsPublicJWK() throws {
        let key = HeldP256Key()

        let jws = try JWS(payload: payload, protectedHeader: DefaultJWSHeaderImpl(algorithm: .ES256), key: key)

        XCTAssertEqual(key.signCalls, 1)
        XCTAssertEqual(jws.signature.count, 64)
        XCTAssertTrue(try jws.verify(key: try key.jwk))
        XCTAssertTrue(try JWS(jwsString: jws.compactSerialization).verify(key: try key.jwk))
    }

    func testTheAlgorithmOfAKeyThatSignsItselfComesFromItsPublicPart() throws {
        let key = HeldP256Key()

        let jws = try JWS(payload: payload, key: key)

        XCTAssertEqual(jws.protectedHeader.algorithm, .ES256)
        XCTAssertEqual(key.signCalls, 1)
        XCTAssertTrue(try jws.verify(key: try key.jwk))
    }

    func testThePublicKeyOfAKeyThatSignsItselfVerifiesAsItselfAJWS() throws {
        let key = HeldP256Key()
        let jws = try JWS(payload: payload, protectedHeader: DefaultJWSHeaderImpl(algorithm: .ES256), key: key)

        let otherJWS = try JWS(payload: payload, protectedHeader: DefaultJWSHeaderImpl(algorithm: .ES256), key: HeldP256Key())

        XCTAssertTrue(try jws.verify(key: key.publicKey))
        XCTAssertFalse(try otherJWS.verify(key: key.publicKey))
        XCTAssertEqual(key.publicKey.verifyCalls, 2)
    }

    func testAMACKeySignsAndVerifiesAnHS256JWS() throws {
        let key = HeldHMACKey()

        let jws = try JWS(payload: payload, protectedHeader: DefaultJWSHeaderImpl(algorithm: .HS256), key: key)
        let otherJWS = try JWS(payload: payload, protectedHeader: DefaultJWSHeaderImpl(algorithm: .HS256), key: HeldHMACKey())

        XCTAssertEqual(jws.signature.count, 32)
        XCTAssertTrue(try JWS(jwsString: jws.compactSerialization).verify(key: key))
        XCTAssertFalse(try otherJWS.verify(key: key))
        XCTAssertTrue(try jws.verify(key: JWK(keyType: .octetSequence, key: key.secret.withUnsafeBytes { Data($0) })))
        XCTAssertEqual(key.macCalls, 1)
        XCTAssertEqual(key.checkCalls, 2)
    }

    func testAKeyThatSignsItselfSignsAndVerifiesJSONSerializations() throws {
        let key = HeldP256Key()
        let other = JWK.testingES256Pair

        let json = try JWS.jsonSerialization(payload: payload, keys: [key, other])

        XCTAssertEqual(key.signCalls, 1)
        XCTAssertTrue(try JWS.verify(jwsJson: json, key: key.publicKey))
        XCTAssertTrue(try JWS.verify(jwsJson: json, keys: [key.publicKey, other], allNeedToVerify: true))
        XCTAssertGreaterThan(key.publicKey.verifyCalls, 0)
    }

    func testAKeyThatSignsItselfIsRefusedForAnotherAlgorithmWithoutBeingCalled() throws {
        let key = HeldP256Key()

        XCTAssertThrowsError(
            try JWS(payload: payload, protectedHeader: DefaultJWSHeaderImpl(algorithm: .ES384), key: key)
        )
        XCTAssertEqual(key.signCalls, 0)
    }
}
