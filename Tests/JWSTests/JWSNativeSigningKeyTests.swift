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
import Foundation
@testable import JSONWebAlgorithms
import JSONWebKey
@testable import JSONWebSignature
import XCTest

/// Native Ed25519 and ML-DSA private keys sign through a JWK that holds the key itself, so the
/// public key is not derived only to be thrown away.
final class JWSNativeSigningKeyTests: XCTestCase {

    private let payload = Data("The quick brown fox".utf8)

    func testEd25519SigningJWKHoldsTheKeyWithoutDerivingX() throws {
        let nativeKey = Curve25519.Signing.PrivateKey()

        let prepared = try prepareJWK(header: nil, key: nativeKey, isPrivate: true)

        XCTAssertNil(prepared.x)
        XCTAssertEqual(prepared.d, nativeKey.rawRepresentation)
        XCTAssertEqual(prepared.nativeKeys.get(Curve25519.Signing.PrivateKey.self)?.rawRepresentation, nativeKey.rawRepresentation)
        prepared.releaseNativeKey()
        XCTAssertNil(prepared.nativeKeys.get(Curve25519.Signing.PrivateKey.self))
    }

    func testEd25519NativeKeySignsAndItsPublicKeyVerifies() throws {
        let nativeKey = Curve25519.Signing.PrivateKey()

        let jws = try JWS(payload: payload, protectedHeader: DefaultJWSHeaderImpl(algorithm: .EdDSA), key: nativeKey)

        XCTAssertTrue(try JWS(jwsString: jws.compactSerialization).verify(key: nativeKey.publicKey))
        XCTAssertTrue(try JWS(jwsString: jws.compactSerialization).verify(key: nativeKey.publicKey.jwkRepresentation))
    }

    func testVerifyingWithAnEd25519PrivateKeyStillWorks() throws {
        let nativeKey = Curve25519.Signing.PrivateKey()

        let jws = try JWS(payload: payload, protectedHeader: DefaultJWSHeaderImpl(algorithm: .EdDSA), key: nativeKey)

        XCTAssertTrue(try JWS(jwsString: jws.compactSerialization).verify(key: nativeKey))
    }

    func testThePublicKeyOfAnEd25519NativeKeyJWKCannotSign() {
        let publicJWK = Curve25519.Signing.PrivateKey().jwk.publicKey
        XCTAssertThrowsError(
            try JWS(payload: payload, protectedHeader: DefaultJWSHeaderImpl(algorithm: .EdDSA), key: publicJWK)
        )
    }

    func testMLDSASigningJWKHoldsTheKeyWithoutDerivingPub() throws {
        guard #available(iOS 26.0, macOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *) else {
            throw XCTSkip("ML-DSA needs iOS 26, macOS 26 or later")
        }
        let key65 = try MLDSA65.PrivateKey()
        let prepared65 = try prepareJWK(header: nil, key: key65, isPrivate: true)
        XCTAssertNil(prepared65.pub)
        XCTAssertEqual(prepared65.priv, key65.seedRepresentation)
        XCTAssertEqual(prepared65.algorithm, SigningAlgorithm.MLDSA65.rawValue)
        XCTAssertNotNil(prepared65.nativeKeys.get(MLDSA65.PrivateKey.self))
        prepared65.releaseNativeKey()
        XCTAssertNil(prepared65.nativeKeys.get(MLDSA65.PrivateKey.self))

        let key87 = try MLDSA87.PrivateKey()
        let prepared87 = try prepareJWK(header: nil, key: key87, isPrivate: true)
        XCTAssertNil(prepared87.pub)
        XCTAssertEqual(prepared87.algorithm, SigningAlgorithm.MLDSA87.rawValue)
        XCTAssertNotNil(prepared87.nativeKeys.get(MLDSA87.PrivateKey.self))
    }

    func testMLDSANativeKeysSignAndTheirPublicKeysVerify() throws {
        guard #available(iOS 26.0, macOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *) else {
            throw XCTSkip("ML-DSA needs iOS 26, macOS 26 or later")
        }
        let key65 = try MLDSA65.PrivateKey()
        let jws65 = try JWS(payload: payload, protectedHeader: DefaultJWSHeaderImpl(algorithm: .MLDSA65), key: key65)
        XCTAssertTrue(try JWS(jwsString: jws65.compactSerialization).verify(key: key65.publicKey))
        XCTAssertTrue(try JWS(jwsString: jws65.compactSerialization).verify(key: key65.publicKey.jwkRepresentation))

        let key87 = try MLDSA87.PrivateKey()
        let jws87 = try JWS(payload: payload, protectedHeader: DefaultJWSHeaderImpl(algorithm: .MLDSA87), key: key87)
        XCTAssertTrue(try JWS(jwsString: jws87.compactSerialization).verify(key: key87.publicKey))
    }

    func testMLDSANativeKeyOfTheOtherParameterSetIsRefused() throws {
        guard #available(iOS 26.0, macOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *) else {
            throw XCTSkip("ML-DSA needs iOS 26, macOS 26 or later")
        }
        XCTAssertThrowsError(
            try JWS(payload: payload, protectedHeader: DefaultJWSHeaderImpl(algorithm: .MLDSA87), key: MLDSA65.PrivateKey())
        )
    }

    func testThePublicKeyOfAnMLDSANativeKeyJWKCannotSign() throws {
        guard #available(iOS 26.0, macOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *) else {
            throw XCTSkip("ML-DSA needs iOS 26, macOS 26 or later")
        }
        let publicJWK = try MLDSA65.PrivateKey().jwk.publicKey
        XCTAssertNil(publicJWK.nativeKeys.get(MLDSA65.PrivateKey.self))
        XCTAssertThrowsError(
            try JWS(payload: payload, protectedHeader: DefaultJWSHeaderImpl(algorithm: .MLDSA65), key: publicJWK)
        )
    }
}
