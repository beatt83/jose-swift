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
import CryptoKeys
import Foundation
import JSONWebAlgorithms
import JSONWebKey
import Tools
import XCTest

final class JWKPublicKeyMaterialTests: XCTestCase {
    private let x = Data(repeating: 1, count: 32)
    private let y = Data(repeating: 2, count: 32)

    func testEveryCurveRoundTripsThroughPublicKeyMaterial() throws {
        let cases: [(JWK.CryptographicCurve, EllipticCurve)] = [
            (.p256, .p256), (.p384, .p384), (.p521, .p521), (.secp256k1, .secp256k1),
        ]
        for (jwkCurve, curve) in cases {
            let jwk = JWK(keyType: .ellipticCurve, curve: jwkCurve, x: x, y: y)

            XCTAssertEqual(jwk.publicKeyMaterial, .ellipticCurve(curve: curve, x: x, y: y), jwkCurve.rawValue)
            XCTAssertEqual(try JWK(publicKeyMaterial: jwk.publicKeyMaterial), jwk, jwkCurve.rawValue)
        }

        for (jwkCurve, curve) in [(JWK.CryptographicCurve.ed25519, EllipticCurve.ed25519), (.x25519, .x25519)] {
            let jwk = JWK(keyType: .octetKeyPair, curve: jwkCurve, x: x)

            XCTAssertEqual(jwk.publicKeyMaterial, .octetKeyPair(curve: curve, x: x), jwkCurve.rawValue)
            XCTAssertEqual(try JWK(publicKeyMaterial: jwk.publicKeyMaterial), jwk, jwkCurve.rawValue)
        }
    }

    func testRSAAndMLDSAKeysRoundTripThroughPublicKeyMaterial() throws {
        let rsa = JWK(keyType: .rsa, e: Data([1, 0, 1]), n: Data(repeating: 0xC3, count: 256))
        let mlDSA = JWK(keyType: .algorithmKeyPair, algorithm: "ML-DSA-65", pub: Data(repeating: 5, count: 1952))

        XCTAssertEqual(rsa.publicKeyMaterial, .rsa(modulus: rsa.n!, exponent: rsa.e!))
        XCTAssertEqual(mlDSA.publicKeyMaterial, .algorithmKey(algorithm: .mlDSA65, publicKey: mlDSA.pub!))
        XCTAssertEqual(try JWK(publicKeyMaterial: rsa.publicKeyMaterial), rsa)
        XCTAssertEqual(try JWK(publicKeyMaterial: mlDSA.publicKeyMaterial), mlDSA)
    }

    func testASymmetricKeyOrAKeyWithoutItsPublicPartHasNoPublicKeyMaterial() throws {
        XCTAssertNil(JWK(keyType: .octetSequence, key: Data(repeating: 1, count: 32)).publicKeyMaterial)
        XCTAssertNil(JWK(keyType: .ellipticCurve, curve: .p256, x: x).publicKeyMaterial)
        XCTAssertNil(JWK(keyType: .rsa, n: Data(repeating: 1, count: 256)).publicKeyMaterial)
        XCTAssertEqual(try JWK(publicKeyMaterial: nil), JWK(keyType: .octetSequence))
    }

    func testACurveThatAJWKCantNameIsRefused() {
        let material = PublicKeyMaterial.ellipticCurve(curve: EllipticCurve(name: "brainpoolP256r1"), x: x, y: y)

        XCTAssertThrowsError(try JWK(publicKeyMaterial: material)) { error in
            XCTAssertEqual(error as? JWK.Error, .notSupported)
        }
    }

    func testTheJWKOfARoleKeyIsThePublicJWKOfTheSameKey() throws {
        let privateKey = P256.Signing.PrivateKey()
        let softwareJWK = privateKey.jwkRepresentation
        let roleKey = PublicOnlyRoleKey(publicKey: try XCTUnwrap(softwareJWK.publicKeyMaterial))

        let jwk = try JWK(publicKey: roleKey.publicKey, keyID: "device-1")
        let representedJWK = try roleKey.jwk

        XCTAssertEqual(try jwk.thumbprint(), try softwareJWK.thumbprint())
        XCTAssertEqual(try representedJWK.thumbprint(), try softwareJWK.thumbprint())
        XCTAssertEqual(jwk.keyID, "device-1")
        XCTAssertNil(jwk.d)
        XCTAssertNil(representedJWK.d)
    }
}
