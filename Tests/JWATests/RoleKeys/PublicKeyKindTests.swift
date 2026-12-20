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

import _CryptoExtras
import Crypto
import CryptoKeys
import Foundation
import JSONWebAlgorithms
import JSONWebKey
import XCTest

final class PublicKeyKindTests: XCTestCase {
    private let message = Data("The quick brown fox jumps over the lazy dog".utf8)

    private func assertMatchesItsJWK(
        _ key: some CryptoKeys.PublicKey & KeyRepresentable,
        _ parameter: KeyParameter,
        file: StaticString = #filePath,
        line: UInt = #line
    ) throws {
        XCTAssertEqual(key.parameter, parameter, file: file, line: line)
        XCTAssertEqual(try key.material, try key.jwk.publicKeyMaterial, file: file, line: line)
        XCTAssertEqual(try key.material.parameter, parameter, file: file, line: line)
    }

    func testEveryCryptoKitPublicKeyGivesTheMaterialAndParameterOfItsJWK() throws {
        try assertMatchesItsJWK(P256.Signing.PrivateKey().publicKey, .ellipticCurve(.p256))
        try assertMatchesItsJWK(P256.KeyAgreement.PrivateKey().publicKey, .ellipticCurve(.p256))
        try assertMatchesItsJWK(P384.Signing.PrivateKey().publicKey, .ellipticCurve(.p384))
        try assertMatchesItsJWK(P384.KeyAgreement.PrivateKey().publicKey, .ellipticCurve(.p384))
        try assertMatchesItsJWK(P521.Signing.PrivateKey().publicKey, .ellipticCurve(.p521))
        try assertMatchesItsJWK(P521.KeyAgreement.PrivateKey().publicKey, .ellipticCurve(.p521))
        try assertMatchesItsJWK(Curve25519.Signing.PrivateKey().publicKey, .ellipticCurve(.ed25519))
        try assertMatchesItsJWK(Curve25519.KeyAgreement.PrivateKey().publicKey, .ellipticCurve(.x25519))
    }

    func testEveryMLDSAPublicKeyGivesTheMaterialAndParameterOfItsJWK() throws {
        guard #available(iOS 26.0, macOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *) else {
            throw XCTSkip("ML-DSA needs iOS 26, macOS 26 or later")
        }
        try assertMatchesItsJWK(MLDSA65.PrivateKey().publicKey, .algorithmKey(.mlDSA65))
        try assertMatchesItsJWK(MLDSA87.PrivateKey().publicKey, .algorithmKey(.mlDSA87))
    }

    func testEveryRSAPublicKeyGivesTheMaterialAndParameterOfItsJWK() throws {
        try assertMatchesItsJWK(_RSA.Signing.PrivateKey(keySize: .bits2048).publicKey, .rsa(modulusLength: 256))
        try assertMatchesItsJWK(_RSA.Encryption.PrivateKey(keySize: .bits3072).publicKey, .rsa(modulusLength: 384))
    }

    func testAVerificationKeyThatCantTellItsCurveIsStillAskedToVerify() throws {
        let privateJWK = JWK.testingES256Pair
        let key = RecordingVerificationKey(
            publicJWK: try JWK(publicKeyMaterial: privateJWK.publicKeyMaterial),
            signatureAlgorithm: .ecdsaSHA256,
            softwareAlgorithm: .ES256,
            parameter: .some(nil)
        )
        let signature = try XCTUnwrap(SigningAlgorithm.ES256.cryptoSigner).sign(data: message, key: privateJWK)

        XCTAssertTrue(try XCTUnwrap(SigningAlgorithm.ES256.cryptoVerifier).verify(data: message, signature: signature, key: key))
        XCTAssertEqual(key.verifyCalls, 1)
    }

    func testAVerificationKeyOfAnotherKindIsRefusedWithoutBeingCalled() throws {
        let key = RecordingVerificationKey(
            publicJWK: try JWK(publicKeyMaterial: JWK.testingES256Pair.publicKeyMaterial),
            signatureAlgorithm: .ecdsaSHA256,
            softwareAlgorithm: .ES256,
            parameter: .rsa(modulusLength: 256)
        )

        XCTAssertThrowsError(
            try XCTUnwrap(SigningAlgorithm.ES256.cryptoVerifier).verify(data: message, signature: Data(count: 64), key: key)
        ) { error in
            guard case .notValidPublicKey? = error as? JSONWebAlgorithms.CryptoError else { return XCTFail("\(error)") }
        }
        XCTAssertEqual(key.verifyCalls, 0)
    }
}
