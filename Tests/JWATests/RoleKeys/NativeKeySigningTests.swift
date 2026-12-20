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

final class NativeKeySigningTests: XCTestCase {
    private let message = Data("The quick brown fox jumps over the lazy dog".utf8)

    private static let rsaKey: _RSA.Signing.PrivateKey = {
        try! _RSA.Signing.PrivateKey(keySize: .bits2048)
    }()

    private var signingKeys: [(SigningAlgorithm, any SigningKey & KeyRepresentable)] {
        get throws {
            var keys: [(SigningAlgorithm, any SigningKey & KeyRepresentable)] = [
                (.ES256, P256.Signing.PrivateKey()),
                (.ES384, P384.Signing.PrivateKey()),
                (.ES512, P521.Signing.PrivateKey()),
                (.EdDSA, Curve25519.Signing.PrivateKey()),
                (.RS256, Self.rsaKey), (.RS384, Self.rsaKey), (.RS512, Self.rsaKey),
                (.PS256, Self.rsaKey), (.PS384, Self.rsaKey), (.PS512, Self.rsaKey),
            ]
            if #available(iOS 26.0, macOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *) {
                keys.append((.MLDSA65, try MLDSA65.PrivateKey()))
                keys.append((.MLDSA87, try MLDSA87.PrivateKey()))
            }
            return keys
        }
    }

    func testEveryNativeSigningKeySignsAsItselfAndTheSignatureVerifiesInSoftware() throws {
        for (algorithm, key) in try signingKeys {
            let signature = try XCTUnwrap(algorithm.cryptoSigner).sign(data: message, key: key)
            let publicJWK = try JWK(publicKeyMaterial: key.publicKey.material)

            XCTAssertTrue(
                try XCTUnwrap(algorithm.cryptoVerifier).verify(data: message, signature: signature, key: publicJWK),
                algorithm.rawValue
            )
        }
    }

    func testTheRolesOfANativeKeyAndItsJWKDescribeTheSamePublicKey() throws {
        for (algorithm, key) in try signingKeys {
            XCTAssertEqual(try key.jwk.publicKeyMaterial, try key.publicKey.material, algorithm.rawValue)
            XCTAssertEqual(key.parameter, try key.publicKey.parameter, algorithm.rawValue)
        }
    }

    func testANativeSigningKeyIsRefusedForAnotherAlgorithm() throws {
        XCTAssertThrowsError(try XCTUnwrap(SigningAlgorithm.ES384.cryptoSigner).sign(data: message, key: P256.Signing.PrivateKey()))
        XCTAssertThrowsError(try XCTUnwrap(SigningAlgorithm.ES256.cryptoSigner).sign(data: message, key: Self.rsaKey))
    }

    func testAnRSAPublicKeyVerifiesAsItselfExactlyLikeItsJWK() throws {
        let privateJWK = try Self.rsaKey.jwk
        let publicKey = Self.rsaKey.publicKey
        let publicJWK = try JWK(publicKeyMaterial: publicKey.material)

        for algorithm in [SigningAlgorithm.RS256, .RS384, .RS512, .PS256, .PS384, .PS512] {
            let verifier = try XCTUnwrap(algorithm.cryptoVerifier)
            let signature = try XCTUnwrap(algorithm.cryptoSigner).sign(data: message, key: privateJWK)
            let other = Data("another message".utf8)

            XCTAssertTrue(try verifier.verify(data: message, signature: signature, key: publicKey), algorithm.rawValue)
            XCTAssertFalse(try verifier.verify(data: other, signature: signature, key: publicKey), algorithm.rawValue)
            XCTAssertFalse(try verifier.verify(data: other, signature: signature, key: publicJWK), algorithm.rawValue)

            let short = signature.dropLast()
            let nativeOutcome = Result { try verifier.verify(data: message, signature: short, key: publicKey) }
            let jwkOutcome = Result { try verifier.verify(data: message, signature: short, key: publicJWK) }
            XCTAssertEqual(
                String(describing: nativeOutcome),
                String(describing: jwkOutcome),
                "\(algorithm.rawValue): a signature of the wrong length"
            )
        }
    }
}
