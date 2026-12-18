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
import JSONWebEncryption
import JSONWebKey
import XCTest

final class NativeKeyJWETests: XCTestCase {
    private let payload = Data("The quick brown fox jumps over the lazy dog".utf8)

    nonisolated(unsafe) private static let rsaKey: _RSA.Encryption.PrivateKey = {
        try! _RSA.Encryption.PrivateKey(keySize: .bits2048)
    }()

    private func decrypt(_ jwe: JWE, with key: KeyRepresentable) throws -> Data {
        try JWE(compactString: jwe.compactSerialization).decrypt(recipientKey: key)
    }

    func testEveryNativeKeyAgreementKeyDecryptsECDHESAsItselfLikeItsJWK() throws {
        let keys: [(String, any KeyAgreementKey & KeyRepresentable)] = [
            ("P-256", P256.KeyAgreement.PrivateKey()),
            ("P-384", P384.KeyAgreement.PrivateKey()),
            ("P-521", P521.KeyAgreement.PrivateKey()),
            ("X25519", Curve25519.KeyAgreement.PrivateKey()),
        ]
        for (name, key) in keys {
            for keyManagementAlg in [KeyManagementAlgorithm.ecdhES, .ecdhESA256KW] {
                let jwe = try JWE(
                    payload: payload,
                    keyManagementAlg: keyManagementAlg,
                    encryptionAlgorithm: .a256GCM,
                    recipientKey: try JWK(publicKeyMaterial: key.publicKeyMaterial)
                )

                XCTAssertEqual(try decrypt(jwe, with: key), payload, "\(name) \(keyManagementAlg.rawValue)")
                XCTAssertEqual(try decrypt(jwe, with: try key.jwk), payload, "\(name) \(keyManagementAlg.rawValue)")
            }
        }
    }

    func testANativeKeyAgreementKeySendsECDH1PU() throws {
        let sender = P256.KeyAgreement.PrivateKey()
        let recipient = P256.KeyAgreement.PrivateKey()
        let jwe = try JWE(
            payload: payload,
            keyManagementAlg: .ecdh1PU,
            encryptionAlgorithm: .a256GCM,
            senderKey: sender,
            recipientKey: try JWK(publicKeyMaterial: recipient.publicKeyMaterial)
        )

        let decrypted = try JWE(compactString: jwe.compactSerialization).decrypt(
            senderKey: try JWK(publicKeyMaterial: sender.publicKeyMaterial),
            recipientKey: recipient
        )

        XCTAssertEqual(decrypted, payload)
    }

    func testANativeRSAKeyDecryptsAsItselfLikeItsJWK() throws {
        let publicJWK = try JWK(publicKeyMaterial: Self.rsaKey.publicKeyMaterial)
        for keyManagementAlg in [KeyManagementAlgorithm.rsa1_5, .rsaOAEP, .rsaOAEP256] {
            let jwe = try JWE(
                payload: payload,
                keyManagementAlg: keyManagementAlg,
                encryptionAlgorithm: .a256GCM,
                recipientKey: publicJWK
            )

            XCTAssertEqual(try decrypt(jwe, with: Self.rsaKey), payload, keyManagementAlg.rawValue)
            XCTAssertEqual(try decrypt(jwe, with: try Self.rsaKey.jwk), payload, keyManagementAlg.rawValue)
        }
    }

    func testANativeRSAPublicKeyEncryptsAsItself() throws {
        XCTAssertTrue(Self.rsaKey.publicKey.supports(.rsaOAEPSHA256))
        for keyManagementAlg in [KeyManagementAlgorithm.rsa1_5, .rsaOAEP, .rsaOAEP256] {
            let jwe = try JWE(
                payload: payload,
                keyManagementAlg: keyManagementAlg,
                encryptionAlgorithm: .a256GCM,
                recipientKey: Self.rsaKey.publicKey
            )

            XCTAssertEqual(try decrypt(jwe, with: try Self.rsaKey.jwk), payload, keyManagementAlg.rawValue)
        }
    }

    func testANativeRSAKeyFailsLikeItsJWKOnAChangedEncryptedKey() throws {
        let publicJWK = try JWK(publicKeyMaterial: Self.rsaKey.publicKeyMaterial)
        for keyManagementAlg in [KeyManagementAlgorithm.rsa1_5, .rsaOAEP, .rsaOAEP256] {
            let jwe = try JWE(
                payload: payload,
                keyManagementAlg: keyManagementAlg,
                encryptionAlgorithm: .a256GCM,
                recipientKey: publicJWK
            )
            var parts = jwe.compactSerialization.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
            parts[1] = String(parts[1].reversed())
            let changed = try JWE(compactString: parts.joined(separator: "."))

            let nativeOutcome = Result { try changed.decrypt(recipientKey: Self.rsaKey) }
            let jwkOutcome = Result { try changed.decrypt(recipientKey: try Self.rsaKey.jwk) }

            XCTAssertThrowsError(try nativeOutcome.get(), keyManagementAlg.rawValue)
            XCTAssertEqual(String(describing: nativeOutcome), String(describing: jwkOutcome), keyManagementAlg.rawValue)
        }
    }
}
