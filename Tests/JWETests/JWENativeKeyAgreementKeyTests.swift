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
@testable import JSONWebEncryption
import JSONWebKey
import XCTest

/// Native key agreement private keys decrypt a compact JWE through a JWK that holds the key itself,
/// so the public key is not derived only to be thrown away.
final class JWENativeKeyAgreementKeyTests: XCTestCase {

    private let payload = Data("The quick brown fox".utf8)

    func testAnX25519DecryptionKeyReachesTheDecryptorAsItself() throws {
        let nativeKey = Curve25519.KeyAgreement.PrivateKey()

        let prepared = try prepareDecryptionKey(key: nativeKey)

        let passed = try XCTUnwrap(prepared as? Curve25519.KeyAgreement.PrivateKey)
        XCTAssertEqual(passed.rawRepresentation, nativeKey.rawRepresentation)
    }

    func testAP256DecryptionKeyReachesTheDecryptorAsItself() throws {
        let nativeKey = P256.KeyAgreement.PrivateKey()

        let prepared = try prepareDecryptionKey(key: nativeKey)

        let passed = try XCTUnwrap(prepared as? P256.KeyAgreement.PrivateKey)
        XCTAssertEqual(passed.rawRepresentation, nativeKey.rawRepresentation)
    }

    func testOtherKeysArePreparedAsBefore() throws {
        let jwk = JWK.testingES256Pair
        XCTAssertEqual(try prepareDecryptionKey(key: jwk) as? JWK, jwk)

        let signingKey = Curve25519.Signing.PrivateKey()
        XCTAssertEqual(try (prepareDecryptionKey(key: signingKey) as? JWK)?.x, signingKey.publicKey.rawRepresentation)
    }

    func testNativeKeysDecryptIntegratedHPKE() throws {
        let p256 = P256.KeyAgreement.PrivateKey()
        let p384 = P384.KeyAgreement.PrivateKey()
        let p521 = P521.KeyAgreement.PrivateKey()
        let x25519 = Curve25519.KeyAgreement.PrivateKey()
        let cases: [(KeyManagementAlgorithm, KeyRepresentable, KeyRepresentable)] = [
            (.hpke0, p256.publicKey, p256),
            (.hpke1, p384.publicKey, p384),
            (.hpke2, p521.publicKey, p521),
            (.hpke3, x25519.publicKey, x25519),
            (.hpke4, x25519.publicKey, x25519),
            (.hpke7, p256.publicKey, p256)
        ]
        for (alg, publicKey, privateKey) in cases {
            let jwe = try JWE(payload: payload, keyManagementAlg: alg, recipientKey: publicKey)
            let decrypted = try JWE.decrypt(compactString: jwe.compactSerialization, recipientKey: privateKey)
            XCTAssertEqual(decrypted, payload, alg.rawValue)
        }
    }

    func testANativeKeyOnAnotherCurveIsRefusedForHPKE() throws {
        let p256 = P256.KeyAgreement.PrivateKey()
        let jwe = try JWE(payload: payload, keyManagementAlg: .hpke0, recipientKey: p256.publicKey)

        XCTAssertThrowsError(
            try JWE.decrypt(compactString: jwe.compactSerialization, recipientKey: P384.KeyAgreement.PrivateKey())
        ) { error in
            guard case .notValidPrivateKey? = error as? JSONWebAlgorithms.CryptoError else { return XCTFail("\(error)") }
        }
        XCTAssertThrowsError(
            try JWE(payload: payload, keyManagementAlg: .hpke0, recipientKey: P384.KeyAgreement.PrivateKey().publicKey)
        ) { error in
            guard case .notValidPublicKey? = error as? JSONWebAlgorithms.CryptoError else { return XCTFail("\(error)") }
        }
    }

    func testNativeKeysDecryptHPKEKeyEncryption() throws {
        let p256 = P256.KeyAgreement.PrivateKey()
        let x25519 = Curve25519.KeyAgreement.PrivateKey()
        let cases: [(KeyManagementAlgorithm, KeyRepresentable, KeyRepresentable)] = [
            (.hpke0KE, p256.publicKey, p256),
            (.hpke3KE, x25519.publicKey, x25519)
        ]
        for (alg, publicKey, privateKey) in cases {
            let jwe = try JWE(payload: payload, keyManagementAlg: alg, encryptionAlgorithm: .a256GCM, recipientKey: publicKey)
            let decrypted = try JWE.decrypt(compactString: jwe.compactSerialization, recipientKey: privateKey)
            XCTAssertEqual(decrypted, payload, alg.rawValue)
        }
    }

    func testNativeKeysDecryptECDHES() throws {
        let p384 = P384.KeyAgreement.PrivateKey()
        let x25519 = Curve25519.KeyAgreement.PrivateKey()
        let cases: [(KeyManagementAlgorithm, KeyRepresentable, KeyRepresentable)] = [
            (.ecdhES, p384.publicKey, p384),
            (.ecdhESA256KW, p384.publicKey, p384),
            (.ecdhES, x25519.publicKey, x25519),
            (.ecdhESA128KW, x25519.publicKey, x25519)
        ]
        for (alg, publicKey, privateKey) in cases {
            let jwe = try JWE(payload: payload, keyManagementAlg: alg, encryptionAlgorithm: .a256GCM, recipientKey: publicKey)
            let decrypted = try JWE.decrypt(compactString: jwe.compactSerialization, recipientKey: privateKey)
            XCTAssertEqual(decrypted, payload, alg.rawValue)
        }
    }

    func testNativeRecipientKeyDecryptsECDH1PU() throws {
        let sender = P256.KeyAgreement.PrivateKey()
        let recipient = P256.KeyAgreement.PrivateKey()

        let jwe = try JWE(
            payload: payload,
            keyManagementAlg: .ecdh1PUA256KW,
            encryptionAlgorithm: .a256CBCHS512,
            senderKey: sender,
            recipientKey: recipient.publicKey
        )
        let decrypted = try JWE.decrypt(
            compactString: jwe.compactSerialization,
            senderKey: sender.publicKey,
            recipientKey: recipient
        )

        XCTAssertEqual(decrypted, payload)
    }

    func testJSONDecryptionStillFindsANativeKeyByThumbprint() throws {
        let first = Curve25519.KeyAgreement.PrivateKey()
        let second = Curve25519.KeyAgreement.PrivateKey()
        let secondThumbprint = try second.publicKey.jwkRepresentation.thumbprint()

        let json = try JWE.jsonSerialization(
            payload: payload,
            protectedHeader: DefaultJWEHeaderImpl(encodingAlgorithm: .a256GCM),
            recipients: [
                (DefaultJWEHeaderImpl(keyManagementAlgorithm: .hpke3KE, keyID: try first.publicKey.jwkRepresentation.thumbprint()), first.publicKey),
                (DefaultJWEHeaderImpl(keyManagementAlgorithm: .hpke3KE, keyID: secondThumbprint), second.publicKey)
            ]
        )
        let data = try JSONEncoder.jose.encode(json)

        XCTAssertEqual(try JWE.decrypt(jweJson: data, recipientKey: second), payload)
    }
}
