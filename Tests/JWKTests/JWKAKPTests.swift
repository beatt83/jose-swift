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

@testable import JSONWebKey
import XCTest
import Tools

/// Tests for the Algorithm Key Pair (AKP) key type of [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html).
///
/// The `pub` and `priv` values here are short placeholders and not real ML-DSA keys,
/// these tests cover how the key is represented and not what it can sign.
final class JWKAKPTests: XCTestCase {
    private let pub = Data(0..<48)
    private let priv = Data(100..<132)
    private let pubBase64URL = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4v"
    private let privBase64URL = "ZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXp7fH1-f4CBgoM"

    func testDecodesPrivateAKPKey() throws {
        let json = """
        {"kty":"AKP","alg":"ML-DSA-65","kid":"key-1","pub":"\(pubBase64URL)","priv":"\(privBase64URL)"}
        """
        let jwk = try JSONDecoder().decode(JWK.self, from: Data(json.utf8))

        XCTAssertEqual(jwk.keyType, .algorithmKeyPair)
        XCTAssertEqual(jwk.algorithm, "ML-DSA-65")
        XCTAssertEqual(jwk.keyID, "key-1")
        XCTAssertEqual(jwk.pub, pub)
        XCTAssertEqual(jwk.priv, priv)
    }

    func testDecodesPublicAKPKeyWithoutPriv() throws {
        let json = """
        {"kty":"AKP","alg":"ML-DSA-87","pub":"\(pubBase64URL)"}
        """
        let jwk = try JSONDecoder().decode(JWK.self, from: Data(json.utf8))

        XCTAssertEqual(jwk.keyType, .algorithmKeyPair)
        XCTAssertEqual(jwk.pub, pub)
        XCTAssertNil(jwk.priv)
    }

    func testEncodesAKPKeyMembersAsBase64URL() throws {
        let jwk = JWK(keyType: .algorithmKeyPair, algorithm: "ML-DSA-65", pub: pub, priv: priv)
        let encoded = try JSONEncoder().encode(jwk)
        let members = try XCTUnwrap(JSONSerialization.jsonObject(with: encoded) as? [String: String])

        XCTAssertEqual(members, [
            "kty": "AKP",
            "alg": "ML-DSA-65",
            "pub": pubBase64URL,
            "priv": privBase64URL
        ])
    }

    func testPublicAKPKeyEncodesNoPriv() throws {
        let jwk = JWK(keyType: .algorithmKeyPair, algorithm: "ML-DSA-65", pub: pub)
        let encoded = try JSONEncoder().encode(jwk)
        let members = try XCTUnwrap(JSONSerialization.jsonObject(with: encoded) as? [String: String])

        XCTAssertNil(members["priv"])
        XCTAssertEqual(members["pub"], pubBase64URL)
    }

    func testAKPKeyRoundTripsThroughJSON() throws {
        let jwk = JWK(
            keyType: .algorithmKeyPair,
            publicKeyUse: .signature,
            algorithm: "ML-DSA-87",
            keyID: "key-1",
            pub: pub,
            priv: priv
        )
        let decoded = try JSONDecoder().decode(JWK.self, from: JSONEncoder().encode(jwk))

        XCTAssertEqual(decoded, jwk)
    }

    func testOtherKeyTypesEncodeNoPubOrPriv() throws {
        let jwk = JWK(keyType: .octetKeyPair, curve: .ed25519, x: pub, d: priv)
        let encoded = try JSONEncoder().encode(jwk)
        let members = try XCTUnwrap(JSONSerialization.jsonObject(with: encoded) as? [String: String])

        XCTAssertNil(members["pub"])
        XCTAssertNil(members["priv"])
    }

    // The expected values are the base64url SHA-256 of
    // {"alg":"<alg>","kty":"AKP","pub":"<pub>"}, computed outside of this library.
    // See https://www.rfc-editor.org/rfc/rfc9964.html#section-6
    func testThumbprintUsesAlgKtyAndPub() throws {
        let mldsa65 = JWK(keyType: .algorithmKeyPair, algorithm: "ML-DSA-65", pub: pub)
        let mldsa87 = JWK(keyType: .algorithmKeyPair, algorithm: "ML-DSA-87", pub: pub)

        XCTAssertEqual(try mldsa65.thumbprint(), "_UDEgCl6Ocrm5UuPKevK6J2N_hfI_crTL3XvTpTxVfs")
        XCTAssertEqual(try mldsa87.thumbprint(), "Lm8uxyW41qRdlwq4rfHEr94FHfQQu30kBCs5fTJSAds")
    }

    func testThumbprintIgnoresPrivAndOtherMembers() throws {
        let publicKey = JWK(keyType: .algorithmKeyPair, algorithm: "ML-DSA-65", pub: pub)
        let privateKey = JWK(
            keyType: .algorithmKeyPair,
            publicKeyUse: .signature,
            algorithm: "ML-DSA-65",
            keyID: "key-1",
            pub: pub,
            priv: priv
        )

        XCTAssertEqual(try privateKey.thumbprint(), try publicKey.thumbprint())
    }

    func testThumbprintWithoutPubThrows() {
        let jwk = JWK(keyType: .algorithmKeyPair, algorithm: "ML-DSA-65", priv: priv)

        XCTAssertThrowsError(try jwk.thumbprint()) {
            XCTAssertEqual($0 as? JWK.Error, .missingPubComponent)
        }
    }

    func testThumbprintWithoutAlgThrows() {
        let jwk = JWK(keyType: .algorithmKeyPair, pub: pub)

        XCTAssertThrowsError(try jwk.thumbprint()) {
            XCTAssertEqual($0 as? JWK.Error, .missingAlgComponent)
        }
    }
}
