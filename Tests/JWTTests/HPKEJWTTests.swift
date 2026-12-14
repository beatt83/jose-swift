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

import JSONWebAlgorithms
import JSONWebEncryption
import JSONWebKey
import JSONWebSignature
@testable import JSONWebToken
import Tools
import XCTest

/// Tests for JWTs encrypted with the HPKE algorithms, in both Integrated Encryption and Key Encryption.
final class HPKEJWTTests: XCTestCase {

    private let recipientKey = JWK.testingES256Pair
    private let x25519Key = JWK.testingCurve25519KPair

    private var future: Date { Date().addingTimeInterval(3600) }
    private var past: Date { Date().addingTimeInterval(-3600) }

    override func setUpWithError() throws {
        guard #available(iOS 17.0, macOS 14.0, watchOS 10.0, tvOS 17.0, macCatalyst 17.0, visionOS 1.0, *) else {
            throw XCTSkip("HPKE needs iOS 17, macOS 14, watchOS 10 or tvOS 17")
        }
    }

    private func header(of jwtString: String) throws -> [String: Any] {
        let encoded = try XCTUnwrap(jwtString.split(separator: ".", omittingEmptySubsequences: false).first)
        return try XCTUnwrap(JSONSerialization.jsonObject(with: try Base64URL.decode(String(encoded))) as? [String: Any])
    }

    private func claims(of jwt: JWT) throws -> [String: Any] {
        try XCTUnwrap(JSONSerialization.jsonObject(with: jwt.payload) as? [String: Any])
    }

    // MARK: - Integrated Encryption

    func testIntegratedEncryptionWithClaims() async throws {
        let algorithms: [(KeyManagementAlgorithm, JWK)] = [
            (.hpke0, recipientKey), (.hpke1, JWK.testingES384Pair), (.hpke2, JWK.testingES521Pair),
            (.hpke3, x25519Key), (.hpke4, x25519Key), (.hpke7, recipientKey)
        ]
        for (algorithm, key) in algorithms {
            let name = algorithm.rawValue
            let expiresAt = future
            let jwtString = try JWT.encrypt(
                claims: {
                    IssuerClaim(value: "issuer")
                    SubjectClaim(value: "subject")
                    ExpirationTimeClaim(value: expiresAt)
                },
                keyManagementAlg: algorithm,
                recipientKey: key.publicKey
            ).jwtString

            let jwtHeader = try header(of: jwtString)
            XCTAssertEqual(Set(jwtHeader.keys), ["alg", "typ"], name)
            XCTAssertEqual(jwtHeader["alg"] as? String, name)
            XCTAssertEqual(jwtHeader["typ"] as? String, "JWT", name)

            let parts = jwtString.split(separator: ".", omittingEmptySubsequences: false)
            XCTAssertEqual(parts.count, 5, name)
            XCTAssertTrue(parts[2].isEmpty, name)
            XCTAssertTrue(parts[4].isEmpty, name)

            let verified = try await JWT.verify(jwtString: jwtString, recipientKey: key)
            let verifiedClaims = try claims(of: verified)
            XCTAssertEqual(verifiedClaims["iss"] as? String, "issuer", name)
            XCTAssertEqual(verifiedClaims["sub"] as? String, "subject", name)
        }
    }

    func testIntegratedEncryptionWithAPayloadAndCompression() async throws {
        let payload = try JSONSerialization.data(withJSONObject: ["iss": "issuer", "note": String(repeating: "a", count: 500)])

        let jwt = try JWT.encrypt(
            payload: payload,
            keyManagementAlg: .hpke3,
            compressionAlgorithm: .deflate,
            recipientKey: x25519Key.publicKey
        )

        XCTAssertEqual(try header(of: jwt.jwtString)["zip"] as? String, "DEF")
        XCTAssertLessThan(jwt.jwtString.count, 500)
        let verified = try await JWT.verify(jwtString: jwt.jwtString, signerKey: nil, recipientKey: x25519Key)
        XCTAssertEqual(verified.payload, payload)
    }

    func testOverloadWithoutContentEncryptionOnlyTakesIntegratedAlgorithms() {
        for algorithm in [KeyManagementAlgorithm.hpke0KE, .ecdhES, .ecdhESA256KW] {
            XCTAssertThrowsError(
                try JWT.encrypt(claims: { IssuerClaim(value: "issuer") }, keyManagementAlg: algorithm, recipientKey: recipientKey.publicKey)
            ) {
                guard case JWE.JWEError.missingContentEncryptionAlgorithm = $0 else {
                    return XCTFail("Unexpected error: \($0)")
                }
            }
        }
    }

    func testContentEncryptionAlgorithmWithIntegratedEncryptionIsRefused() {
        XCTAssertThrowsError(
            try JWT.encrypt(
                claims: { IssuerClaim(value: "issuer") },
                keyManagementAlg: .hpke0,
                encryptionAlgorithm: .a256GCM,
                recipientKey: recipientKey.publicKey
            )
        ) {
            guard case JWE.JWEError.headerParameterNotAllowed(name: "enc", alg: .hpke0) = $0 else {
                return XCTFail("Unexpected error: \($0)")
            }
        }
    }

    // MARK: - Key Encryption

    func testKeyEncryptionWithClaims() async throws {
        let algorithms: [(KeyManagementAlgorithm, JWK)] = [
            (.hpke0KE, recipientKey), (.hpke1KE, JWK.testingES384Pair), (.hpke2KE, JWK.testingES521Pair),
            (.hpke3KE, x25519Key), (.hpke7KE, recipientKey)
        ]
        for (algorithm, key) in algorithms {
            let name = algorithm.rawValue
            let jwtString = try JWT.encrypt(
                claims: {
                    IssuerClaim(value: "issuer")
                    AudienceClaim(value: "audience")
                },
                keyManagementAlg: algorithm,
                encryptionAlgorithm: .a256GCM,
                recipientKey: key.publicKey
            ).jwtString

            let jwtHeader = try header(of: jwtString)
            XCTAssertEqual(Set(jwtHeader.keys), ["alg", "enc", "ek", "typ"], name)
            XCTAssertEqual(jwtHeader["alg"] as? String, name)

            let verified = try await JWT.verify(jwtString: jwtString, recipientKey: key)
            XCTAssertEqual(try claims(of: verified)["aud"] as? String, "audience", name)
        }
    }

    func testCustomProtectedHeader() async throws {
        let jwtString = try JWT.encrypt(
            claims: { IssuerClaim(value: "issuer") },
            protectedHeader: DefaultJWEHeaderImpl(keyManagementAlgorithm: .hpke4, keyID: "recipient-1"),
            senderKey: nil,
            recipientKey: x25519Key.publicKey
        ).jwtString

        let jwtHeader = try header(of: jwtString)
        XCTAssertEqual(jwtHeader["kid"] as? String, "recipient-1")
        XCTAssertEqual(jwtHeader["typ"] as? String, "JWT")
        XCTAssertNil(jwtHeader["enc"])

        let verified = try await JWT.verify(jwtString: jwtString, recipientKey: x25519Key)
        XCTAssertEqual(try claims(of: verified)["iss"] as? String, "issuer")
    }

    // MARK: - Claims and keys

    func testExpiredEncryptedJWTIsRefused() async throws {
        let expiredAt = past
        let tokens = [
            try JWT.encrypt(
                claims: { ExpirationTimeClaim(value: expiredAt) },
                keyManagementAlg: .hpke0,
                recipientKey: recipientKey.publicKey
            ).jwtString,
            try JWT.encrypt(
                claims: { ExpirationTimeClaim(value: expiredAt) },
                keyManagementAlg: .hpke0KE,
                encryptionAlgorithm: .a128GCM,
                recipientKey: recipientKey.publicKey
            ).jwtString
        ]

        for token in tokens {
            do {
                _ = try await JWT.verify(jwtString: token, recipientKey: recipientKey)
                XCTFail("An expired JWT was accepted")
            } catch JWT.JWTError.expired {
            } catch {
                XCTFail("Unexpected error: \(error)")
            }
        }
    }

    func testAnotherKeyIsRefused() async throws {
        let tokens = [
            try JWT.encrypt(claims: { IssuerClaim(value: "issuer") }, keyManagementAlg: .hpke0, recipientKey: recipientKey.publicKey).jwtString,
            try JWT.encrypt(
                claims: { IssuerClaim(value: "issuer") },
                keyManagementAlg: .hpke0KE,
                encryptionAlgorithm: .a128GCM,
                recipientKey: recipientKey.publicKey
            ).jwtString
        ]

        for token in tokens {
            do {
                _ = try await JWT.verify(jwtString: token, recipientKey: JWK.testingES256Pair)
                XCTFail("A JWT was decrypted with another key")
            } catch {}
            do {
                _ = try await JWT.verify(jwtString: token, recipientKey: x25519Key)
                XCTFail("A JWT was decrypted with a key of another curve")
            } catch {}
        }
    }

    // MARK: - Pre-shared key and info

    func testJWTWithAPresharedKey() async throws {
        let presharedKey = HPKEParameters(presharedKey: Data((0..<32).map { UInt8($0) }))
        let presharedKeyID = Data("our-psk".utf8)
        let headers = [
            DefaultJWEHeaderImpl(keyManagementAlgorithm: .hpke0, presharedKeyID: presharedKeyID),
            DefaultJWEHeaderImpl(keyManagementAlgorithm: .hpke0KE, encodingAlgorithm: .a256GCM, presharedKeyID: presharedKeyID)
        ]

        for protectedHeader in headers {
            let name = protectedHeader.keyManagementAlgorithm?.rawValue ?? ""
            let jwtString = try JWT.encrypt(
                claims: { IssuerClaim(value: "issuer") },
                protectedHeader: protectedHeader,
                senderKey: nil,
                recipientKey: recipientKey.publicKey,
                hpkeParameters: presharedKey
            ).jwtString

            XCTAssertEqual(try header(of: jwtString)["psk_id"] as? String, Base64URL.encode(presharedKeyID), name)

            let verified = try await JWT.verify(jwtString: jwtString, recipientKey: recipientKey, hpkeParameters: presharedKey)
            XCTAssertEqual(try claims(of: verified)["iss"] as? String, "issuer", name)
            let verifiedWithSignerOverload = try await JWT.verify(
                jwtString: jwtString,
                signerKey: nil,
                recipientKey: recipientKey,
                hpkeParameters: presharedKey
            )
            XCTAssertEqual(verifiedWithSignerOverload.payload, verified.payload, name)

            do {
                _ = try await JWT.verify(jwtString: jwtString, recipientKey: recipientKey)
                XCTFail("A JWT with a pre-shared key was accepted without it")
            } catch JWE.JWEError.missingPresharedKey {
            } catch {
                XCTFail("Unexpected error: \(error)")
            }
        }
    }

    // A recipient that expects a pre-shared key must not accept a JWT made without one.
    func testJWTWithoutAPresharedKeyIsRefusedWhenOneIsExpected() async throws {
        let presharedKey = HPKEParameters(presharedKey: Data((0..<32).map { UInt8($0) }))
        let jwtString = try JWT.encrypt(
            claims: { IssuerClaim(value: "issuer") },
            keyManagementAlg: .hpke0,
            recipientKey: recipientKey.publicKey
        ).jwtString

        do {
            _ = try await JWT.verify(jwtString: jwtString, recipientKey: recipientKey, hpkeParameters: presharedKey)
            XCTFail("A JWT without a pre-shared key was accepted")
        } catch JWE.JWEError.missingPresharedKeyID {
        } catch {
            XCTFail("Unexpected error: \(error)")
        }
    }

    func testJWTWithInfo() async throws {
        let info = HPKEParameters(info: Data("tenant 7".utf8))
        let tokens = [
            try JWT.encrypt(
                claims: { IssuerClaim(value: "issuer") },
                keyManagementAlg: .hpke3,
                recipientKey: x25519Key.publicKey,
                hpkeParameters: info
            ).jwtString,
            try JWT.encrypt(
                claims: { IssuerClaim(value: "issuer") },
                keyManagementAlg: .hpke3KE,
                encryptionAlgorithm: .a128GCM,
                recipientKey: x25519Key.publicKey,
                hpkeParameters: info
            ).jwtString
        ]

        for token in tokens {
            let verified = try await JWT.verify(jwtString: token, recipientKey: x25519Key, hpkeParameters: info)
            XCTAssertEqual(try claims(of: verified)["iss"] as? String, "issuer")

            do {
                _ = try await JWT.verify(jwtString: token, recipientKey: x25519Key)
                XCTFail("A JWT was decrypted without its info")
            } catch {}
            do {
                _ = try await JWT.verify(jwtString: token, recipientKey: x25519Key, hpkeParameters: HPKEParameters(info: Data("tenant 8".utf8)))
                XCTFail("A JWT was decrypted with another info")
            } catch {}
        }
    }

    func testNestedJWTWithAPresharedKey() async throws {
        let presharedKey = HPKEParameters(presharedKey: Data((0..<32).map { UInt8($0) }))
        let signerKey = JWK.testingES384Pair
        let signed = try JWT.signed(
            claims: { IssuerClaim(value: "issuer") },
            protectedHeader: DefaultJWSHeaderImpl(algorithm: .ES384),
            key: signerKey
        )
        let nested = try JWT.encryptAsNested(
            jwt: signed,
            protectedHeader: DefaultJWEHeaderImpl(keyManagementAlgorithm: .hpke0, presharedKeyID: Data("our-psk".utf8)),
            recipientKey: recipientKey.publicKey,
            hpkeParameters: presharedKey
        ).jwtString

        let verified = try await JWT.verify(
            jwtString: nested,
            recipientKey: recipientKey,
            nestedKeys: [signerKey.publicKey],
            hpkeParameters: presharedKey
        )
        XCTAssertEqual(try claims(of: verified)["iss"] as? String, "issuer")

        do {
            _ = try await JWT.verify(jwtString: nested, recipientKey: recipientKey, nestedKeys: [signerKey.publicKey])
            XCTFail("A nested JWT with a pre-shared key was accepted without it")
        } catch {}
    }

    // MARK: - Nested

    func testSignedJWTNestedInAnHPKEEncryptedJWT() async throws {
        let signerKey = JWK.testingES384Pair
        let expiresAt = future
        let signed = try JWT.signed(
            claims: {
                IssuerClaim(value: "issuer")
                ExpirationTimeClaim(value: expiresAt)
            },
            protectedHeader: DefaultJWSHeaderImpl(algorithm: .ES384),
            key: signerKey
        )

        let headers = [
            DefaultJWEHeaderImpl(keyManagementAlgorithm: .hpke0),
            DefaultJWEHeaderImpl(keyManagementAlgorithm: .hpke0KE, encodingAlgorithm: .a256GCM)
        ]
        for protectedHeader in headers {
            let name = protectedHeader.keyManagementAlgorithm?.rawValue ?? ""
            let nested = try JWT.encryptAsNested(
                jwt: signed,
                protectedHeader: protectedHeader,
                recipientKey: recipientKey.publicKey
            ).jwtString

            XCTAssertEqual(try header(of: nested)["cty"] as? String, "JWT", name)

            let verified = try await JWT.verify(
                jwtString: nested,
                recipientKey: recipientKey,
                nestedKeys: [signerKey.publicKey]
            )
            XCTAssertEqual(try claims(of: verified)["iss"] as? String, "issuer", name)

            do {
                _ = try await JWT.verify(jwtString: nested, recipientKey: recipientKey, nestedKeys: [JWK.testingES384Pair.publicKey])
                XCTFail("The inner signature was accepted with another key")
            } catch {}
        }
    }
}
