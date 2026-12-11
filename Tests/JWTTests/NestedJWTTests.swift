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

import Crypto
import JSONWebAlgorithms
import JSONWebKey
@testable import JSONWebToken
import JSONWebSignature
import Tools
import XCTest

final class NestedJWTTests: XCTestCase {

    private let innerKey = P256.Signing.PrivateKey()
    private let outerKey = P256.Signing.PrivateKey()
    private let attackerKey = P256.Signing.PrivateKey()

    private func innerJWT(expiresAt: Date = Date().addingTimeInterval(3600)) throws -> String {
        try JWT.signed(
            claims: {
                IssuerClaim(value: "issuer")
                ExpirationTimeClaim(value: expiresAt)
            },
            protectedHeader: DefaultJWSHeaderImpl(algorithm: .ES256),
            key: innerKey
        ).jwtString
    }

    private func outerJWS(inner: String, key: KeyRepresentable) throws -> String {
        try JWS(
            payload: Data(inner.utf8),
            protectedHeader: DefaultJWSHeaderImpl(algorithm: .ES256, contentType: "JWT"),
            key: key
        ).compactSerialization
    }

    private func accepts(
        _ token: String,
        senderKey: KeyRepresentable?,
        nestedKeys: [KeyRepresentable]
    ) async -> Bool {
        let first = (try? await JWT.verify(jwtString: token, senderKey: senderKey, nestedKeys: nestedKeys)) != nil
        let second = (try? await JWT.verify(jwtString: token, signerKey: senderKey, nestedKeys: nestedKeys)) != nil
        XCTAssertEqual(first, second, "Both verify functions must agree")
        return first
    }

    func testValidNestedJWTIsAccepted() async throws {
        let token = try outerJWS(inner: innerJWT(), key: outerKey)
        let accepted = await accepts(token, senderKey: outerKey.publicKey, nestedKeys: [innerKey.publicKey])
        XCTAssertTrue(accepted)
    }

    func testCorruptedOuterSignatureIsRefused() async throws {
        let parts = try outerJWS(inner: innerJWT(), key: outerKey).components(separatedBy: ".")
        let token = parts[0] + "." + parts[1] + "." + Base64URL.encode(Data(repeating: 7, count: 64))
        var accepted = await accepts(token, senderKey: outerKey.publicKey, nestedKeys: [innerKey.publicKey])
        XCTAssertFalse(accepted)
        accepted = await accepts(token, senderKey: outerKey.publicKey, nestedKeys: [outerKey.publicKey, innerKey.publicKey])
        XCTAssertFalse(accepted)
    }

    func testUnsecuredOuterLayerIsRefused() async throws {
        let header = Base64URL.encode(Data(#"{"alg":"none","cty":"JWT"}"#.utf8))
        let token = header + "." + Base64URL.encode(Data(try innerJWT().utf8)) + "."
        var accepted = await accepts(token, senderKey: outerKey.publicKey, nestedKeys: [innerKey.publicKey])
        XCTAssertFalse(accepted)
        accepted = await accepts(token, senderKey: nil, nestedKeys: [innerKey.publicKey])
        XCTAssertFalse(accepted)
    }

    func testOuterLayerSignedByAnotherKeyIsRefused() async throws {
        let token = try outerJWS(inner: innerJWT(), key: attackerKey)
        var accepted = await accepts(token, senderKey: outerKey.publicKey, nestedKeys: [innerKey.publicKey])
        XCTAssertFalse(accepted)
        accepted = await accepts(token, senderKey: nil, nestedKeys: [innerKey.publicKey])
        XCTAssertFalse(accepted)
    }

    func testOuterLayerCanBeVerifiedWithANestedKey() async throws {
        let token = try outerJWS(inner: innerJWT(), key: outerKey)
        let accepted = await accepts(token, senderKey: nil, nestedKeys: [outerKey.publicKey, innerKey.publicKey])
        XCTAssertTrue(accepted)
    }

    func testInnerLayerSignedByAnotherKeyIsRefused() async throws {
        let attackerInner = try JWT.signed(
            claims: { IssuerClaim(value: "issuer") },
            protectedHeader: DefaultJWSHeaderImpl(algorithm: .ES256),
            key: attackerKey
        ).jwtString
        let token = try outerJWS(inner: attackerInner, key: outerKey)
        let accepted = await accepts(token, senderKey: outerKey.publicKey, nestedKeys: [innerKey.publicKey])
        XCTAssertFalse(accepted)
    }

    func testExpiredInnerJWTReportsExpired() async throws {
        let token = try outerJWS(inner: innerJWT(expiresAt: Date(timeIntervalSince1970: 1_000_000_000)), key: outerKey)
        do {
            _ = try await JWT.verify(jwtString: token, senderKey: outerKey.publicKey, nestedKeys: [innerKey.publicKey])
            XCTFail("Expired inner JWT was accepted")
        } catch JWT.JWTError.expired {
        } catch {
            XCTFail("Unexpected error \(error)")
        }
    }

    func testSignedAsNestedPayloadIsTheInnerJWT() throws {
        let inner = try innerJWT()
        let nested = try JWT.signedAsNested(
            jwtString: inner,
            protectedHeader: DefaultJWSHeaderImpl(algorithm: .ES256),
            key: outerKey
        )
        XCTAssertEqual(nested.payload, Data(inner.utf8))
        XCTAssertEqual(nested.protectedHeader.contentType, "JWT")
    }

    func testSignedAsNestedRoundTrip() async throws {
        let nested = try JWT.signedAsNested(
            claims: { IssuerClaim(value: "issuer") },
            protectedHeader: DefaultJWSHeaderImpl(algorithm: .ES256),
            key: outerKey,
            nestedProtectedHeader: DefaultJWSHeaderImpl(algorithm: .ES256),
            nestedKey: innerKey
        )
        let verified = try await JWT.verify(
            jwtString: nested.compactSerialization,
            senderKey: outerKey.publicKey,
            nestedKeys: [innerKey.publicKey]
        )
        XCTAssertEqual(try JSONDecoder.jwt.decode(DefaultJWTClaimsImpl.self, from: verified.payload).iss, "issuer")
    }
}
