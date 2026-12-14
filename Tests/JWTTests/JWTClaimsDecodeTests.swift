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

import Foundation
import JSONWebAlgorithms
import JSONWebKey
@testable import JSONWebToken
import JSONWebSignature
import XCTest

/// The claim validators share one decode of the payload, and still give the same verdicts.
final class JWTClaimsDecodeTests: XCTestCase {

    private func jwt(_ claims: DefaultJWTClaimsImpl) throws -> JWT {
        let payload = try JSONEncoder.jwt.encode(claims)
        let header = DefaultJWSHeaderImpl(algorithm: .HS256)
        return try JWT(payload: payload, format: .jws(.init(protectedHeader: header, data: payload, signature: Data())))
    }

    func testValidatorsDecodeTheClaimsOnce() throws {
        let now = Date()
        let token = try jwt(DefaultJWTClaimsImpl(
            iss: "issuer",
            sub: "subject",
            aud: ["audience"],
            exp: now.addingTimeInterval(60),
            nbf: now.addingTimeInterval(-60),
            iat: now.addingTimeInterval(-60)
        ))
        try ExpirationTimeValidator(required: true).isValid(token)
        try NotBeforeTimeValidator(required: true).isValid(token)
        try IssuedAtValidator(required: true).isValid(token)
        try IssuerValidator(expectedIssuer: "issuer", required: true).isValid(token)
        try SubjectValidator(expectedSubject: "subject", required: true).isValid(token)
        try ExpectedAudienceValidator(expectedAudience: ["audience"], required: true).isValid(token)
        XCTAssertEqual(token.claimsCache.decodeCount, 1)
    }

    func testCopiesShareTheDecodedClaims() throws {
        let token = try jwt(DefaultJWTClaimsImpl(iss: "issuer"))
        let copy = token
        XCTAssertEqual(token.registeredClaims?.iss, "issuer")
        XCTAssertEqual(copy.registeredClaims?.iss, "issuer")
        XCTAssertEqual(copy.claimsCache.decodeCount, 1)
    }

    func testExpiredTokenIsStillRejected() throws {
        let token = try jwt(DefaultJWTClaimsImpl(exp: Date().addingTimeInterval(-60)))
        XCTAssertThrowsError(try ExpirationTimeValidator(required: true).isValid(token)) {
            guard case JWT.JWTError.expired = $0 else { return XCTFail("\($0)") }
        }
    }

    func testFutureNotBeforeIsStillRejected() throws {
        let token = try jwt(DefaultJWTClaimsImpl(nbf: Date().addingTimeInterval(600)))
        XCTAssertThrowsError(try NotBeforeTimeValidator(required: true).isValid(token)) {
            guard case JWT.JWTError.notYetValid = $0 else { return XCTFail("\($0)") }
        }
    }

    func testFutureIssuedAtIsStillRejected() throws {
        let token = try jwt(DefaultJWTClaimsImpl(iat: Date().addingTimeInterval(600)))
        XCTAssertThrowsError(try IssuedAtValidator(required: true).isValid(token)) {
            guard case JWT.JWTError.issuedInTheFuture = $0 else { return XCTFail("\($0)") }
        }
    }

    func testMissingRequiredClaimIsStillReported() throws {
        let token = try jwt(DefaultJWTClaimsImpl())
        XCTAssertThrowsError(try ExpirationTimeValidator(required: true).isValid(token)) {
            guard case JWT.JWTError.requiredClaimMissing("exp") = $0 else { return XCTFail("\($0)") }
        }
        XCTAssertNoThrow(try NotBeforeTimeValidator(required: false).isValid(token))
    }

    func testPayloadThatIsNotJSONHasNoClaims() throws {
        let payload = Data("not json".utf8)
        let header = DefaultJWSHeaderImpl(algorithm: .HS256)
        let token = try JWT(payload: payload, format: .jws(.init(protectedHeader: header, data: payload, signature: Data())))
        XCTAssertNil(token.registeredClaims)
        XCTAssertNil(token.registeredClaims)
        XCTAssertEqual(token.claimsCache.decodeCount, 1)
    }

    func testConcurrentReadsDecodeOnce() throws {
        let shared = SharedToken(token: try jwt(DefaultJWTClaimsImpl(iss: "issuer")))
        DispatchQueue.concurrentPerform(iterations: 64) { _ in
            XCTAssertEqual(shared.token.registeredClaims?.iss, "issuer")
        }
        XCTAssertEqual(shared.token.claimsCache.decodeCount, 1)
    }
}

// JWT is not Sendable; the claims cache it reads through is locked, which is what this test checks.
private final class SharedToken: @unchecked Sendable {
    let token: JWT

    init(token: JWT) {
        self.token = token
    }
}
