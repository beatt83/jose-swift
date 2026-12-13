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

import JSONWebAlgorithms
import JSONWebKey
@testable import JSONWebToken
import JSONWebSignature
import XCTest

/// `JWT.verify` splits the compact string on its dots and applies the default algorithm check to
/// the token it parsed.
final class JWTCompactParsingTests: XCTestCase {

    private func signedToken(algorithm: SigningAlgorithm = .ES256, key: JWK) throws -> String {
        try JWT.signed(
            payload: MockExampleClaims(testClaim: "value"),
            protectedHeader: DefaultJWSHeaderImpl(algorithm: algorithm),
            key: key
        ).jwtString
    }

    private func assertSomethingWentWrong(
        _ token: String,
        file: StaticString = #filePath,
        line: UInt = #line
    ) async {
        let key = JWK.testingES256Pair
        do {
            _ = try await JWT.verify(jwtString: token, senderKey: key)
            XCTFail("Accepted \(token)", file: file, line: line)
        } catch JWT.JWTError.somethingWentWrong {
        } catch {
            XCTFail("Unexpected error \(error) from verify(senderKey:)", file: file, line: line)
        }
        do {
            _ = try await JWT.verify(jwtString: token, signerKey: key)
            XCTFail("Accepted \(token)", file: file, line: line)
        } catch JWT.JWTError.somethingWentWrong {
        } catch {
            XCTFail("Unexpected error \(error) from verify(signerKey:)", file: file, line: line)
        }
        XCTAssertThrowsError(try JWT.jwtFormat(jwtString: token), file: file, line: line) { error in
            guard case JWT.JWTError.somethingWentWrong = error else {
                return XCTFail("Unexpected error \(error) from jwtFormat", file: file, line: line)
            }
        }
    }

    func testValidTokenIsVerifiedAndItsPayloadReturned() async throws {
        let key = JWK.testingES256Pair
        let token = try signedToken(key: key)

        let jwt = try await JWT.verify(jwtString: token, senderKey: key)

        let claims = try JSONDecoder().decode(MockExampleClaims.self, from: jwt.payload)
        XCTAssertEqual(claims.testClaim, "value")
        XCTAssertEqual(jwt.jwtString, token)
    }

    func testBlackListedAlgorithmIsRefusedThroughVerify() async throws {
        let key = JWK.testingES256Pair
        let token = try signedToken(key: key)

        do {
            _ = try await JWT.verify(
                jwtString: token,
                senderKey: key,
                validators: [.blackListedAlgorithms(blackList: [.none, .ES256])]
            )
            XCTFail("A black listed algorithm was accepted")
        } catch JWT.JWTError.algorithmIsBlackListed(algorithm: .ES256) {
        } catch {
            XCTFail("Unexpected error \(error)")
        }
    }

    func testAllowedAlgorithmPassesTheDefaultCheckThroughVerify() async throws {
        let key = JWK.testingES256Pair
        let token = try signedToken(key: key)

        _ = try await JWT.verify(
            jwtString: token,
            senderKey: key,
            validators: [.blackListedAlgorithms(blackList: [.none, .HS256])]
        )
    }

    func testTokenWithTwoPartsIsRefused() async throws {
        let parts = try signedToken(key: JWK.testingES256Pair).split(separator: ".")
        await assertSomethingWentWrong(parts[0] + "." + parts[1])
    }

    func testTokenWithFourPartsIsRefused() async throws {
        let token = try signedToken(key: JWK.testingES256Pair)
        await assertSomethingWentWrong(token + ".")
        await assertSomethingWentWrong(token + ".AAAA")
    }

    func testTokenWithoutDotsIsRefused() async {
        await assertSomethingWentWrong("")
        await assertSomethingWentWrong("eyJhbGciOiJFUzI1NiJ9")
    }
}
