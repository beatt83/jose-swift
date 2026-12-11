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
import JSONWebKey
@testable import JSONWebToken
import JSONWebSignature
import XCTest

final class UnsecuredJWTTests: XCTestCase {

    private let unsecuredJWT = "eyJhbGciOiJub25lIn0.eyJpc3MiOiJ0ZXN0QWxpY2UiLCJzdWIiOiJBbGljZSIsInRlc3RDbGFpbSI6InRlc3RlZENsYWltIn0."

    private func assertRefused(_ validators: [JWT.Validator], key: KeyRepresentable?, line: UInt = #line) async {
        do {
            _ = try await JWT.verify(jwtString: unsecuredJWT, senderKey: key, validators: validators)
            XCTFail("Unsecured JWT was accepted", line: line)
        } catch {}
        do {
            _ = try await JWT.verify(jwtString: unsecuredJWT, signerKey: key, validators: validators)
            XCTFail("Unsecured JWT was accepted", line: line)
        } catch {}
    }

    func testUnsecuredJWTIsRefusedWithDefaultValidators() async {
        await assertRefused(JWT.Validator.defaultValidatorCluster, key: JWK.testingES256Pair)
    }

    func testUnsecuredJWTIsRefusedWithoutValidators() async {
        await assertRefused([], key: nil)
        await assertRefused([], key: JWK.testingES256Pair)
    }

    func testUnsecuredJWTIsRefusedWithCustomValidators() async {
        await assertRefused([.exp(required: false)], key: nil)
        await assertRefused([.exp(required: false)], key: JWK.testingES256Pair)
    }

    func testUnsecuredJWTIsRefusedWithEmptyBlackList() async {
        await assertRefused([.blackListedAlgorithms(blackList: [], algorithmRequired: true)], key: nil)
    }

    func testUnsecuredJWTCanStillBeParsed() throws {
        let jwt = try JWT(jwtString: unsecuredJWT)
        XCTAssertEqual(try JSONDecoder.jwt.decode(DefaultJWTClaimsImpl.self, from: jwt.payload).iss, "testAlice")
    }
}
