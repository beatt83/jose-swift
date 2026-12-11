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

import JSONWebEncryption
import JSONWebKey
@testable import JSONWebToken
import Tools
import XCTest

final class PBES2JWTTests: XCTestCase {

    func testVerifyingPBES2JWTWithAKeyIsRefusedBeforeKeyDerivation() async {
        let header = #"{"alg":"PBES2-HS256+A128KW","enc":"A128GCM","p2s":"\#(Base64URL.encode(Data(repeating: 1, count: 16)))","p2c":200000}"#
        let token = [
            Base64URL.encode(Data(header.utf8)),
            Base64URL.encode(Data(repeating: 2, count: 24)),
            Base64URL.encode(Data(repeating: 3, count: 12)),
            Base64URL.encode(Data(repeating: 4, count: 8)),
            Base64URL.encode(Data(repeating: 5, count: 16))
        ].joined(separator: ".")

        let start = Date()
        do {
            _ = try await JWT.verify(jwtString: token, recipientKey: JWK.testingES256Pair)
            XCTFail("PBES2 JWT was accepted")
        } catch JWE.JWEError.missingPassword {
        } catch {
            XCTFail("Unexpected error \(error)")
        }
        XCTAssertLessThan(Date().timeIntervalSince(start), 0.5)
    }
}
