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

import JSONWebKey
@testable import JSONWebSignature
import Tools
import XCTest

final class UnsecuredJWSTests: XCTestCase {

    private let noneHeader = Base64URL.encode(Data(#"{"alg":"none"}"#.utf8))
    private let payload = Base64URL.encode(Data(#"{"sub":"user123","admin":true}"#.utf8))

    private var compactUnsecured: String { noneHeader + "." + payload + "." }

    private var generalJsonUnsecured: Data {
        Data(#"{"payload":"\#(payload)","signatures":[{"protected":"\#(noneHeader)"}]}"#.utf8)
    }

    private var flattenedJsonUnsecured: Data {
        Data(#"{"payload":"\#(payload)","protected":"\#(noneHeader)"}"#.utf8)
    }

    private func assertUnsecuredRefused(_ expression: @autoclosure () throws -> Bool, line: UInt = #line) {
        XCTAssertThrowsError(try expression(), line: line) { error in
            guard case JWS.JWSError.unsecuredJWSNotAllowed = error else {
                return XCTFail("Unexpected error \(error)", line: line)
            }
        }
    }

    func testCompactUnsecuredIsRefusedWithKey() throws {
        assertUnsecuredRefused(try JWS(jwsString: compactUnsecured).verify(key: JWK.testingES256Pair))
    }

    func testCompactUnsecuredIsRefusedWithoutKey() throws {
        assertUnsecuredRefused(try JWS(jwsString: compactUnsecured).verify(key: nil as JWK?))
    }

    func testCompactUnsecuredIsRefusedWithDataKey() throws {
        assertUnsecuredRefused(try JWS(jwsString: compactUnsecured).verify(key: JWK.testingES256PairData))
    }

    func testCompactUnsecuredIsRefusedByStringAndPayloadVerify() throws {
        assertUnsecuredRefused(try JWS.verify(jwsString: compactUnsecured, payload: Data(), key: nil as JWK?))
    }

    func testGeneralJsonWithoutSignatureIsRefused() throws {
        XCTAssertNotEqual(try? JWS.verify(jwsJson: generalJsonUnsecured, key: JWK.testingES256Pair), true)
        XCTAssertNotEqual(try? JWS.verify(jwsJson: generalJsonUnsecured, key: JWK.testingES256Pair, validateAll: true), true)
        XCTAssertNotEqual(try? JWS.verify(jwsJson: generalJsonUnsecured, keys: [JWK.testingES256Pair]), true)
    }

    func testFlattenedJsonWithoutSignatureIsRefused() throws {
        XCTAssertNotEqual(try? JWS.verify(jwsJson: flattenedJsonUnsecured, key: JWK.testingES256Pair), true)
        XCTAssertNotEqual(try? JWS.verify(jwsJson: flattenedJsonUnsecured, key: JWK.testingES256Pair, validateAll: true), true)
    }

    func testUnsecuredWithSignatureIsStillRefused() throws {
        let jws = try JWS(jwsString: compactUnsecured + "c2lnbmF0dXJl")
        XCTAssertThrowsError(try jws.verify(key: nil as JWK?)) { error in
            guard case JWS.JWSError.algorithmNoneButSignatureFound = error else {
                return XCTFail("Unexpected error \(error)")
            }
        }
    }

    func testCompactUnsecuredIsAcceptedWhenAllowed() throws {
        XCTAssertTrue(try JWS(jwsString: compactUnsecured).verify(key: nil as JWK?, allowUnsecured: true))
        XCTAssertTrue(try JWS.verify(jwsString: compactUnsecured, payload: Data(), key: nil as JWK?, allowUnsecured: true))
    }

    func testJsonUnsecuredIsAcceptedWhenAllowed() throws {
        XCTAssertTrue(try JWS.verify(jwsJson: generalJsonUnsecured, key: JWK.testingES256Pair, allowUnsecured: true))
        XCTAssertTrue(try JWS.verify(jwsJson: flattenedJsonUnsecured, key: JWK.testingES256Pair, allowUnsecured: true))
    }

    func testUnsecuredWithSignatureIsRefusedEvenWhenAllowed() throws {
        let jws = try JWS(jwsString: compactUnsecured + "c2lnbmF0dXJl")
        XCTAssertThrowsError(try jws.verify(key: nil as JWK?, allowUnsecured: true))
    }

    func testSignedJWSStillVerifies() throws {
        let key = JWK.testingES256Pair
        let jws = try JWS(payload: Data("payload".utf8), protectedHeader: DefaultJWSHeaderImpl(algorithm: .ES256), key: key)
        XCTAssertTrue(try JWS(jwsString: jws.compactSerialization).verify(key: key))
    }
}
