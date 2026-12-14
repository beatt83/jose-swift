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
@testable import JSONWebSignature
import Tools
import XCTest

/// A compact JWS is three Base64URL parts separated by dots; the middle one may be empty when
/// the payload is detached.
final class JWSCompactParsingTests: XCTestCase {

    private let payload = Data("The quick brown fox".utf8)

    private func assertInvalidString(
        _ expression: @autoclosure () throws -> some Any,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertThrowsError(try expression(), file: file, line: line) { error in
            guard case JWS.JWSError.invalidString = error else {
                return XCTFail("Unexpected error \(error)", file: file, line: line)
            }
        }
    }

    func testCompactStringIsParsedBackIntoItsParts() throws {
        let key = JWK.testingES256Pair
        let signed = try JWS(payload: payload, key: key)

        let parsed = try JWS(jwsString: signed.compactSerialization)

        XCTAssertEqual(parsed.payload, payload)
        XCTAssertEqual(parsed.signature, signed.signature)
        XCTAssertEqual(parsed.protectedHeaderData, signed.protectedHeaderData)
        XCTAssertEqual(parsed.protectedHeader.algorithm, .ES256)
        XCTAssertEqual(parsed.compactSerialization, signed.compactSerialization)
        XCTAssertTrue(try parsed.verify(key: key))
    }

    func testCompactStringWithTwoPartsIsRefused() throws {
        let parts = try JWS(payload: payload, key: JWK.testingES256Pair).compactSerialization.split(separator: ".")
        let twoParts = parts[0] + "." + parts[1]

        assertInvalidString(try JWS(jwsString: String(twoParts)))
        assertInvalidString(try JWS.verify(jwsString: String(twoParts), payload: payload, key: JWK.testingES256Pair))
    }

    func testCompactStringWithFourPartsIsRefused() throws {
        let compact = try JWS(payload: payload, key: JWK.testingES256Pair).compactSerialization

        assertInvalidString(try JWS(jwsString: compact + "."))
        assertInvalidString(try JWS(jwsString: compact + ".AAAA"))
        assertInvalidString(try JWS.verify(jwsString: compact + ".", payload: payload, key: JWK.testingES256Pair))
    }

    func testEmptyStringIsRefused() {
        assertInvalidString(try JWS(jwsString: ""))
    }

    func testEmptyMiddlePartIsKeptAsAnEmptyPayload() throws {
        let header = Base64URL.encode(Data(#"{"alg":"ES256"}"#.utf8))
        let signature = Base64URL.encode(Data([1, 2, 3]))

        let parsed = try JWS(jwsString: header + ".." + signature)

        XCTAssertEqual(parsed.payload, Data())
        XCTAssertEqual(parsed.signature, Data([1, 2, 3]))
    }

    func testDetachedPayloadIsVerifiedAgainstTheGivenPayload() throws {
        let key = JWK.testingES256Pair
        let compact = try JWS(payload: payload, key: key, options: [.unencodedPayload]).compactSerialization

        XCTAssertTrue(compact.contains(".."))
        XCTAssertTrue(try JWS.verify(jwsString: compact, payload: payload, key: key))
        XCTAssertFalse(try JWS.verify(jwsString: compact, payload: Data("another payload".utf8), key: key))
    }

    func testLongCompactStringIsParsedBackIntoItsParts() throws {
        let key = JWK.testingES256Pair
        let longPayload = Data((0 ..< 200_000).map { UInt8(truncatingIfNeeded: $0) })
        let signed = try JWS(payload: longPayload, key: key)

        let parsed = try JWS(jwsString: signed.compactSerialization)

        XCTAssertEqual(parsed.payload, longPayload)
        XCTAssertTrue(try parsed.verify(key: key))
    }

    func testNonASCIICharactersAreRefused() throws {
        let compact = try JWS(payload: payload, key: JWK.testingES256Pair).compactSerialization
        let parts = compact.split(separator: ".").map(String.init)

        XCTAssertThrowsError(try JWS(jwsString: parts[0] + ".é" + parts[1] + "." + parts[2]))
        XCTAssertThrowsError(try JWS(jwsString: parts[0] + ".\u{301}" + parts[1] + "." + parts[2]))
        XCTAssertThrowsError(try JWS(jwsString: "🔑." + parts[1] + "." + parts[2]))
    }

    func testSubstringDecodingMatchesStringDecoding() throws {
        let encoded = Base64URL.encode(Data((0 ..< 255).map { UInt8($0) }))
        let token = "x." + encoded + ".y"
        let middle = token.split(separator: ".")[1]

        XCTAssertEqual(try Base64URL.decode(middle), try Base64URL.decode(encoded))
        XCTAssertThrowsError(try Base64URL.decode("ab$d".split(separator: ".")[0]))
    }
}
