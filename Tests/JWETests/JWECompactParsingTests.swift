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
import JSONWebAlgorithms
import JSONWebKey
@testable import JSONWebEncryption
import Tools
import XCTest

/// A compact JWE is five Base64URL parts separated by dots; the encrypted key part is empty for
/// direct encryption and ECDH-ES.
final class JWECompactParsingTests: XCTestCase {

    private let payload = Data("The quick brown fox".utf8)
    private let recipient = P256.KeyAgreement.PrivateKey()

    private func compact() throws -> String {
        try JWE(
            payload: payload,
            keyManagementAlg: .ecdhES,
            encryptionAlgorithm: .a256GCM,
            recipientKey: recipient.publicKey
        ).compactSerialization
    }

    private func assertInvalidCompactString(
        _ expression: @autoclosure () throws -> some Any,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertThrowsError(try expression(), file: file, line: line) { error in
            guard case JWE.JWEError.invalidJWECompactString = error else {
                return XCTFail("Unexpected error \(error)", file: file, line: line)
            }
        }
    }

    func testCompactStringIsParsedAndDecrypted() throws {
        let compact = try compact()

        let parsed = try JWE(compactString: compact)

        XCTAssertEqual(parsed.compactSerialization, compact)
        XCTAssertEqual(parsed.encryptedKey, Data())
        XCTAssertEqual(try parsed.decrypt(recipientKey: recipient), payload)
    }

    func testCompactStringWithFourPartsIsRefused() throws {
        let parts = try compact().split(separator: ".", omittingEmptySubsequences: false)

        assertInvalidCompactString(try JWE(compactString: parts.dropLast().joined(separator: ".")))
    }

    func testCompactStringWithSixPartsIsRefused() throws {
        let compact = try compact()

        assertInvalidCompactString(try JWE(compactString: compact + "."))
        assertInvalidCompactString(try JWE(compactString: compact + ".AAAA"))
    }

    func testEmptyStringIsRefused() {
        assertInvalidCompactString(try JWE(compactString: ""))
    }

    func testNonASCIICharactersAreRefused() throws {
        let parts = try compact().split(separator: ".", omittingEmptySubsequences: false).map(String.init)

        XCTAssertThrowsError(try JWE(compactString: [parts[0], parts[1], "é" + parts[2], parts[3], parts[4]].joined(separator: ".")))
    }

    func testHeaderBytesAreAuthenticatedAsReceived() throws {
        var parts = try compact().split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        let header = try Base64URL.decode(parts[0])
        parts[0] = Base64URL.encode(header + Data(" ".utf8))

        let changed = try JWE(compactString: parts.joined(separator: "."))

        XCTAssertEqual(changed.protectedHeaderData, header + Data(" ".utf8))
        XCTAssertThrowsError(try changed.decrypt(recipientKey: recipient))
    }
}
