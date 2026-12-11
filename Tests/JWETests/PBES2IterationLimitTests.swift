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

@testable import JSONWebAlgorithms
@testable import JSONWebEncryption
import JSONWebKey
import Tools
import XCTest

final class PBES2IterationLimitTests: XCTestCase {

    private let password = Data("secret".utf8)

    private func pbes2Token(iterationCount: Int) -> String {
        let header = #"{"alg":"PBES2-HS256+A128KW","enc":"A128GCM","p2s":"\#(Base64URL.encode(Data(repeating: 1, count: 16)))","p2c":\#(iterationCount)}"#
        return [
            Base64URL.encode(Data(header.utf8)),
            Base64URL.encode(Data(repeating: 2, count: 24)),
            Base64URL.encode(Data(repeating: 3, count: 12)),
            Base64URL.encode(Data(repeating: 4, count: 8)),
            Base64URL.encode(Data(repeating: 5, count: 16))
        ].joined(separator: ".")
    }

    private func assertRefusedQuickly(
        _ expression: () throws -> Data,
        line: UInt = #line,
        check: (Error) -> Bool
    ) {
        let start = Date()
        XCTAssertThrowsError(try expression(), line: line) { error in
            XCTAssertTrue(check(error), "Unexpected error \(error)", line: line)
        }
        XCTAssertLessThan(Date().timeIntervalSince(start), 0.5, "Key derivation ran", line: line)
    }

    private func isInvalidCount(_ expected: Int) -> (Error) -> Bool {
        { error in
            guard case JWE.JWEError.invalidPBES2IterationCount(let count, _) = error else { return false }
            return count == expected
        }
    }

    private func isMissingPassword(_ error: Error) -> Bool {
        guard case JWE.JWEError.missingPassword = error else { return false }
        return true
    }

    func testIterationCountAboveTheMaximumIsRefused() {
        let token = pbes2Token(iterationCount: 400_000)
        assertRefusedQuickly({ try JWE.decrypt(compactString: token, password: password) }, check: isInvalidCount(400_000))
    }

    func testIterationCountBelowOneIsRefused() {
        for count in [0, -1] {
            let token = pbes2Token(iterationCount: count)
            assertRefusedQuickly({ try JWE.decrypt(compactString: token, password: password) }, check: isInvalidCount(count))
        }
    }

    func testDecryptingWithoutPasswordIsRefused() {
        let token = pbes2Token(iterationCount: 200_000)
        assertRefusedQuickly({ try JWE.decrypt(compactString: token) }, check: isMissingPassword)
        assertRefusedQuickly(
            { try JWE.decrypt(compactString: token, recipientKey: JWK(keyType: .octetSequence, key: Data(repeating: 0, count: 16))) },
            check: isMissingPassword
        )
    }

    func testKeyDerivationRefusesIterationCountBelowOne() {
        XCTAssertThrowsError(try PBES2SHAKeyDerivation.derive(
            password: password,
            saltInput: Data(repeating: 1, count: 16),
            saltCount: 0,
            variant: .sha2(.sha256)
        ))
    }

    func testIterationCountWithinTheLimitStillDecrypts() throws {
        let jwe = try JWE(
            payload: Data("Hello".utf8),
            keyManagementAlg: .pbes2HS256A128KW,
            encryptionAlgorithm: .a128GCM,
            password: password,
            saltLength: 16,
            iterationCount: 8192
        )
        XCTAssertEqual(try JWE.decrypt(compactString: jwe.compactSerialization, password: password), Data("Hello".utf8))
    }

    func testCustomMaximumIsHonoured() throws {
        let jwe = try JWE(
            payload: Data("Hello".utf8),
            keyManagementAlg: .pbes2HS256A128KW,
            encryptionAlgorithm: .a128GCM,
            password: password,
            saltLength: 16,
            iterationCount: 4096
        )
        let container = JWE.encryptionModuleContainer
        let original = container.encryptionModule
        defer { container.setEncryptionModule(original) }

        container.setEncryptionModule(.default.withPBES2MaximumIterationCount(2000))
        assertRefusedQuickly(
            { try JWE.decrypt(compactString: jwe.compactSerialization, password: password) },
            check: isInvalidCount(4096)
        )

        container.setEncryptionModule(.default.withPBES2MaximumIterationCount(4096))
        XCTAssertEqual(try JWE.decrypt(compactString: jwe.compactSerialization, password: password), Data("Hello".utf8))
    }

    func testMaximumBelowOneRefusesEveryToken() {
        let container = JWE.encryptionModuleContainer
        let original = container.encryptionModule
        defer { container.setEncryptionModule(original) }

        container.setEncryptionModule(.default.withPBES2MaximumIterationCount(0))
        let token = pbes2Token(iterationCount: 1000)
        assertRefusedQuickly({ try JWE.decrypt(compactString: token, password: password) }, check: isInvalidCount(1000))
    }

    func testDefaultMaximum() {
        XCTAssertEqual(JWEEncryptionModule.defaultPBES2MaximumIterationCount, 300_000)
    }
}
