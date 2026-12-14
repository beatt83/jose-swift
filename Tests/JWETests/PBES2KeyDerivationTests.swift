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

import CryptoSwift
import Foundation
@testable import JSONWebAlgorithms
import XCTest

/// PBES2 derives its key-wrapping key with PBKDF2 (RFC 8018) over the salt input of RFC 7518 §4.8.1.1.
final class PBES2KeyDerivationTests: XCTestCase {

    func testSHA256MatchesThePublishedPBKDF2Vector() throws {
        // RFC 7914 §11: PBKDF2-HMAC-SHA-256, P = "passwd", S = "salt", c = 1. PBES2-HS256 keeps the first 16 bytes.
        let result = try PBES2SHAKeyDerivation.derive(
            password: Data("passwd".utf8),
            saltInput: Data("salt".utf8),
            saltCount: 1,
            variant: .sha2(.sha256)
        )
        XCTAssertEqual(result.derivedKey.toHexString(), "55ac046e56e3089fec1691c22544b605")
    }

    func testEveryVariantMatchesCryptoSwift() throws {
        let password = Data("Thus from my lips, by yours, my sin is purged.".utf8)
        let salt = Data((0 ..< 24).map { UInt8($0) })
        let variants: [(CryptoSwift.HMAC.Variant, Int)] = [(.sha2(.sha256), 16), (.sha2(.sha384), 24), (.sha2(.sha512), 32)]
        for (variant, keyLength) in variants {
            for count in [1, 2, 1000, 4096] {
                let expected = try PKCS5.PBKDF2(
                    password: password.bytes,
                    salt: salt.bytes,
                    iterations: count,
                    keyLength: keyLength,
                    variant: variant
                ).calculate()
                let result = try PBES2SHAKeyDerivation.derive(
                    password: password,
                    saltInput: salt,
                    saltCount: count,
                    variant: variant
                )
                XCTAssertEqual(result.derivedKey, Data(expected), "\(variant) \(count)")
                XCTAssertEqual(result.count, count)
                XCTAssertEqual(result.input, salt)
            }
        }
    }

    func testOtherVariantsAreRefused() {
        XCTAssertThrowsError(try PBES2SHAKeyDerivation.derive(
            password: Data("password".utf8),
            saltInput: Data("salt".utf8),
            saltCount: 1,
            variant: .sha1
        ))
    }
}
