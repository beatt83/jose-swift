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
import CryptoSwift
import Foundation
import JSONWebAlgorithms
import XCTest

/// AES-CBC with HMAC (RFC 7518 §5.2): the ciphertext is AES-CBC with PKCS#7 padding under the second
/// half of the key, the tag an HMAC under the first half.
final class AESCBCHMACTests: XCTestCase {

    private let iv = Data((0 ..< 16).map { UInt8($0 * 7) })
    private let aad = Data("eyJhbGciOiJkaXIiLCJlbmMiOiJBMTI4Q0JDLUhTMjU2In0".utf8)

    private func cryptoSwiftCiphertext(_ payload: Data, key: Data) throws -> Data {
        let encKey = key.suffix(key.count / 2)
        return Data(try CryptoSwift.AES(key: Array(encKey), blockMode: CBC(iv: Array(iv)), padding: .pkcs7).encrypt(Array(payload)))
    }

    private func check<H: Crypto.HashFunction>(_ hash: H.Type, keyLength: Int, tagLength: Int) throws {
        let key = Data((0 ..< keyLength).map { UInt8($0) })
        for length in [0, 1, 15, 16, 17, 1000] {
            let payload = Data((0 ..< length).map { UInt8(truncatingIfNeeded: $0 * 31) })
            let (cipher, tag) = try AESCBC_SHA<H>.encrypt(
                payload: payload,
                cek: key,
                authenticationTagLength: tagLength,
                initializationVector: iv,
                additionalAuthenticatedData: aad
            )
            XCTAssertEqual(cipher, try cryptoSwiftCiphertext(payload, key: key), "\(H.self) \(length)")
            XCTAssertEqual(tag.count, tagLength)
            let decrypted = try AESCBC_SHA<H>.decrypt(
                cipher: cipher,
                cek: key,
                authenticationTagLength: tagLength,
                initializationVector: iv,
                additionalAuthenticatedData: aad,
                authenticationTag: tag
            )
            XCTAssertEqual(decrypted, payload, "\(H.self) \(length)")
        }
    }

    func testA128CBCHS256MatchesCryptoSwiftAndRoundTrips() throws {
        try check(SHA256.self, keyLength: 32, tagLength: 16)
    }

    func testA192CBCHS384MatchesCryptoSwiftAndRoundTrips() throws {
        try check(SHA384.self, keyLength: 48, tagLength: 24)
    }

    func testA256CBCHS512MatchesCryptoSwiftAndRoundTrips() throws {
        try check(SHA512.self, keyLength: 64, tagLength: 32)
    }

    func testTamperedTagIsRefused() throws {
        let key = Data(repeating: 5, count: 32)
        let (cipher, tag) = try AESCBC_SHA<SHA256>.encrypt(
            payload: Data("payload".utf8),
            cek: key,
            authenticationTagLength: 16,
            initializationVector: iv,
            additionalAuthenticatedData: aad
        )
        var tampered = tag
        tampered[0] ^= 1
        XCTAssertThrowsError(try AESCBC_SHA<SHA256>.decrypt(
            cipher: cipher,
            cek: key,
            authenticationTagLength: 16,
            initializationVector: iv,
            additionalAuthenticatedData: aad,
            authenticationTag: tampered
        )) {
            guard case JSONWebAlgorithms.CryptoError.decryptionFailedAuthenticationTagDoesntMatch = $0 else { return XCTFail("\($0)") }
        }
    }

    func testInitializationVectorOfTheWrongSizeIsRefused() {
        XCTAssertThrowsError(try AESCBC_SHA<SHA256>.encrypt(
            payload: Data("payload".utf8),
            cek: Data(repeating: 5, count: 32),
            authenticationTagLength: 16,
            initializationVector: Data(repeating: 0, count: 12),
            additionalAuthenticatedData: aad
        ))
    }
}
