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

#if !os(Android)
import _CryptoExtras
import Foundation
@testable import JSONWebAlgorithms
import JSONWebKey
import XCTest

final class RSAGeneratedKeyTests: XCTestCase {
    private let algorithms: [SigningAlgorithm] = [.RS256, .RS384, .RS512, .PS256, .PS384, .PS512]

    private func generateKey() throws -> JWK {
        try JWK(pem: _RSA.Signing.PrivateKey(keySize: .bits2048).pemRepresentation)
    }

    func testGeneratedKeysSignAndVerify() throws {
        let data = Data("Hello, World!".utf8)
        for _ in 0..<8 {
            let key = try generateKey()
            let publicKey = JWK(keyType: .rsa, e: key.e, n: key.n)
            for algorithm in algorithms {
                let signer = try XCTUnwrap(algorithm.cryptoSigner)
                let verifier = try XCTUnwrap(algorithm.cryptoVerifier)
                let signature = try signer.sign(data: data, key: key)
                XCTAssertTrue(try verifier.verify(data: data, signature: signature, key: key), algorithm.rawValue)
                XCTAssertTrue(try verifier.verify(data: data, signature: signature, key: publicKey), algorithm.rawValue)
            }
        }
    }

    func testPrivateExponentNotMatchingThePrimesIsRejected() throws {
        var key = try generateKey()
        var d = try XCTUnwrap(key.d)
        d[d.count - 1] ^= 0x02
        key.d = d
        XCTAssertThrowsError(try makeRSAKey(n: XCTUnwrap(key.n), e: XCTUnwrap(key.e), d: key.d, p: key.p, q: key.q))
    }

    func testModulusNotMatchingThePrimesIsRejected() throws {
        let key = try generateKey()
        let other = try generateKey()
        XCTAssertThrowsError(try makeRSAKey(n: XCTUnwrap(other.n), e: XCTUnwrap(key.e), d: key.d, p: key.p, q: key.q))
    }

    // CryptoSwift writes some private key integers with a leading zero that DER does not allow.
    func testNonMinimalDERIntegersAreShortened() throws {
        let nonMinimal: [UInt8] = [
            0x30, 0x10,
            0x02, 0x01, 0x00,
            0x02, 0x02, 0x00, 0x80,
            0x02, 0x02, 0x00, 0x4D,
            0x02, 0x03, 0x00, 0x00, 0x01
        ]
        let minimal: [UInt8] = [
            0x30, 0x0D,
            0x02, 0x01, 0x00,
            0x02, 0x02, 0x00, 0x80,
            0x02, 0x01, 0x4D,
            0x02, 0x01, 0x01
        ]

        XCTAssertEqual([UInt8](try RSAKeyDER.minimalIntegers(in: Data(nonMinimal))), minimal)
        XCTAssertEqual([UInt8](try RSAKeyDER.minimalIntegers(in: Data(minimal))), minimal)
        XCTAssertThrowsError(try RSAKeyDER.minimalIntegers(in: Data(nonMinimal.dropLast())))
    }

    func testManyGeneratedKeysAreAcceptedBySwiftCrypto() throws {
        for _ in 0..<40 {
            let key = try generateKey()
            let rsaKey = try makeRSAKey(n: XCTUnwrap(key.n), e: XCTUnwrap(key.e), d: key.d, p: key.p, q: key.q)
            let der = try RSAKeyDER.externalRepresentation(of: rsaKey)
            XCTAssertNoThrow(try _RSA.Signing.PrivateKey(derRepresentation: der))
        }
    }
}
#endif
