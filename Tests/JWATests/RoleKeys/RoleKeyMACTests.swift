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
import CryptoKeys
import Foundation
import JSONWebAlgorithms
import JSONWebKey
import XCTest

final class RoleKeyMACTests: XCTestCase {
    private let message = Data("The quick brown fox jumps over the lazy dog".utf8)

    private static let everyAlgorithm: [(SigningAlgorithm, MACAlgorithm, Int)] = [
        (.HS256, .hmacSHA256, 32), (.HS384, .hmacSHA384, 48), (.HS512, .hmacSHA512, 64),
    ]

    private func macKey(_ algorithm: SigningAlgorithm, _ macAlgorithm: MACAlgorithm, bytes: Int, truncatesOutput: Bool = false) -> RecordingMACKey {
        RecordingMACKey(
            secretJWK: JWK(keyType: .octetSequence, key: SymmetricKey(size: .init(bitCount: bytes * 8)).withUnsafeBytes { Data($0) }),
            macAlgorithm: macAlgorithm,
            softwareAlgorithm: algorithm,
            truncatesOutput: truncatesOutput
        )
    }

    func testEveryHMACSignerAsksAMACKeyAndTheCodeVerifiesInSoftware() throws {
        for (algorithm, macAlgorithm, bytes) in Self.everyAlgorithm {
            let key = macKey(algorithm, macAlgorithm, bytes: bytes)

            let signature = try XCTUnwrap(algorithm.cryptoSigner).sign(data: message, key: key)

            XCTAssertEqual(key.macCalls, 1, algorithm.rawValue)
            XCTAssertTrue(
                try XCTUnwrap(algorithm.cryptoVerifier).verify(data: message, signature: signature, key: key.secretJWK),
                algorithm.rawValue
            )
        }
    }

    func testEveryHMACVerifierAsksAMACKey() throws {
        for (algorithm, macAlgorithm, bytes) in Self.everyAlgorithm {
            let key = macKey(algorithm, macAlgorithm, bytes: bytes)
            let signature = try XCTUnwrap(algorithm.cryptoSigner).sign(data: message, key: key.secretJWK)

            let verifier = try XCTUnwrap(algorithm.cryptoVerifier)

            XCTAssertTrue(try verifier.verify(data: message, signature: signature, key: key), algorithm.rawValue)
            XCTAssertFalse(
                try verifier.verify(data: Data("another message".utf8), signature: signature, key: key),
                algorithm.rawValue
            )
            XCTAssertEqual(key.checkCalls, 2, algorithm.rawValue)
        }
    }

    func testAMACKeyIsRefusedForAnotherHashWithoutBeingCalled() throws {
        let key = macKey(.HS256, .hmacSHA256, bytes: 32)

        XCTAssertThrowsError(try XCTUnwrap(SigningAlgorithm.HS384.cryptoSigner).sign(data: message, key: key)) { error in
            guard case .notValidPrivateKey? = error as? JSONWebAlgorithms.CryptoError else { return XCTFail("\(error)") }
        }
        XCTAssertThrowsError(
            try XCTUnwrap(SigningAlgorithm.HS384.cryptoVerifier).verify(data: message, signature: Data(count: 48), key: key)
        ) { error in
            guard case .notValidPublicKey? = error as? JSONWebAlgorithms.CryptoError else { return XCTFail("\(error)") }
        }
        XCTAssertEqual(key.macCalls + key.checkCalls, 0)
    }

    func testACodeOfTheWrongLengthFromAMACKeyIsRejected() throws {
        for (algorithm, macAlgorithm, bytes) in Self.everyAlgorithm {
            let key = macKey(algorithm, macAlgorithm, bytes: bytes, truncatesOutput: true)

            XCTAssertThrowsError(try XCTUnwrap(algorithm.cryptoSigner).sign(data: message, key: key)) { error in
                guard case let .invalidKeyOutput(_, expected, found)? = error as? JSONWebAlgorithms.CryptoError else {
                    return XCTFail("\(algorithm.rawValue): \(error)")
                }
                XCTAssertEqual(expected, bytes, algorithm.rawValue)
                XCTAssertEqual(found, bytes - 1, algorithm.rawValue)
            }
        }
    }

    func testAMACKeyGivesAnOctJWKWithoutItsBytes() throws {
        let key = macKey(.HS256, .hmacSHA256, bytes: 32)

        XCTAssertEqual(try key.jwk.keyType, .octetSequence)
        XCTAssertNil(try key.jwk.key)
    }
}
