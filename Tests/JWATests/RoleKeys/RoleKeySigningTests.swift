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

import _CryptoExtras
import Crypto
import CryptoKeys
import Foundation
import JSONWebAlgorithms
import JSONWebKey
import XCTest

final class RoleKeySigningTests: XCTestCase {
    private let message = Data("The quick brown fox jumps over the lazy dog".utf8)

    private static let rsaJWK: JWK = {
        try! JWK(pem: _RSA.Signing.PrivateKey(keySize: .bits2048).pemRepresentation)
    }()

    private func roleKey(
        _ algorithm: SigningAlgorithm,
        output: RecordingSigningKey.Output = .raw
    ) throws -> RecordingSigningKey {
        let privateJWK: JWK
        let signatureAlgorithm: SignatureAlgorithm
        switch algorithm {
        case .ES256: (privateJWK, signatureAlgorithm) = (.testingES256Pair, .ecdsaSHA256)
        case .ES384: (privateJWK, signatureAlgorithm) = (.testingES384Pair, .ecdsaSHA384)
        case .ES512: (privateJWK, signatureAlgorithm) = (.testingES521Pair, .ecdsaSHA512)
        case .ES256K: (privateJWK, signatureAlgorithm) = (.testingES256KSigningPair, .ecdsaSHA256)
        case .EdDSA: (privateJWK, signatureAlgorithm) = (.testingCurve25519KPair, .ed25519)
        case .HS256: (privateJWK, signatureAlgorithm) = (Self.octJWK(bytes: 32), .hmacSHA256)
        case .HS384: (privateJWK, signatureAlgorithm) = (Self.octJWK(bytes: 48), .hmacSHA384)
        case .HS512: (privateJWK, signatureAlgorithm) = (Self.octJWK(bytes: 64), .hmacSHA512)
        case .RS256: (privateJWK, signatureAlgorithm) = (Self.rsaJWK, .rsaPKCS1SHA256)
        case .RS384: (privateJWK, signatureAlgorithm) = (Self.rsaJWK, .rsaPKCS1SHA384)
        case .RS512: (privateJWK, signatureAlgorithm) = (Self.rsaJWK, .rsaPKCS1SHA512)
        case .PS256: (privateJWK, signatureAlgorithm) = (Self.rsaJWK, .rsaPSSSHA256)
        case .PS384: (privateJWK, signatureAlgorithm) = (Self.rsaJWK, .rsaPSSSHA384)
        case .PS512: (privateJWK, signatureAlgorithm) = (Self.rsaJWK, .rsaPSSSHA512)
        case .MLDSA65, .MLDSA87:
            guard #available(iOS 26.0, macOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *) else {
                throw XCTSkip("ML-DSA needs iOS 26, macOS 26 or later")
            }
            (privateJWK, signatureAlgorithm) = algorithm == .MLDSA65
                ? (try MLDSA65.PrivateKey().jwkRepresentation, .mlDSA65)
                : (try MLDSA87.PrivateKey().jwkRepresentation, .mlDSA87)
        default: throw XCTSkip("\(algorithm) has no signer")
        }
        return RecordingSigningKey(
            privateJWK: privateJWK,
            signatureAlgorithm: signatureAlgorithm,
            softwareAlgorithm: algorithm,
            output: output
        )
    }

    private static func octJWK(bytes: Int) -> JWK {
        JWK(keyType: .octetSequence, key: SymmetricKey(size: .init(bitCount: bytes * 8)).withUnsafeBytes { Data($0) })
    }

    private static var everyAlgorithm: [SigningAlgorithm] {
        let classical: [SigningAlgorithm] = [
            .ES256, .ES384, .ES512, .ES256K, .EdDSA,
            .HS256, .HS384, .HS512,
            .RS256, .RS384, .RS512, .PS256, .PS384, .PS512,
        ]
        guard #available(iOS 26.0, macOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *) else {
            return classical
        }
        return classical + [.MLDSA65, .MLDSA87]
    }

    private func softwareVerificationJWK(of key: RecordingSigningKey) throws -> JWK {
        key.privateJWK.keyType == .octetSequence ? key.privateJWK : try JWK(publicKeyMaterial: key.publicKeyMaterial)
    }

    func testEverySignerAsksARoleKeyToSignAndTheSignatureVerifiesInSoftware() throws {
        for algorithm in Self.everyAlgorithm {
            let key = try roleKey(algorithm)

            let signature = try XCTUnwrap(algorithm.cryptoSigner).sign(data: message, key: key)

            XCTAssertEqual(key.signCalls, 1, algorithm.rawValue)
            XCTAssertTrue(
                try XCTUnwrap(algorithm.cryptoVerifier).verify(
                    data: message,
                    signature: signature,
                    key: softwareVerificationJWK(of: key)
                ),
                algorithm.rawValue
            )
        }
    }

    func testEveryVerifierAsksARoleKeyToVerify() throws {
        for algorithm in Self.everyAlgorithm {
            let key = try roleKey(algorithm)
            let signature = try XCTUnwrap(algorithm.cryptoSigner).sign(data: message, key: key.privateJWK)

            let verifier = try XCTUnwrap(algorithm.cryptoVerifier)

            XCTAssertTrue(try verifier.verify(data: message, signature: signature, key: key), algorithm.rawValue)
            XCTAssertFalse(
                try verifier.verify(data: Data("another message".utf8), signature: signature, key: key),
                algorithm.rawValue
            )
            XCTAssertEqual(key.verifyCalls, 2, algorithm.rawValue)
        }
    }

    func testASignerTurnsADERSignatureFromAKeyIntoRaw() throws {
        let coordinateLengths: [SigningAlgorithm: Int] = [.ES256: 32, .ES384: 48, .ES512: 66, .ES256K: 32]
        for (algorithm, coordinateLength) in coordinateLengths {
            let key = try roleKey(algorithm, output: .der)

            let signature = try XCTUnwrap(algorithm.cryptoSigner).sign(data: message, key: key)

            XCTAssertEqual(signature.count, coordinateLength * 2, algorithm.rawValue)
            XCTAssertTrue(
                try XCTUnwrap(algorithm.cryptoVerifier).verify(
                    data: message,
                    signature: signature,
                    key: softwareVerificationJWK(of: key)
                ),
                algorithm.rawValue
            )
        }
    }

    func testASignerRefusesAKeyThatDoesNotSupportItsAlgorithmWithoutCallingIt() throws {
        let key = try roleKey(.ES384)

        XCTAssertThrowsError(try XCTUnwrap(SigningAlgorithm.ES256.cryptoSigner).sign(data: message, key: key)) { error in
            guard case .notValidPrivateKey? = error as? JSONWebAlgorithms.CryptoError else { return XCTFail("\(error)") }
        }
        XCTAssertThrowsError(try XCTUnwrap(SigningAlgorithm.ES256.cryptoVerifier).verify(data: message, signature: Data(count: 64), key: key)) { error in
            guard case .notValidPublicKey? = error as? JSONWebAlgorithms.CryptoError else { return XCTFail("\(error)") }
        }
        XCTAssertEqual(key.signCalls, 0)
        XCTAssertEqual(key.verifyCalls, 0)
    }

    func testASignerRefusesAKeyOnAnotherCurveWithoutCallingIt() throws {
        let secp256k1Key = try roleKey(.ES256K)
        let p256Key = try roleKey(.ES256)

        XCTAssertThrowsError(try XCTUnwrap(SigningAlgorithm.ES256.cryptoSigner).sign(data: message, key: secp256k1Key)) { error in
            guard case .notValidPrivateKey? = error as? JSONWebAlgorithms.CryptoError else { return XCTFail("\(error)") }
        }
        XCTAssertThrowsError(try XCTUnwrap(SigningAlgorithm.ES256K.cryptoSigner).sign(data: message, key: p256Key)) { error in
            guard case .notValidPrivateKey? = error as? JSONWebAlgorithms.CryptoError else { return XCTFail("\(error)") }
        }
        XCTAssertThrowsError(try XCTUnwrap(SigningAlgorithm.ES256.cryptoVerifier).verify(data: message, signature: Data(count: 64), key: secp256k1Key))
        XCTAssertEqual(secp256k1Key.signCalls + secp256k1Key.verifyCalls + p256Key.signCalls, 0)
    }

    func testASignatureOfTheWrongLengthFromAKeyIsRejected() throws {
        var expectedLengths: [SigningAlgorithm: Int] = [
            .ES256: 64, .ES512: 132, .EdDSA: 64, .HS256: 32, .HS512: 64, .RS256: 256, .PS512: 256,
        ]
        if #available(iOS 26.0, macOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *) {
            expectedLengths[.MLDSA65] = 3309
            expectedLengths[.MLDSA87] = 4627
        }
        for (algorithm, expectedLength) in expectedLengths {
            let key = try roleKey(algorithm, output: .truncated)

            XCTAssertThrowsError(try XCTUnwrap(algorithm.cryptoSigner).sign(data: message, key: key)) { error in
                guard case let .invalidKeyOutput(_, expected, found)? = error as? JSONWebAlgorithms.CryptoError else {
                    return XCTFail("\(algorithm.rawValue): \(error)")
                }
                XCTAssertEqual(expected, expectedLength, algorithm.rawValue)
                XCTAssertEqual(found, expectedLength - 1, algorithm.rawValue)
            }
        }
    }
}
