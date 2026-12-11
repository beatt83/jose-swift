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

import Crypto
import JSONWebAlgorithms
import JSONWebKey
@testable import JSONWebSignature
import Tools
import XCTest

final class HMACKeyTests: XCTestCase {

    private let payload = Data(#"{"sub":"user123"}"#.utf8)

    private func hmacToken(alg: SigningAlgorithm, secret: Data) throws -> String {
        let header = Base64URL.encode(Data(#"{"alg":"\#(alg.rawValue)"}"#.utf8))
        let input = header + "." + Base64URL.encode(payload)
        let key = SymmetricKey(data: secret)
        let mac: Data
        switch alg {
        case .HS256: mac = Data(HMAC<SHA256>.authenticationCode(for: Data(input.utf8), using: key))
        case .HS384: mac = Data(HMAC<SHA384>.authenticationCode(for: Data(input.utf8), using: key))
        case .HS512: mac = Data(HMAC<SHA512>.authenticationCode(for: Data(input.utf8), using: key))
        default: throw JWS.JWSError.somethingWentWrong
        }
        return input + "." + Base64URL.encode(mac)
    }

    private func assertRawDataRefused(
        _ token: String,
        key: Data,
        algorithm: SigningAlgorithm,
        line: UInt = #line
    ) {
        XCTAssertThrowsError(try JWS(jwsString: token).verify(key: key), line: line) { error in
            guard case JWS.JWSError.rawDataKeyNotAllowedForHMAC(let refused) = error else {
                return XCTFail("Unexpected error \(error)", line: line)
            }
            XCTAssertEqual(refused, algorithm, line: line)
        }
    }

    func testPublicKeyBytesAsHMACSecretAreRefused() throws {
        let p256Public = P256.Signing.PrivateKey().publicKey.rawRepresentation
        let ed25519Public = Curve25519.Signing.PrivateKey().publicKey.rawRepresentation
        let secp256k1Public = try JWK.testingES256KPair.publicKey.jwk.x.flatMap { x in
            try JWK.testingES256KPair.publicKey.jwk.y.map { Data([0x04]) + x + $0 }
        }

        for publicBytes in [p256Public, ed25519Public, secp256k1Public].compactMap({ $0 }) {
            assertRawDataRefused(try hmacToken(alg: .HS256, secret: publicBytes), key: publicBytes, algorithm: .HS256)
        }
    }

    func testRawDataKeyIsRefusedForEveryHMACAlgorithm() throws {
        let secret = Data((0..<64).map { UInt8($0) })
        for alg in [SigningAlgorithm.HS256, .HS384, .HS512] {
            assertRawDataRefused(try hmacToken(alg: alg, secret: secret), key: secret, algorithm: alg)
        }
    }

    func testRawDataKeyIsRefusedThroughOtherVerifyFunctions() throws {
        let secret = Data((0..<32).map { UInt8($0) })
        let token = try hmacToken(alg: .HS256, secret: secret)
        XCTAssertThrowsError(try JWS.verify(jwsString: token, payload: Data(), key: secret))

        let parts = token.components(separatedBy: ".")
        let json = Data(#"{"payload":"\#(parts[1])","signatures":[{"protected":"\#(parts[0])","signature":"\#(parts[2])"}]}"#.utf8)
        XCTAssertNotEqual(try? JWS.verify(jwsJson: json, key: secret), true)
        XCTAssertNotEqual(try? JWS.verify(jwsJson: json, keys: [secret]), true)
    }

    func testTypedKeysVerifyHMAC() throws {
        let secret = Data((0..<64).map { UInt8($0) })
        for alg in [SigningAlgorithm.HS256, .HS384, .HS512] {
            let token = try hmacToken(alg: alg, secret: secret)
            XCTAssertTrue(try JWS(jwsString: token).verify(key: SymmetricKey(data: secret)))
            XCTAssertTrue(try JWS(jwsString: token).verify(key: JWK(keyType: .octetSequence, key: secret)))
        }
    }

    func testSigningWithRawDataKeyStillWorks() throws {
        let secret = Data((0..<32).map { UInt8($0) })
        let jws = try JWS(payload: payload, protectedHeader: DefaultJWSHeaderImpl(algorithm: .HS256), key: secret)
        XCTAssertTrue(try JWS(jwsString: jws.compactSerialization).verify(key: SymmetricKey(data: secret)))
    }

    func testTypedNonSymmetricKeyIsRefusedForHMAC() throws {
        let privateKey = P256.Signing.PrivateKey()
        let token = try hmacToken(alg: .HS256, secret: privateKey.publicKey.rawRepresentation)
        XCTAssertThrowsError(try JWS(jwsString: token).verify(key: privateKey.publicKey)) { error in
            guard case JWS.JWSError.keyAlgorithmAndHeaderAlgorithmAreNotEqual = error else {
                return XCTFail("Unexpected error \(error)")
            }
        }
    }

    func testRawDataKeysStillVerifyAsymmetricAlgorithms() throws {
        let p256 = P256.Signing.PrivateKey()
        let es256 = try JWS(payload: payload, protectedHeader: DefaultJWSHeaderImpl(algorithm: .ES256), key: p256)
        XCTAssertTrue(try JWS(jwsString: es256.compactSerialization).verify(key: p256.publicKey.rawRepresentation))

        let ed25519 = Curve25519.Signing.PrivateKey()
        let edDSA = try JWS(payload: payload, protectedHeader: DefaultJWSHeaderImpl(algorithm: .EdDSA), key: ed25519)
        XCTAssertTrue(try JWS(jwsString: edDSA.compactSerialization).verify(key: ed25519.publicKey.rawRepresentation))
    }

    func testErrorExplainsWhatToUse() {
        let description = JWS.JWSError.rawDataKeyNotAllowedForHMAC(algorithm: .HS384).localizedDescription
        XCTAssertTrue(description.contains("HS384"))
        XCTAssertTrue(description.contains("SymmetricKey"))
    }
}
