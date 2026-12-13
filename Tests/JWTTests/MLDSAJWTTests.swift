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
@testable import JSONWebToken
import JSONWebSignature
import Tools
import XCTest

/// Tests for JWT signed with ML-DSA-65 and ML-DSA-87, [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html).
///
/// On Apple platforms older than version 26 the tests are skipped, the operating system has no ML-DSA there.
final class MLDSAJWTTests: XCTestCase {

    private func keys() throws -> [(algorithm: SigningAlgorithm, key: JWK)] {
        guard #available(iOS 26.0, macOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *) else {
            throw XCTSkip("ML-DSA needs version 26 of the Apple operating systems")
        }
        return [
            (.MLDSA65, try MLDSA65.PrivateKey().jwkRepresentation),
            (.MLDSA87, try MLDSA87.PrivateKey().jwkRepresentation)
        ]
    }

    private func claims() -> MockExampleClaims {
        MockExampleClaims(
            iss: "testAlice",
            sub: "Alice",
            exp: Date().addingTimeInterval(3600),
            testClaim: "testedClaim"
        )
    }

    func testSignedJWTVerifiesAndKeepsItsClaims() async throws {
        for (algorithm, key) in try keys() {
            let jwtString = try JWT.signed(
                payload: claims(),
                protectedHeader: DefaultJWSHeaderImpl(algorithm: algorithm),
                key: key
            ).jwtString

            let verified = try await JWT.verify(jwtString: jwtString, senderKey: key.publicKey)
            let payload = try JSONDecoder.jwt.decode(MockExampleClaims.self, from: verified.payload)

            XCTAssertEqual(payload.iss, "testAlice", algorithm.rawValue)
            XCTAssertEqual(payload.testClaim, "testedClaim", algorithm.rawValue)
            guard case .jws(let jws) = verified.format else {
                return XCTFail("Wrong JWT format")
            }
            XCTAssertEqual(jws.protectedHeader.algorithm, algorithm)
            XCTAssertEqual(jws.protectedHeader.type, "JWT")
        }
    }

    func testJWTSignedByAnotherKeyIsRefused() async throws {
        for ((algorithm, key), (_, attackerKey)) in zip(try keys(), try keys()) {
            let jwtString = try JWT.signed(
                payload: claims(),
                protectedHeader: DefaultJWSHeaderImpl(algorithm: algorithm),
                key: attackerKey
            ).jwtString

            do {
                _ = try await JWT.verify(jwtString: jwtString, senderKey: key.publicKey)
                XCTFail("\(algorithm.rawValue): a JWT signed by another key was accepted")
            } catch {}
        }
    }

    func testExpiredJWTIsRefused() async throws {
        for (algorithm, key) in try keys() {
            let jwtString = try JWT.signed(
                payload: MockExampleClaims(iss: "testAlice", exp: Date(timeIntervalSince1970: 1_000_000_000)),
                protectedHeader: DefaultJWSHeaderImpl(algorithm: algorithm),
                key: key
            ).jwtString

            do {
                _ = try await JWT.verify(jwtString: jwtString, senderKey: key.publicKey)
                XCTFail("\(algorithm.rawValue): an expired JWT was accepted")
            } catch {}
        }
    }

    /// The inner JWT is signed with ML-DSA-65 and the outer one with ML-DSA-87.
    func testNestedJWTVerifiesEveryLayer() async throws {
        let all = try keys()
        let (innerAlgorithm, innerKey) = all[0]
        let (outerAlgorithm, outerKey) = all[1]
        let stranger = try keys()[0].key

        let token = try JWT.signedAsNested(
            payload: claims(),
            protectedHeader: DefaultJWSHeaderImpl(algorithm: outerAlgorithm),
            key: outerKey,
            nestedProtectedHeader: DefaultJWSHeaderImpl(algorithm: innerAlgorithm),
            nestedKey: innerKey
        ).compactSerialization

        let verified = try await JWT.verify(
            jwtString: token,
            senderKey: outerKey.publicKey,
            nestedKeys: [innerKey.publicKey]
        )
        let payload = try JSONDecoder.jwt.decode(MockExampleClaims.self, from: verified.payload)
        XCTAssertEqual(payload.iss, "testAlice")

        do {
            _ = try await JWT.verify(
                jwtString: token,
                senderKey: outerKey.publicKey,
                nestedKeys: [stranger.publicKey]
            )
            XCTFail("A nested JWT was accepted with a key that did not sign its inner layer")
        } catch {}
    }
}
