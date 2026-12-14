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

/// Tests for the `Ed25519` algorithm name of RFC 9864, the fully-specified name of `EdDSA`.
final class Ed25519Tests: XCTestCase {

    private let payload = Data("Example of Ed25519 signing".utf8)

    private func header(of compact: String) throws -> [String: String] {
        let encoded = try XCTUnwrap(compact.split(separator: ".").first)
        return try XCTUnwrap(JSONSerialization.jsonObject(with: try Base64URL.decode(String(encoded))) as? [String: String])
    }

    func testSignAndVerify() throws {
        let privateKey = Curve25519.Signing.PrivateKey()

        let jws = try JWS(payload: payload, protectedHeader: DefaultJWSHeaderImpl(algorithm: .Ed25519), key: privateKey)
        let compact = jws.compactSerialization

        XCTAssertEqual(try header(of: compact), ["alg": "Ed25519"])
        XCTAssertEqual(jws.signature.count, 64)
        XCTAssertTrue(try JWS(jwsString: compact).verify(key: privateKey.publicKey))
        XCTAssertFalse(try JWS(jwsString: compact).verify(key: Curve25519.Signing.PrivateKey().publicKey))
    }

    func testSignAndVerifyWithARawDataKey() throws {
        let key = Curve25519.Signing.PrivateKey()

        let jws = try JWS(payload: payload, protectedHeader: DefaultJWSHeaderImpl(algorithm: .Ed25519), key: key.rawRepresentation)

        XCTAssertTrue(try JWS(jwsString: jws.compactSerialization).verify(key: key.publicKey.rawRepresentation))
    }

    // The signature is the one of EdDSA. Only the name in the header differs, and the header is signed.
    func testSignatureIsBoundToTheAlgorithmName() throws {
        let privateKey = Curve25519.Signing.PrivateKey()
        let compact = try JWS(
            payload: payload,
            protectedHeader: DefaultJWSHeaderImpl(algorithm: .Ed25519),
            key: privateKey
        ).compactSerialization
        var parts = compact.components(separatedBy: ".")
        parts[0] = Base64URL.encode(Data(#"{"alg":"EdDSA"}"#.utf8))

        XCTAssertFalse(try JWS(jwsString: parts.joined(separator: ".")).verify(key: privateKey.publicKey))
    }

    // The example of RFC 8037, appendix A.4, keeps verifying under the older name.
    func testEdDSAExampleOfRFC8037StillVerifies() throws {
        let publicKey = try Curve25519.Signing.PublicKey(
            rawRepresentation: Base64URL.decode("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
        )
        let compact = "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc"
            + ".hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg"

        let jws = try JWS(jwsString: compact)

        XCTAssertEqual(jws.protectedHeader.algorithm, .EdDSA)
        XCTAssertEqual(jws.payload, payload)
        XCTAssertTrue(try jws.verify(key: publicKey))
    }

    func testAlgorithmChosenForAKey() throws {
        var key = try Curve25519.Signing.PrivateKey().jwk
        XCTAssertEqual(try key.signingAlgorithm(), .EdDSA)

        key.algorithm = "EdDSA"
        XCTAssertEqual(try key.signingAlgorithm(), .EdDSA)

        key.algorithm = "Ed25519"
        XCTAssertEqual(try key.signingAlgorithm(), .Ed25519)
    }

    func testSignerAndVerifierReportTheirAlgorithm() {
        XCTAssertEqual(SigningAlgorithm.Ed25519.cryptoSigner?.algorithm, "Ed25519")
        XCTAssertEqual(SigningAlgorithm.Ed25519.cryptoVerifier?.algorithm, "Ed25519")
        XCTAssertEqual(SigningAlgorithm.EdDSA.cryptoSigner?.algorithm, "EdDSA")
        XCTAssertEqual(SigningAlgorithm.EdDSA.cryptoVerifier?.algorithm, "EdDSA")
        XCTAssertEqual(EdDSASigner().algorithm, "EdDSA")
        XCTAssertEqual(EdDSAVerifier().algorithm, "EdDSA")
    }

    // A P-256 private value has 32 bytes, as an Ed25519 one has, so without a check it would be used as one.
    func testKeysThatAreNotEd25519AreRefused() throws {
        let ed25519Key = Curve25519.Signing.PrivateKey()
        let otherKeys: [KeyRepresentable] = [
            P256.Signing.PrivateKey(),
            Curve25519.KeyAgreement.PrivateKey(),
            JWK(keyType: .octetSequence, key: Data(repeating: 1, count: 32))
        ]

        for algorithm in [SigningAlgorithm.EdDSA, .Ed25519] {
            let compact = try JWS(
                payload: payload,
                protectedHeader: DefaultJWSHeaderImpl(algorithm: algorithm),
                key: ed25519Key
            ).compactSerialization

            for key in otherKeys {
                let name = "\(algorithm.rawValue) \(type(of: key))"
                XCTAssertThrowsError(
                    try JWS(payload: payload, protectedHeader: DefaultJWSHeaderImpl(algorithm: algorithm), key: key),
                    name
                ) {
                    guard case JSONWebAlgorithms.CryptoError.notValidPrivateKey = $0 else {
                        return XCTFail("Unexpected error: \($0) \(name)")
                    }
                }
                XCTAssertThrowsError(try JWS(jwsString: compact).verify(key: key), name) {
                    guard case JSONWebAlgorithms.CryptoError.notValidPublicKey = $0 else {
                        return XCTFail("Unexpected error: \($0) \(name)")
                    }
                }
            }
        }
    }
}
