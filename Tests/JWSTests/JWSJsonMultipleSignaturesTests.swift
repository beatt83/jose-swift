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

import JSONWebKey
@testable import JSONWebSignature
import Tools
import XCTest

final class JWSJsonMultipleSignaturesTests: XCTestCase {

    private let payload = Data(#"{"sub":"user123"}"#.utf8)

    private func key(kid: String? = nil, alg: String? = nil) -> JWK {
        var key = JWK.testingES256Pair
        key.keyID = kid
        key.algorithm = alg
        return key
    }

    /// Signs `payload` with every key, then replaces the signature at each index in `forged` with random bytes.
    private func generalJSON(keys: [JWK], forged: Set<Int> = []) throws -> Data {
        let json: Data = try JWS.jsonSerialization(payload: payload, keys: keys)
        guard
            var object = try JSONSerialization.jsonObject(with: json) as? [String: Any],
            var signatures = object["signatures"] as? [[String: Any]]
        else {
            throw JWS.JWSError.somethingWentWrong
        }
        for index in forged {
            signatures[index]["signature"] = Base64URL.encode(Data((0..<64).map { _ in UInt8.random(in: 0...255) }))
        }
        object["signatures"] = signatures
        return try JSONSerialization.data(withJSONObject: object)
    }

    private func isTrue(_ verify: () throws -> Bool) -> Bool {
        (try? verify()) ?? false
    }

    // MARK: validateAll: true

    func testValidateAllRefusesAForgedSecondSignature() throws {
        let signer = key(kid: "1")
        var sameKeyOtherKid = signer
        sameKeyOtherKid.keyID = "2"
        let json = try generalJSON(keys: [signer, sameKeyOtherKid], forged: [1])

        XCTAssertFalse(isTrue { try JWS.verify(jwsJson: json, key: signer, validateAll: true) })
    }

    func testValidateAllRefusesASignatureFromAnotherKey() throws {
        let signer = key(kid: "1")
        let json = try generalJSON(keys: [signer, key(kid: "2")])

        XCTAssertFalse(isTrue { try JWS.verify(jwsJson: json, key: signer, validateAll: true) })
    }

    func testValidateAllAcceptsWhenEverySignatureVerifies() throws {
        let signer = key(kid: "1")
        var sameKeyOtherKid = signer
        sameKeyOtherKid.keyID = "2"
        let json = try generalJSON(keys: [signer, sameKeyOtherKid])

        XCTAssertTrue(try JWS.verify(jwsJson: json, key: signer, validateAll: true))
    }

    func testValidateAllRefusesAnEmptySignatureList() throws {
        let json = Data(#"{"payload":"\#(Base64URL.encode(payload))","signatures":[]}"#.utf8)

        XCTAssertThrowsError(try JWS.verify(jwsJson: json, key: key(kid: "1"), validateAll: true)) { error in
            guard case JWS.JWSError.missingSignatures = error else {
                return XCTFail("Unexpected error \(error)")
            }
        }
    }

    // MARK: validateAll: false

    func testMatchingByAlgorithmFindsTheSignature() throws {
        let signer = key(alg: "ES256")
        let json = try generalJSON(keys: [signer])

        XCTAssertTrue(try JWS.verify(jwsJson: json, key: signer, validateAll: false))
    }

    func testMatchingByKidIgnoresOtherSigners() throws {
        let signer = key(kid: "1", alg: "ES256")
        let json = try generalJSON(keys: [signer, key(kid: "2", alg: "ES256")], forged: [1])

        XCTAssertTrue(try JWS.verify(jwsJson: json, key: signer, validateAll: false))
    }

    func testMatchingByKidRefusesAForgedMatchingSignature() throws {
        let signer = key(kid: "1")
        let json = try generalJSON(keys: [signer, key(kid: "2")], forged: [0])

        XCTAssertFalse(isTrue { try JWS.verify(jwsJson: json, key: signer, validateAll: false) })
    }

    func testKeyWithoutKidOrAlgorithmMatchesNoSignature() throws {
        let signer = key(kid: "1")
        var keyWithoutIdentifiers = signer
        keyWithoutIdentifiers.keyID = nil
        let json = try generalJSON(keys: [signer])

        XCTAssertThrowsError(try JWS.verify(jwsJson: json, key: keyWithoutIdentifiers, validateAll: false)) { error in
            guard case JWS.JWSError.noSignatureForJWK = error else {
                return XCTFail("Unexpected error \(error)")
            }
        }
    }

    // MARK: keys

    func testEveryKeyMustHaveAValidSignature() throws {
        let first = key(kid: "1")
        let second = key(kid: "2")

        let valid = try generalJSON(keys: [first, second])
        XCTAssertTrue(try JWS.verify(jwsJson: valid, keys: [first, second], allNeedToVerify: true))

        let forged = try generalJSON(keys: [first, second], forged: [1])
        XCTAssertFalse(isTrue { try JWS.verify(jwsJson: forged, keys: [first, second], allNeedToVerify: true) })
        XCTAssertTrue(try JWS.verify(jwsJson: forged, keys: [first, second], allNeedToVerify: false))
    }
}
