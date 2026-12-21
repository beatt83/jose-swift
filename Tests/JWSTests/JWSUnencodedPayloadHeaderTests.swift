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

@testable import JSONWebAlgorithms
import JSONWebKey
@testable import JSONWebSignature
import Tools
import XCTest

/// Signing reads the `b64` header parameter (RFC 7797) once and shapes both the signing input and
/// the compact string from it.
final class JWSUnencodedPayloadHeaderTests: XCTestCase {

    private let payload = Data("$.02".utf8)

    private func parts(_ compact: String) -> [String] {
        compact.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
    }

    func testEncodedPayloadIsCarriedInTheCompactString() throws {
        let key = JWK.testingES256Pair

        let jws = try JWS(payload: payload, protectedHeader: DefaultJWSHeaderImpl(algorithm: .ES256), key: key)

        let parts = parts(jws.compactSerialization)
        XCTAssertEqual(parts.count, 3)
        XCTAssertEqual(parts[0], Base64URL.encode(jws.protectedHeaderData))
        XCTAssertEqual(parts[1], Base64URL.encode(payload))
        XCTAssertEqual(parts[2], Base64URL.encode(jws.signature))
        XCTAssertTrue(try JWS(jwsString: jws.compactSerialization).verify(key: key))
    }

    func testUnencodedPayloadOptionLeavesThePayloadOutAndSignsItRaw() throws {
        let key = JWK.testingES256Pair

        let jws = try JWS(
            payload: payload,
            protectedHeader: DefaultJWSHeaderImpl(algorithm: .ES256),
            key: key,
            options: [.unencodedPayload]
        )

        let parts = parts(jws.compactSerialization)
        XCTAssertEqual(parts.count, 3)
        XCTAssertEqual(parts[1], "")
        let header = try JSONDecoder().decode(DefaultJWSHeaderImpl.self, from: Base64URL.decode(parts[0]))
        XCTAssertEqual(header.base64EncodedUrlPayload, false)
        XCTAssertEqual(header.critical, ["b64"])

        let signingInput = Data((parts[0] + ".").utf8) + payload
        XCTAssertTrue(try ES256Verifier().verify(data: signingInput, signature: jws.signature, key: key))
        XCTAssertTrue(try JWS.verify(jwsString: jws.compactSerialization, payload: payload, key: key))
    }

    func testHeaderDataThatAlreadySetsB64FalseIsHonoured() throws {
        let key = JWK.testingES256Pair
        let headerData = Data(#"{"alg":"ES256","b64":false,"crit":["b64"]}"#.utf8)

        let jws = try JWS(payload: payload, protectedHeaderData: headerData, key: key)

        let parts = parts(jws.compactSerialization)
        XCTAssertEqual(parts[1], "")
        let signingInput = Data((parts[0] + ".").utf8) + payload
        XCTAssertTrue(try ES256Verifier().verify(data: signingInput, signature: jws.signature, key: key))
        XCTAssertTrue(try JWS.verify(jwsString: jws.compactSerialization, payload: payload, key: key))
    }

    func testHeaderDataWithB64TrueKeepsThePayloadEncoded() throws {
        let key = JWK.testingES256Pair
        let headerData = Data(#"{"alg":"ES256","b64":true}"#.utf8)

        let jws = try JWS(payload: payload, protectedHeaderData: headerData, key: key)

        XCTAssertEqual(parts(jws.compactSerialization)[1], Base64URL.encode(payload))
        XCTAssertTrue(try JWS(jwsString: jws.compactSerialization).verify(key: key))
    }

    func testUnencodedPayloadOptionWithHeaderData() throws {
        let key = JWK.testingES256Pair
        let headerData = Data(#"{"alg":"ES256"}"#.utf8)

        let jws = try JWS(payload: payload, protectedHeaderData: headerData, key: key, options: [.unencodedPayload])

        XCTAssertEqual(parts(jws.compactSerialization)[1], "")
        XCTAssertTrue(try JWS.verify(jwsString: jws.compactSerialization, payload: payload, key: key))
    }

    func testVerifyReadsB64FromTheParsedHeader() throws {
        let key = JWK.testingES256Pair
        let jws = try JWS(
            payload: payload,
            protectedHeaderData: Data(#"{"alg":"ES256"}"#.utf8),
            key: key,
            options: [.unencodedPayload]
        )

        XCTAssertEqual(jws.protectedHeader.base64EncodedUrlPayload, false)
        XCTAssertTrue(try jws.verify(key: key))
        let tampered = try JWS(
            protectedHeaderData: jws.protectedHeaderData,
            data: Data("$.03".utf8),
            signature: jws.signature
        )
        XCTAssertFalse(try tampered.verify(key: key))
    }

    func testSigningAHeaderWithoutOptionsGivesTheSameTokenAsItsEncodedData() throws {
        let key = JWK(keyType: .octetSequence, key: Data(repeating: 7, count: 32))
        let header = DefaultJWSHeaderImpl(algorithm: .HS256, keyID: "key-1", type: "JWT")
        let headerData = try JSONEncoder.jose.encode(header)

        let fromHeader = try JWS(payload: payload, protectedHeader: header, key: key)
        let fromData = try JWS(payload: payload, protectedHeaderData: headerData, key: key)

        XCTAssertEqual(fromHeader.compactSerialization, fromData.compactSerialization)
        XCTAssertEqual(fromHeader.protectedHeaderData, headerData)
        XCTAssertTrue(try JWS(jwsString: fromHeader.compactSerialization).verify(key: key))
    }

    func testSigningAHeaderWithTheUnencodedOptionStillSetsB64() throws {
        let key = JWK(keyType: .octetSequence, key: Data(repeating: 7, count: 32))
        let header = DefaultJWSHeaderImpl(algorithm: .HS256)
        let headerData = try JSONEncoder.jose.encode(header)

        let fromHeader = try JWS(payload: payload, protectedHeader: header, key: key, options: [.unencodedPayload])
        let fromData = try JWS(payload: payload, protectedHeaderData: headerData, key: key, options: [.unencodedPayload])

        XCTAssertEqual(fromHeader.compactSerialization, fromData.compactSerialization)
        XCTAssertEqual(parts(fromHeader.compactSerialization)[1], "")
        XCTAssertTrue(try JWS.verify(jwsString: fromHeader.compactSerialization, payload: payload, key: key))
    }

    func testTheUnencodedOptionWritesTheHeaderMembersInSortedOrder() throws {
        let key = JWK(keyType: .octetSequence, key: Data(repeating: 7, count: 32))
        let header = DefaultJWSHeaderImpl(algorithm: .HS256, keyID: "key-1", type: "JWT")

        let jws = try JWS(payload: payload, protectedHeader: header, key: key, options: [.unencodedPayload])

        let signedHeader = try Base64URL.decode(parts(jws.compactSerialization)[0])
        XCTAssertEqual(
            String(decoding: signedHeader, as: UTF8.self),
            #"{"alg":"HS256","b64":false,"crit":["b64"],"kid":"key-1","typ":"JWT"}"#
        )
    }
}
