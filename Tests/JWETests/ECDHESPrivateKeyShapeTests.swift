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
import JSONWebAlgorithms
@testable import JSONWebEncryption
import JSONWebKey
import XCTest

/// An ECDH-ES recipient key decrypts whether or not its JWK carries the public coordinates.
final class ECDHESPrivateKeyShapeTests: XCTestCase {

    private let payload = Data("The quick brown fox jumps over the lazy dog".utf8)

    func testP256RecipientDecryptsWithFullKeyAndWithScalarOnly() throws {
        try assertBothShapesDecrypt(P256.KeyAgreement.PrivateKey().jwkRepresentation)
    }

    func testP384RecipientDecryptsWithFullKeyAndWithScalarOnly() throws {
        try assertBothShapesDecrypt(P384.KeyAgreement.PrivateKey().jwkRepresentation)
    }

    func testP521RecipientDecryptsWithFullKeyAndWithScalarOnly() throws {
        try assertBothShapesDecrypt(P521.KeyAgreement.PrivateKey().jwkRepresentation)
    }

    private func assertBothShapesDecrypt(
        _ recipient: JWK,
        file: StaticString = #filePath,
        line: UInt = #line
    ) throws {
        var publicOnly = recipient
        publicOnly.d = nil
        var scalarOnly = recipient
        scalarOnly.x = nil
        scalarOnly.y = nil

        let compact = try JWE(
            payload: payload,
            keyManagementAlg: .ecdhESA256KW,
            encryptionAlgorithm: .a256GCM,
            recipientKey: publicOnly
        ).compactSerialization

        XCTAssertEqual(
            try JWE.decrypt(compactString: compact, recipientKey: recipient),
            payload,
            "decrypted with x, y and d",
            file: file, line: line
        )
        XCTAssertEqual(
            try JWE.decrypt(compactString: compact, recipientKey: scalarOnly),
            payload,
            "decrypted with d alone",
            file: file, line: line
        )
    }
}
