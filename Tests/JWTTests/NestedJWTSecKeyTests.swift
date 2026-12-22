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

#if canImport(Security)
import Crypto
import Foundation
import JSONWebAlgorithms
import JSONWebEncryption
import JSONWebKey
import JSONWebToken
import Security
import XCTest

/// A nested key that the outer header names is used as the caller gave it, so a `SecKey` that cannot be exported
/// decrypts the inner token itself.
final class NestedJWTSecKeyTests: XCTestCase {

    private let payload = Data(#"{"iss":"issuer"}"#.utf8)
    private let p256Bits = 256

    private func makeNonExportableSecKey() throws -> SecKey {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: p256Bits,
            kSecAttrIsExtractable as String: false
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw error!.takeRetainedValue()
        }
        if SecKeyCopyExternalRepresentation(key, nil) != nil {
            throw XCTSkip("A key created with kSecAttrIsExtractable set to false can still be exported here")
        }
        return key
    }

    private func nestedToken(innerKey: SecKey, outerKey: P256.KeyAgreement.PrivateKey) throws -> String {
        let innerPublicKey = try XCTUnwrap(SecKeyCopyPublicKey(innerKey))
        let inner = try JWT.encrypt(
            payload: payload,
            keyManagementAlg: .ecdhESA256KW,
            encryptionAlgorithm: .a256GCM,
            recipientKey: innerPublicKey
        )
        var header = DefaultJWEHeaderImpl(keyManagementAlgorithm: .ecdhESA256KW, encodingAlgorithm: .a256GCM)
        header.contentType = "JWT"
        header.keyID = try innerPublicKey.jwk.thumbprint()
        return try JWE(
            payload: Data(inner.jwtString.utf8),
            protectedHeader: header,
            recipientKey: outerKey.publicKey
        ).compactSerialization
    }

    func testNonExportableNestedKeyNamedByTheHeaderDecryptsTheInnerToken() async throws {
        let innerKey = try makeNonExportableSecKey()
        let outerKey = P256.KeyAgreement.PrivateKey()
        let token = try nestedToken(innerKey: innerKey, outerKey: outerKey)

        let jwt = try await JWT.verify(jwtString: token, recipientKey: outerKey, nestedKeys: [innerKey])

        XCTAssertEqual(jwt.payload, payload)
    }

    func testNonExportableNestedKeyNamedByTheHeaderDecryptsWithASignerKey() async throws {
        let innerKey = try makeNonExportableSecKey()
        let outerKey = P256.KeyAgreement.PrivateKey()
        let token = try nestedToken(innerKey: innerKey, outerKey: outerKey)

        let jwt = try await JWT.verify(
            jwtString: token,
            signerKey: nil,
            recipientKey: outerKey,
            nestedKeys: [innerKey]
        )

        XCTAssertEqual(jwt.payload, payload)
    }
}
#endif
