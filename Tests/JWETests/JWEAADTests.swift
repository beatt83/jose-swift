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
import _CryptoExtras
import JSONWebAlgorithms
import JSONWebKey
@testable import JSONWebEncryption
import Tools
import XCTest

/// The AAD of a JWE is the ASCII of the Base64URL protected header exactly as it travels, followed by
/// a dot and the Base64URL external AAD when there is one.
final class JWEAADTests: XCTestCase {

    private let payload = Data("The quick brown fox".utf8)

    func testEncryptionAuthenticatesTheHeaderBytesItPutsInTheToken() throws {
        let recipient = P256.KeyAgreement.PrivateKey()

        let jwe = try JWE(
            payload: payload,
            keyManagementAlg: .ecdhES,
            encryptionAlgorithm: .a256GCM,
            recipientKey: recipient.publicKey
        )

        XCTAssertEqual(jwe.protectedHeaderData, try JSONEncoder.jose.encode(DefaultJWEHeaderImpl(from: jwe.protectedHeader)))
        XCTAssertEqual(jwe.additionalAuthenticatedData, Data(Base64URL.encode(jwe.protectedHeaderData).utf8))
        XCTAssertEqual(try JWE.decrypt(compactString: jwe.compactSerialization, recipientKey: recipient), payload)
    }

    func testEveryKeyManagementFamilyRoundTrips() throws {
        let ecKey = P256.KeyAgreement.PrivateKey()
        let rsaKey = try JWK(pem: _RSA.Encryption.PrivateKey(keySize: .bits2048).pemRepresentation)
        let aesKey = JWK(keyType: .octetSequence, key: Data(repeating: 3, count: 32))
        let cek = Data(repeating: 4, count: 32)

        let cases: [(KeyManagementAlgorithm, KeyRepresentable?, KeyRepresentable?, Data?, Data?)] = [
            (.ecdhES, ecKey.publicKey, ecKey, nil, nil),
            (.ecdhESA256KW, ecKey.publicKey, ecKey, nil, nil),
            (.rsaOAEP256, rsaKey.publicKey, rsaKey, nil, nil),
            (.a256KW, aesKey, aesKey, nil, nil),
            (.direct, nil, JWK(keyType: .octetSequence, key: cek), cek, nil),
            (.pbes2HS256A128KW, nil, nil, nil, Data("password".utf8))
        ]
        for (alg, encryptKey, decryptKey, cek, password) in cases {
            let jwe = try JWE(
                payload: payload,
                keyManagementAlg: alg,
                encryptionAlgorithm: .a256GCM,
                recipientKey: encryptKey,
                cek: cek,
                password: password
            )
            XCTAssertEqual(jwe.additionalAuthenticatedData, Data(Base64URL.encode(jwe.protectedHeaderData).utf8), "\(alg)")
            let decrypted = try JWE.decrypt(
                compactString: jwe.compactSerialization,
                recipientKey: decryptKey,
                password: password
            )
            XCTAssertEqual(decrypted, payload, "\(alg)")
        }
    }

    func testHPKEAuthenticatesTheHeaderBytesItPutsInTheToken() throws {
        let recipient = P256.KeyAgreement.PrivateKey()

        let keyEncryption = try JWE(
            payload: payload,
            keyManagementAlg: .hpke0KE,
            encryptionAlgorithm: .a128GCM,
            recipientKey: recipient.publicKey
        )
        let integrated = try JWE(payload: payload, keyManagementAlg: .hpke0, recipientKey: recipient.publicKey)

        for jwe in [keyEncryption, integrated] {
            XCTAssertEqual(jwe.protectedHeaderData, try JSONEncoder.jose.encode(DefaultJWEHeaderImpl(from: jwe.protectedHeader)))
            XCTAssertEqual(jwe.additionalAuthenticatedData, Data(Base64URL.encode(jwe.protectedHeaderData).utf8))
            XCTAssertEqual(try JWE.decrypt(compactString: jwe.compactSerialization, recipientKey: recipient), payload)
        }
    }

    func testHeaderWrittenByAnotherLibraryIsAuthenticatedAsReceived() throws {
        let key = SymmetricKey(data: Data(repeating: 9, count: 32))
        let header = Data(#"{ "enc" : "A256GCM", "alg" : "dir" }"#.utf8)
        let encodedHeader = Base64URL.encode(header)
        let sealed = try AES.GCM.seal(payload, using: key, authenticating: Data(encodedHeader.utf8))
        let compact = [
            encodedHeader,
            "",
            Base64URL.encode(Data(sealed.nonce)),
            Base64URL.encode(sealed.ciphertext),
            Base64URL.encode(sealed.tag)
        ].joined(separator: ".")

        XCTAssertEqual(try JWE.decrypt(compactString: compact, recipientKey: key), payload)
    }

    func testExternalAADIsAuthenticatedAfterTheHeader() throws {
        let recipient = P256.KeyAgreement.PrivateKey()
        let externalAAD = Data("external aad!".utf8)

        let jwe = try JWE(
            payload: payload,
            keyManagementAlg: .ecdhES,
            encryptionAlgorithm: .a256GCM,
            recipientKey: recipient.publicKey,
            additionalAuthenticationData: externalAAD
        )

        XCTAssertEqual(
            jwe.additionalAuthenticatedData,
            Data((Base64URL.encode(jwe.protectedHeaderData) + "." + Base64URL.encode(externalAAD)).utf8)
        )
        XCTAssertEqual(try jwe.decrypt(recipientKey: recipient), payload)
    }
}
