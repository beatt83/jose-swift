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
import JSONWebAlgorithms
import JSONWebEncryption
import JSONWebKey
import XCTest

/// C20P and XC20P content encryption work with every key management algorithm, not only ECDH.
final class JWEChaCha20Tests: XCTestCase {

    private let payload = Data("The quick brown fox".utf8)

    private func assertRoundTrip(
        _ alg: KeyManagementAlgorithm,
        encryptKey: KeyRepresentable?,
        decryptKey: KeyRepresentable?,
        cek: Data? = nil,
        password: Data? = nil,
        file: StaticString = #filePath,
        line: UInt = #line
    ) throws {
        for enc in [ContentEncryptionAlgorithm.c20P, .xC20P] {
            let jwe = try JWE(
                payload: payload,
                keyManagementAlg: alg,
                encryptionAlgorithm: enc,
                recipientKey: encryptKey,
                cek: cek,
                password: password
            )
            let decrypted = try JWE.decrypt(compactString: jwe.compactSerialization, recipientKey: decryptKey, password: password)
            XCTAssertEqual(decrypted, payload, "\(alg) \(enc)", file: file, line: line)
        }
    }

    func testDirect() throws {
        let key = SymmetricKey(size: .bits256)
        try assertRoundTrip(.direct, encryptKey: key, decryptKey: key)
    }

    func testAESKeyWrap() throws {
        let key = SymmetricKey(size: .bits256)
        try assertRoundTrip(.a256KW, encryptKey: key, decryptKey: key)
    }

    func testAESGCMKeyWrap() throws {
        let key = SymmetricKey(size: .bits256)
        try assertRoundTrip(.a256GCMKW, encryptKey: key, decryptKey: key)
    }

    func testECDHES() throws {
        let key = P256.KeyAgreement.PrivateKey()
        try assertRoundTrip(.ecdhES, encryptKey: key.publicKey, decryptKey: key)
        try assertRoundTrip(.ecdhESA256KW, encryptKey: key.publicKey, decryptKey: key)
    }

    func testRSAOAEP() throws {
        let key = try _RSA.Encryption.PrivateKey(keySize: .bits2048)
        try assertRoundTrip(.rsaOAEP256, encryptKey: key.publicKey, decryptKey: key)
        try assertRoundTrip(.rsa1_5, encryptKey: key.publicKey, decryptKey: key)
    }

    func testPBES2() throws {
        try assertRoundTrip(.pbes2HS256A128KW, encryptKey: nil, decryptKey: nil, password: Data("password".utf8))
    }
}
