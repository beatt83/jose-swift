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
import CryptoSwift
import Foundation
@testable import JSONWebAlgorithms
import JSONWebEncryption
import JSONWebKey
import XCTest

/// RSA1_5 wraps the CEK with RSAES-PKCS1-v1_5. swift-crypto does it for keys it can build, and
/// CryptoSwift for the rest, such as keys without their primes or under 2048 bits.
final class RSA15KeyWrapTests: XCTestCase {

    private let cek = Data((0 ..< 32).map { UInt8($0) })

    private func publicKey(of key: JWK) -> JWK {
        JWK(keyType: .rsa, e: key.e, n: key.n)
    }

    func testRoundTripsAtEveryKeySize() throws {
        for size in [_RSA.Signing.KeySize.bits2048, .bits3072, .bits4096] {
            let key = try JWK(pem: _RSA.Encryption.PrivateKey(keySize: size).pemRepresentation)

            let wrapped = try RSA15KeyWrapper().contentKeyEncrypt(cek: cek, using: publicKey(of: key), arguments: [])
            let unwrapped = try RSA15KeyUnwrap().contentKeyDecrypt(encryptedKey: wrapped.encryptedKey, using: key, arguments: [])

            XCTAssertEqual(unwrapped, cek, "\(size.bitCount)")
            XCTAssertEqual(wrapped.encryptedKey.count, size.bitCount / 8)
        }
    }

    func testSwiftCryptoAndCryptoSwiftReadEachOthersWrappedKeys() throws {
        let key = try JWK(pem: _RSA.Encryption.PrivateKey(keySize: .bits2048).pemRepresentation)
        let withoutPrimes = JWK(keyType: .rsa, e: key.e, n: key.n, d: key.d)

        let wrapped = try RSA15KeyWrapper().contentKeyEncrypt(cek: cek, using: publicKey(of: key), arguments: [])
        XCTAssertEqual(try RSA15KeyUnwrap().contentKeyDecrypt(encryptedKey: wrapped.encryptedKey, using: withoutPrimes, arguments: []), cek)

        let cryptoSwiftKey = CryptoSwift.RSA(n: BigUInteger(key.n!), e: BigUInteger(key.e!))
        let wrappedByCryptoSwift = try Data(cryptoSwiftKey.encrypt(Array(cek), variant: .pksc1v15))
        XCTAssertEqual(try RSA15KeyUnwrap().contentKeyDecrypt(encryptedKey: wrappedByCryptoSwift, using: key, arguments: []), cek)
    }

    func testKeyUnder2048BitsStillRoundTrips() throws {
        let rsa = try CryptoSwift.RSA(keySize: 1024)
        let key = JWK(keyType: .rsa, e: rsa.e.serialize(), n: rsa.n.serialize(), d: rsa.d?.serialize())

        let wrapped = try RSA15KeyWrapper().contentKeyEncrypt(cek: cek, using: publicKey(of: key), arguments: [])

        XCTAssertEqual(try RSA15KeyUnwrap().contentKeyDecrypt(encryptedKey: wrapped.encryptedKey, using: key, arguments: []), cek)
    }

    func testTamperedWrappedKeyIsRefused() throws {
        let key = try JWK(pem: _RSA.Encryption.PrivateKey(keySize: .bits2048).pemRepresentation)
        var wrapped = try RSA15KeyWrapper().contentKeyEncrypt(cek: cek, using: publicKey(of: key), arguments: []).encryptedKey
        wrapped[wrapped.count / 2] ^= 0xFF

        XCTAssertThrowsError(try RSA15KeyUnwrap().contentKeyDecrypt(encryptedKey: wrapped, using: key, arguments: [])) {
            guard case JSONWebAlgorithms.CryptoError.securityLayerError = $0 else { return XCTFail("\($0)") }
        }
    }

    func testNativeKeysEncryptAndDecryptAJWE() throws {
        let privateKey = try _RSA.Encryption.PrivateKey(keySize: .bits2048)
        let payload = Data("Hello".utf8)

        let jwe = try JWE(
            payload: payload,
            keyManagementAlg: .rsa1_5,
            encryptionAlgorithm: .a128CBCHS256,
            recipientKey: privateKey.publicKey
        )

        XCTAssertEqual(try JWE.decrypt(compactString: jwe.compactSerialization, recipientKey: privateKey), payload)
    }
}
