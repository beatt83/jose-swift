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

import CryptoKeys
import Foundation
import XCTest

final class CryptoKeysTests: XCTestCase {
    func testAlgorithmsAreEqualByName() {
        XCTAssertEqual(SignatureAlgorithm(name: "ECDSA-SHA256"), .ecdsaSHA256)
        XCTAssertEqual(KeyAgreementAlgorithm(name: "ECDH"), .ecdh)
        XCTAssertEqual(KeyEncryptionAlgorithm(name: "RSA-OAEP-SHA256"), .rsaOAEPSHA256)
        XCTAssertEqual(MACAlgorithm(name: "HMAC-SHA256"), .hmacSHA256)
        XCTAssertEqual(KeyWrappingAlgorithm(name: "AES-256-GCM"), .aes256GCM)
        XCTAssertEqual(EllipticCurve(name: "P-256"), .p256)
        XCTAssertNotEqual(SignatureAlgorithm.ecdsaSHA256, .ecdsaSHA384)
    }

    func testEveryNamedAlgorithmAndCurveHasItsOwnName() {
        let signatures: [SignatureAlgorithm] = [
            .ecdsaSHA256, .ecdsaSHA384, .ecdsaSHA512,
            .rsaPKCS1SHA256, .rsaPKCS1SHA384, .rsaPKCS1SHA512,
            .rsaPSSSHA256, .rsaPSSSHA384, .rsaPSSSHA512,
            .ed25519, .mlDSA65, .mlDSA87,
        ]
        let macs: [MACAlgorithm] = [.hmacSHA256, .hmacSHA384, .hmacSHA512]
        let keyEncryptions: [KeyEncryptionAlgorithm] = [
            .rsaPKCS1, .rsaOAEPSHA1, .rsaOAEPSHA256,
        ]
        let keyWrappings: [KeyWrappingAlgorithm] = [
            .aes128KeyWrap, .aes192KeyWrap, .aes256KeyWrap,
            .aes128GCM, .aes192GCM, .aes256GCM,
        ]
        let curves: [EllipticCurve] = [.p256, .p384, .p521, .secp256k1, .ed25519, .x25519]

        XCTAssertEqual(Set(signatures).count, signatures.count)
        XCTAssertEqual(Set(keyEncryptions).count, keyEncryptions.count)
        XCTAssertEqual(Set(macs).count, macs.count)
        XCTAssertEqual(Set(keyWrappings).count, keyWrappings.count)
        XCTAssertEqual(Set(curves).count, curves.count)
    }

    func testAWrappedKeyKeepsItsNonceAndTag() {
        let wrapped = WrappedKey(encryptedKey: Data([1, 2]), nonce: Data([3]), tag: Data([4]))

        XCTAssertEqual(wrapped.encryptedKey, Data([1, 2]))
        XCTAssertEqual(wrapped.nonce, Data([3]))
        XCTAssertEqual(wrapped.tag, Data([4]))
        XCTAssertNil(WrappedKey(encryptedKey: Data()).nonce)
        XCTAssertNil(WrappedKey(encryptedKey: Data()).tag)
    }

    func testPublicKeyMaterialIsEqualByItsComponents() {
        let x = Data(repeating: 1, count: 32)
        let y = Data(repeating: 2, count: 32)

        XCTAssertEqual(
            PublicKeyMaterial.ellipticCurve(curve: .p256, x: x, y: y),
            .ellipticCurve(curve: .p256, x: x, y: y)
        )
        XCTAssertNotEqual(
            PublicKeyMaterial.ellipticCurve(curve: .p256, x: x, y: y),
            .ellipticCurve(curve: .secp256k1, x: x, y: y)
        )
        XCTAssertNotEqual(PublicKeyMaterial.octetKeyPair(curve: .ed25519, x: x), .octetKeyPair(curve: .x25519, x: x))
    }

    func testAKeyWrittenAgainstTheContractsAloneWorksInEveryRole() throws {
        let key = ContractOnlyKey()
        let publicKey = ContractOnlyPublicKey()
        let message = Data("message".utf8)

        let signature = try sign(message, with: key)
        XCTAssertTrue(try verify(signature, for: message, with: publicKey))
        XCTAssertFalse(try verify(signature, for: Data("other".utf8), with: publicKey))

        let peer = PublicKeyMaterial.octetKeyPair(curve: .x25519, x: Data(repeating: 7, count: 32))
        XCTAssertEqual(try agree(with: peer, using: key).count, 32)

        let wrapped = try wrap(Data(repeating: 9, count: 32), with: publicKey)
        XCTAssertEqual(wrapped.nonce?.count, 12)
        XCTAssertEqual(try unwrap(wrapped, with: key), Data(repeating: 9, count: 32))

        XCTAssertEqual(key.calls, ["sign ECDSA-SHA256", "sharedSecret ECDH", "unwrap RSA-OAEP-SHA256"])
        XCTAssertEqual(publicKey.calls, ["verify ECDSA-SHA256", "verify ECDSA-SHA256", "wrap RSA-OAEP-SHA256"])
    }

    func testAKeySaysWhichAlgorithmsItSupports() {
        let key = ContractOnlyKey()

        XCTAssertTrue(key.supports(SignatureAlgorithm.ecdsaSHA256))
        XCTAssertFalse(key.supports(SignatureAlgorithm.ed25519))
        XCTAssertTrue(key.supports(KeyEncryptionAlgorithm.rsaOAEPSHA256))
        XCTAssertFalse(key.supports(KeyEncryptionAlgorithm.rsaPKCS1))

        let publicKey = ContractOnlyPublicKey()

        XCTAssertTrue(publicKey.supports(SignatureAlgorithm.ecdsaSHA256))
        XCTAssertFalse(publicKey.supports(SignatureAlgorithm.ed25519))
        XCTAssertTrue(publicKey.supports(KeyEncryptionAlgorithm.rsaOAEPSHA256))
        XCTAssertFalse(publicKey.supports(KeyEncryptionAlgorithm.rsaPKCS1))
    }

    private func sign(_ message: Data, with key: some SigningKey) throws -> Data {
        try key.sign(message, using: .ecdsaSHA256)
    }

    private func verify(_ signature: Data, for message: Data, with key: some VerificationKey) throws -> Bool {
        try key.verify(signature, for: message, using: .ecdsaSHA256)
    }

    private func agree(with peer: PublicKeyMaterial, using key: some KeyAgreementKey) throws -> Data {
        try key.sharedSecret(with: peer, using: .ecdh)
    }

    private func wrap(_ cek: Data, with key: some KeyEncryptionKey) throws -> WrappedKey {
        try key.wrapKey(cek, using: .rsaOAEPSHA256, nonce: nil)
    }

    private func unwrap(_ wrapped: WrappedKey, with key: some KeyDecryptionKey) throws -> Data {
        try key.unwrapKey(wrapped, using: .rsaOAEPSHA256)
    }
}
