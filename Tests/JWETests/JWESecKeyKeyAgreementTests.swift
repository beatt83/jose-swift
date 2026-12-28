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
import CryptoKeys
import Foundation
@testable import JSONWebAlgorithms
@testable import JSONWebEncryption
import JSONWebKey
import Security
import Tools
import XCTest

/// A private elliptic curve `SecKey` that cannot be exported, such as a Secure Enclave key, decrypts a JWE as itself,
/// through the Security framework.
final class JWESecKeyKeyAgreementTests: XCTestCase {

    private let payload = Data("The quick brown fox".utf8)

    private let p256Bits = 256
    private let p384Bits = 384
    private let p521Bits = 521
    private let rsaBits = 2048
    private let ciphertextIndex = 3
    private let lowBitMask: UInt8 = 0x01

    private func makeSecKey(sizeInBits: Int) throws -> SecKey {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: sizeInBits
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw error!.takeRetainedValue()
        }
        return key
    }

    private func makeNonExportableSecKey(sizeInBits: Int) throws -> SecKey {
        // On macOS, `kSecAttrIsExtractable` takes effect only at the top level and only outside the data protection
        // keychain.
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: sizeInBits,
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

    private func makeSecureEnclaveKey() throws -> SecKey {
        var accessError: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            .privateKeyUsage,
            &accessError
        ) else {
            throw XCTSkip("No access control for the Secure Enclave: \(accessError?.takeRetainedValue().localizedDescription ?? "unknown error")")
        }
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: p256Bits,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: false,
                kSecAttrAccessControl as String: access
            ]
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw XCTSkip("The Secure Enclave key cannot be created here: \(error?.takeRetainedValue().localizedDescription ?? "unknown error")")
        }
        return key
    }

    private func makeJWE(
        for privateKey: SecKey,
        alg: KeyManagementAlgorithm = .ecdhES,
        enc: ContentEncryptionAlgorithm = .a256GCM
    ) throws -> JWE {
        try JWE(
            payload: payload,
            keyManagementAlg: alg,
            encryptionAlgorithm: enc,
            recipientKey: try XCTUnwrap(SecKeyCopyPublicKey(privateKey))
        )
    }

    func testNonExportableSecKeyReachesTheDecryptorAsItselfAndItsJWKIsPublic() throws {
        let cases: [(sizeInBits: Int, curve: JWK.CryptographicCurve)] = [
            (p256Bits, .p256),
            (p384Bits, .p384),
            (p521Bits, .p521)
        ]
        for (sizeInBits, curve) in cases {
            let label = "P-\(sizeInBits)"
            let secKey = try makeNonExportableSecKey(sizeInBits: sizeInBits)

            let prepared = try prepareDecryptionKey(key: secKey)
            let jwk = try secKey.jwk

            XCTAssertTrue((prepared as? ECPrivateSecKey)?.secKey === secKey, label)
            XCTAssertEqual(jwk.keyType, .ellipticCurve, label)
            XCTAssertEqual(jwk.curve, curve, label)
            XCTAssertNil(jwk.d, label)
            XCTAssertEqual(jwk, try XCTUnwrap(SecKeyCopyPublicKey(secKey)).jwk, label)
        }
    }

    func testExportableSecKeyReachesTheDecryptorAsItselfAndKeepsItsPrivateJWK() throws {
        let secKey = try makeSecKey(sizeInBits: p256Bits)

        let prepared = try prepareDecryptionKey(key: secKey)

        XCTAssertTrue((prepared as? ECPrivateSecKey)?.secKey === secKey)
        XCTAssertEqual(try secKey.jwk, try SecKeyExtended(secKey: secKey).jwk())
        XCTAssertNotNil(try secKey.jwk.d)
    }

    func testPublicSecKeyKeepsItsJWKAndCannotDecrypt() throws {
        let secKey = try makeSecKey(sizeInBits: p256Bits)
        let publicKey = try XCTUnwrap(SecKeyCopyPublicKey(secKey))

        XCTAssertEqual(try publicKey.jwk, try SecKeyExtended(secKey: publicKey).jwk())
        XCTAssertThrowsError(try JWE.decrypt(compactString: makeJWE(for: secKey).compactSerialization, recipientKey: publicKey))
    }

    func testRSASecKeyDecryptsAsItself() throws {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: rsaBits
        ]
        var error: Unmanaged<CFError>?
        let rsaKey = try XCTUnwrap(SecKeyCreateRandomKey(attributes as CFDictionary, &error))
        let jwe = try JWE(
            payload: payload,
            keyManagementAlg: .rsaOAEP256,
            encryptionAlgorithm: .a256GCM,
            recipientKey: try XCTUnwrap(SecKeyCopyPublicKey(rsaKey))
        )

        XCTAssertTrue((try prepareDecryptionKey(key: rsaKey) as? RSAPrivateSecKey)?.secKey === rsaKey)
        XCTAssertEqual(try JWE.decrypt(compactString: jwe.compactSerialization, recipientKey: rsaKey), payload)
    }

    func testKeyClassWithAFailingJWKIsNotTreatedAsASecKey() throws {
        XCTAssertThrowsError(try prepareDecryptionKey(key: KeyWithFailingJWK())) { error in
            guard error is KeyWithFailingJWK.Failure else {
                return XCTFail("Unexpected error \(error)")
            }
        }
    }

    func testExportableSecKeyDecryptsHPKE() throws {
        guard #available(iOS 17.0, macOS 14.0, watchOS 10.0, tvOS 17.0, macCatalyst 17.0, visionOS 1.0, *) else {
            throw XCTSkip("HPKE needs iOS 17, macOS 14, watchOS 10 or tvOS 17")
        }
        let secKey = try makeSecKey(sizeInBits: p256Bits)

        let jwe = try JWE(payload: payload, keyManagementAlg: .hpke0, recipientKey: try XCTUnwrap(SecKeyCopyPublicKey(secKey)))
        let decrypted = try JWE.decrypt(compactString: jwe.compactSerialization, recipientKey: secKey)

        XCTAssertEqual(decrypted, payload)
    }

    #if os(macOS)
    // The iOS simulator ignores the usage attributes of a key, so this only holds on macOS.
    func testSecKeyCreatedWithCanDeriveFalseIsRefused() throws {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: p256Bits,
            kSecAttrCanDerive as String: false
        ]
        var error: Unmanaged<CFError>?
        let secKey = try XCTUnwrap(SecKeyCreateRandomKey(attributes as CFDictionary, &error))
        XCTAssertNotNil(SecKeyCopyExternalRepresentation(secKey, nil))

        let jwe = try makeJWE(for: secKey)

        XCTAssertThrowsError(try JWE.decrypt(compactString: jwe.compactSerialization, recipientKey: secKey))
    }
    #endif

    func testNonExportableSecKeyRecipientDecryptsECDH1PU() throws {
        let sender = P256.KeyAgreement.PrivateKey()
        let secKey = try makeNonExportableSecKey(sizeInBits: p256Bits)

        let jwe = try JWE(
            payload: payload,
            keyManagementAlg: .ecdh1PUA256KW,
            encryptionAlgorithm: .a256CBCHS512,
            senderKey: sender,
            recipientKey: try XCTUnwrap(SecKeyCopyPublicKey(secKey))
        )
        let decrypted = try JWE.decrypt(
            compactString: jwe.compactSerialization,
            senderKey: sender.publicKey,
            recipientKey: secKey
        )

        XCTAssertEqual(decrypted, payload)
    }

    func testNonExportableSecKeySenderEncryptsECDH1PU() throws {
        let secKey = try makeNonExportableSecKey(sizeInBits: p256Bits)
        let recipient = P256.KeyAgreement.PrivateKey()

        let jwe = try JWE(
            payload: payload,
            keyManagementAlg: .ecdh1PUA256KW,
            encryptionAlgorithm: .a256CBCHS512,
            senderKey: secKey,
            recipientKey: recipient.publicKey
        )
        let decrypted = try JWE.decrypt(
            compactString: jwe.compactSerialization,
            senderKey: try XCTUnwrap(SecKeyCopyPublicKey(secKey)),
            recipientKey: recipient
        )

        XCTAssertEqual(decrypted, payload)
    }

    func testJSONDecryptionStillWorksWithAnExportableSecKey() throws {
        let secKey = try makeSecKey(sizeInBits: p256Bits)
        let publicKey = try XCTUnwrap(SecKeyCopyPublicKey(secKey))

        let json = try JWE.jsonSerialization(
            payload: payload,
            protectedHeader: DefaultJWEHeaderImpl(encodingAlgorithm: .a256GCM),
            recipients: [(DefaultJWEHeaderImpl(keyManagementAlgorithm: .ecdhES, keyID: try publicKey.jwk.thumbprint()), publicKey)]
        )
        let data = try JSONEncoder.jose.encode(json)

        XCTAssertEqual(try JWE.decrypt(jweJson: data, recipientKey: secKey), payload)
    }

    func testJSONDecryptionWorksWithANonExportableSecKey() throws {
        let secKey = try makeNonExportableSecKey(sizeInBits: p256Bits)
        let publicKey = try XCTUnwrap(SecKeyCopyPublicKey(secKey))

        let json = try JWE.jsonSerialization(
            payload: payload,
            protectedHeader: DefaultJWEHeaderImpl(encodingAlgorithm: .a256GCM),
            recipients: [(DefaultJWEHeaderImpl(keyManagementAlgorithm: .ecdhES, keyID: try publicKey.jwk.thumbprint()), publicKey)]
        )
        let data = try JSONEncoder.jose.encode(json)

        XCTAssertEqual(try JWE.decrypt(jweJson: data, recipientKey: secKey), payload)
    }

    func testSecKeyKeyAgreementRefusesAPeerKeyWithoutCoordinates() throws {
        let agreement = try makeSecKey(sizeInBits: p256Bits).sharedKeyAgreement()
        let peerWithoutCoordinates = JWK(keyType: .ellipticCurve, curve: .p256)

        XCTAssertThrowsError(try agreement.sharedSecretFromKeyAgreement(publicKeyShare: peerWithoutCoordinates)) { error in
            guard case .notValidPublicKey? = error as? JSONWebAlgorithms.CryptoError else {
                return XCTFail("Unexpected error \(error)")
            }
        }
    }

    func testSecKeyAgreementMatchesCryptoKit() throws {
        let secKey = try makeSecKey(sizeInBits: p256Bits)
        var error: Unmanaged<CFError>?
        let x963 = try XCTUnwrap(SecKeyCopyExternalRepresentation(secKey, &error) as Data?)
        let cryptoKitKey = try P256.KeyAgreement.PrivateKey(x963Representation: x963)
        let peerJWK = P256.KeyAgreement.PrivateKey().publicKey.jwkRepresentation

        let fromSecKey = try XCTUnwrap(secKey.roleKey as? any KeyAgreementKey).sharedSecret(with: XCTUnwrap(peerJWK.publicKeyMaterial), using: .ecdh)
        let fromCryptoKit = try cryptoKitKey.sharedSecretFromKeyAgreement(publicKeyShare: peerJWK)

        XCTAssertEqual(fromSecKey, fromCryptoKit)
    }

    func testNonExportableSecKeyDecryptsECDHES() throws {
        let cases: [(sizeInBits: Int, alg: KeyManagementAlgorithm, enc: ContentEncryptionAlgorithm)] = [
            (p256Bits, .ecdhES, .a256GCM),
            (p256Bits, .ecdhESA128KW, .a128GCM),
            (p256Bits, .ecdhESA256KW, .a256GCM),
            (p384Bits, .ecdhES, .a256GCM),
            (p384Bits, .ecdhESA256KW, .a256GCM),
            (p521Bits, .ecdhES, .a256GCM),
            (p521Bits, .ecdhESA128KW, .a128GCM)
        ]
        for (sizeInBits, alg, enc) in cases {
            let secKey = try makeNonExportableSecKey(sizeInBits: sizeInBits)

            let jwe = try makeJWE(for: secKey, alg: alg, enc: enc)
            let decrypted = try JWE.decrypt(compactString: jwe.compactSerialization, recipientKey: secKey)

            XCTAssertEqual(decrypted, payload, "\(alg.rawValue) P-\(sizeInBits)")
        }
    }

    func testAnotherNonExportableSecKeyCannotDecrypt() throws {
        let jwe = try makeJWE(for: try makeSecKey(sizeInBits: p256Bits))
        let other = try makeNonExportableSecKey(sizeInBits: p256Bits)

        XCTAssertThrowsError(try JWE.decrypt(compactString: jwe.compactSerialization, recipientKey: other))
    }

    func testNonExportableSecKeyCannotDecryptAChangedCiphertext() throws {
        let secKey = try makeNonExportableSecKey(sizeInBits: p256Bits)
        let jwe = try makeJWE(for: secKey)
        var parts = jwe.compactSerialization.components(separatedBy: ".")
        let ciphertext = try Base64URL.decode(parts[ciphertextIndex])
        parts[ciphertextIndex] = Base64URL.encode(Data(ciphertext.map { $0 ^ lowBitMask }))

        XCTAssertThrowsError(try JWE.decrypt(compactString: parts.joined(separator: "."), recipientKey: secKey))
    }

    func testSecureEnclaveKeyDecryptsECDHES() throws {
        let secKey = try makeSecureEnclaveKey()

        for alg in [KeyManagementAlgorithm.ecdhES, .ecdhESA256KW] {
            let jwe = try makeJWE(for: secKey, alg: alg)
            let decrypted = try JWE.decrypt(compactString: jwe.compactSerialization, recipientKey: secKey)

            XCTAssertEqual(decrypted, payload, alg.rawValue)
        }
    }

    func testSecureEnclaveCryptoKitKeyDecryptsECDHESAndHPKEAsItself() throws {
        #if canImport(CryptoKit) && (os(iOS) || os(macOS) || os(watchOS) || os(visionOS))
        guard SecureEnclave.isAvailable else { throw XCTSkip("The Secure Enclave is not available here") }
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey()
        let publicKey = try JWK(publicKey: key.publicKey)

        for alg in [KeyManagementAlgorithm.ecdhES, .ecdhESA256KW] {
            let jwe = try JWE(payload: payload, keyManagementAlg: alg, encryptionAlgorithm: .a256GCM, recipientKey: publicKey)
            let decrypted = try JWE.decrypt(compactString: jwe.compactSerialization, recipientKey: key)

            XCTAssertEqual(decrypted, payload, alg.rawValue)
        }
        if #available(iOS 17.0, macOS 14.0, watchOS 10.0, tvOS 17.0, macCatalyst 17.0, visionOS 1.0, *) {
            let jwe = try JWE(payload: payload, keyManagementAlg: .hpke0, recipientKey: publicKey)
            let decrypted = try JWE.decrypt(compactString: jwe.compactSerialization, recipientKey: key)

            XCTAssertEqual(decrypted, payload, "HPKE-0")
        }
        #else
        throw XCTSkip("The Secure Enclave is not available on this platform")
        #endif
    }
}

/// A key class whose `jwk` throws, so that it reaches the `SecKey` fallback without being a `SecKey`.
private final class KeyWithFailingJWK: KeyRepresentable, JWKRepresentable {
    struct Failure: Error {}

    var jwk: JWK {
        get throws { throw Failure() }
    }

    var jwkRepresentation: JWK {
        JWK(keyType: .ellipticCurve, curve: .p256)
    }
}
#endif
