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
import JSONWebAlgorithms
import JSONWebKey
import JSONWebSignature
import Security
import XCTest

final class SecKeySigningTests: XCTestCase {
    private let payload = Data("The quick brown fox".utf8)

    private func makeNonExportableKey(type: CFString, sizeInBits: Int) throws -> SecKey {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: type,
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

    private func signAndVerify(_ algorithm: SigningAlgorithm, with key: SecKey) throws {
        let jws = try JWS(payload: payload, protectedHeader: DefaultJWSHeaderImpl(algorithm: algorithm), key: key)
        let publicJWK = try XCTUnwrap(SecKeyCopyPublicKey(key)).jwk

        XCTAssertTrue(try JWS(jwsString: jws.compactSerialization).verify(key: publicJWK), algorithm.rawValue)
    }

    func testNonExportableECSecKeysSignTheirAlgorithm() throws {
        let cases: [(SigningAlgorithm, Int)] = [(.ES256, 256), (.ES384, 384), (.ES512, 521)]
        for (algorithm, sizeInBits) in cases {
            try signAndVerify(algorithm, with: makeNonExportableKey(type: kSecAttrKeyTypeECSECPrimeRandom, sizeInBits: sizeInBits))
        }
    }

    func testANonExportableECSecKeyIsRefusedForAnotherCurve() throws {
        let key = try makeNonExportableKey(type: kSecAttrKeyTypeECSECPrimeRandom, sizeInBits: 256)

        XCTAssertThrowsError(try JWS(payload: payload, protectedHeader: DefaultJWSHeaderImpl(algorithm: .ES384), key: key))
    }

    func testANonExportableRSASecKeySignsEveryRSAAlgorithm() throws {
        let key = try makeNonExportableKey(type: kSecAttrKeyTypeRSA, sizeInBits: 2048)

        for algorithm in [SigningAlgorithm.RS256, .RS384, .RS512, .PS256, .PS384, .PS512] {
            try signAndVerify(algorithm, with: key)
        }
    }

    func testAPublicSecKeyCannotSign() throws {
        let key = try makeNonExportableKey(type: kSecAttrKeyTypeECSECPrimeRandom, sizeInBits: 256)
        let publicKey = try XCTUnwrap(SecKeyCopyPublicKey(key))

        XCTAssertFalse(publicKey.roleKey is any SigningKey)
        XCTAssertThrowsError(
            try JWS(payload: payload, protectedHeader: DefaultJWSHeaderImpl(algorithm: .ES256), key: publicKey)
        )
    }

    #if os(macOS)
    // The iOS simulator ignores the usage attributes of a key, so this only holds on macOS.
    func testSecKeyCreatedWithCanSignFalseIsRefused() throws {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrCanSign as String: false
        ]
        var error: Unmanaged<CFError>?
        let key = try XCTUnwrap(SecKeyCreateRandomKey(attributes as CFDictionary, &error))
        XCTAssertNotNil(SecKeyCopyExternalRepresentation(key, nil))

        XCTAssertThrowsError(
            try JWS(payload: payload, protectedHeader: DefaultJWSHeaderImpl(algorithm: .ES256), key: key)
        )
    }
    #endif

    func testExportableSecKeysGiveTheSameJWKAsBefore() throws {
        for (type, sizeInBits) in [(kSecAttrKeyTypeECSECPrimeRandom, 384), (kSecAttrKeyTypeRSA, 2048)] {
            let attributes: [String: Any] = [kSecAttrKeyType as String: type, kSecAttrKeySizeInBits as String: sizeInBits]
            var error: Unmanaged<CFError>?
            let key = try XCTUnwrap(SecKeyCreateRandomKey(attributes as CFDictionary, &error))

            XCTAssertEqual(try key.jwk, try SecKeyExtended(secKey: key).jwk())
            XCTAssertNotNil(try key.jwk.d)
        }
    }

    func testASecureEnclaveCryptoKitKeySignsES256AsItself() throws {
        #if canImport(CryptoKit) && (os(iOS) || os(macOS) || os(watchOS) || os(visionOS))
        guard SecureEnclave.isAvailable else { throw XCTSkip("The Secure Enclave is not available here") }
        let key = try SecureEnclave.P256.Signing.PrivateKey()

        let jws = try JWS(payload: payload, protectedHeader: DefaultJWSHeaderImpl(algorithm: .ES256), key: key)

        XCTAssertNil(try key.jwk.d)
        XCTAssertTrue(try JWS(jwsString: jws.compactSerialization).verify(key: key.publicKey))
        #else
        throw XCTSkip("The Secure Enclave is not available on this platform")
        #endif
    }
}
#endif
