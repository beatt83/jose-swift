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

final class KeyKindsTests: XCTestCase {
    func testAPrivateKeyGivesItsPublicKey() throws {
        let privateKey = ContractOnlyPrivateKey()

        let publicKey = try privateKey.publicKey

        XCTAssertEqual(publicKey.parameter, privateKey.parameter)
        XCTAssertEqual(
            try publicKey.material,
            .ellipticCurve(curve: .p256, x: Data(repeating: 1, count: 32), y: Data(repeating: 2, count: 32))
        )
    }

    func testAPrivateKeyIsUsableThroughItsKind() throws {
        let key: any PrivateKey = ContractOnlyPrivateKey()

        let publicKey: any PublicKey = try key.publicKey

        XCTAssertEqual(publicKey.parameter?.curve, .p256)
    }

    func testAKeyThatCantTellHasNoParameter() {
        let key: any Key = ContractOnlySecretKey()

        XCTAssertNil(key.parameter)
        XCTAssertNil(key.parameter?.keyLength)
    }

    func testPublicKeyMaterialGivesTheParameterOfEachCase() {
        let coordinate = Data(repeating: 7, count: 32)
        XCTAssertEqual(
            PublicKeyMaterial.ellipticCurve(curve: .p256, x: coordinate, y: coordinate).parameter,
            .ellipticCurve(.p256)
        )
        XCTAssertEqual(
            PublicKeyMaterial.ellipticCurve(curve: .p521, x: Data(count: 66), y: Data(count: 66)).parameter,
            .ellipticCurve(.p521)
        )
        XCTAssertEqual(PublicKeyMaterial.octetKeyPair(curve: .ed25519, x: coordinate).parameter, .ellipticCurve(.ed25519))
        XCTAssertEqual(PublicKeyMaterial.octetKeyPair(curve: .x25519, x: coordinate).parameter, .ellipticCurve(.x25519))
        XCTAssertEqual(
            PublicKeyMaterial.algorithmKey(algorithm: .mlDSA65, publicKey: Data(count: 1952)).parameter,
            .algorithmKey(.mlDSA65)
        )
    }

    func testTheRSAModulusLengthIgnoresALeadingZero() {
        let modulus = Data([0x00, 0xC1]) + Data(repeating: 0xAB, count: 255)

        let parameter = PublicKeyMaterial.rsa(modulus: modulus, exponent: Data([1, 0, 1])).parameter

        XCTAssertEqual(parameter, .rsa(modulusLength: 256))
    }

    func testPublicKeyMaterialIsItsOwnMaterial() throws {
        let material = PublicKeyMaterial.octetKeyPair(curve: .x25519, x: Data(repeating: 3, count: 32))

        XCTAssertEqual(try material.material, material)
    }

    func testEachLookupGivesItsCaseValue() {
        XCTAssertEqual(KeyParameter.ellipticCurve(.p384).curve, .p384)
        XCTAssertEqual(KeyParameter.rsa(modulusLength: 384).modulusLength, 384)
        XCTAssertEqual(KeyParameter.algorithmKey(.mlDSA87).algorithm, .mlDSA87)
        XCTAssertEqual(KeyParameter.symmetric(keyLength: 32).keyLength, 32)
    }

    func testEachLookupIsNilForTheOtherCases() {
        let parameters: [KeyParameter] = [
            .ellipticCurve(.p256), .rsa(modulusLength: 256), .algorithmKey(.mlDSA65), .symmetric(keyLength: 16),
        ]

        XCTAssertEqual(parameters.compactMap(\.curve), [.p256])
        XCTAssertEqual(parameters.compactMap(\.modulusLength), [256])
        XCTAssertEqual(parameters.compactMap(\.algorithm), [.mlDSA65])
        XCTAssertEqual(parameters.compactMap(\.keyLength), [16])
    }
}
