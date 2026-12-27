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
import Foundation
import JSONWebAlgorithms
import JSONWebKey
import XCTest
#if canImport(Security)
import Security
#endif

/// An RSA private exponent may be reduced modulo lcm(p-1, q-1) or modulo (p-1)(q-1). Both are valid keys, and a key
/// given as PKCS#1 data becomes a JWK whichever form it uses.
final class RSAPrivateExponentFormTests: XCTestCase {

    // A test-only key whose private exponent is reduced modulo lcm(p-1, q-1).
    private let pem = """
    -----BEGIN RSA PRIVATE KEY-----
    MIIEogIBAAKCAQEAs2LN4i/p/ApDyEfNUHWOwzSYgfVYxw9Glvbqjs9EvUI2Rkxb
    NuJ9KrVM9pn+skRlvV6bIvlz1Dhg4dvIIoq3y1UONgJ77ahfRb1E2X2oDWWKwaBk
    CbXFriW3IvL0m5I6emnTZpcWv1IvIhD4x3aB5P/ALarlah1oYLb5rW+Lf0kubmWg
    vBvq14dN3C2B9Tn03W9EI7OTqVSWcTIJEtOZnbImik3RORcGIOvCwDBVgAOINbyP
    4Ov2nIvp++mVNuP4Zc9kR81F2SOLgjnZED7gfck9mqnYSo/ELgxYgeaphnUCkd47
    ngLSwqwx+7MlNf5PNqg2tJ7x3FByDw3KRs1vsQIDAQABAoIBABiI3XbfrcV6k+27
    IFIuWfHJ6kfwCg3jwXhZWhhhMdoeybSQsfMORCdIt7eMtWClaTLe0yIT8ysl8N5D
    RJqw1VV6kyCA83k8S5eKvPVwMcFvT2yPJs+LLHfWkbc2eo0ikVv3yGGiLYrKT0b+
    AkCprTdoYVz9oDYEwqdjrz9w36fvXEceiurW28O7Z25UJcHtCJmk87mAcU/FmiXA
    pCCGyo2Erh3ve6HkLo4iki6mAuaoiKz9+izZiyOMjHtaXYorYVeXmA/TQieUXaJG
    HBmvLpd59WxBiXmz6M3MqK9AXruDK7APPVDq/2Y6meMQLSTXCvJHnas1p/G2/1ID
    v/n7g98CgYEA22d4yYKJkQX39gOMXidqd3B/o3z4coZDUvjQZWOBV+j/P48fItdU
    Dw7f/w3oWclB4j4cX/9Xi8uVikLTonn75msezmtqmCmYNlHbqcU2BpYWVBS+krOn
    2qVP7BYhDwCI98jTJH4CTz/aagTk5Rt1Cm4xgxQC6v1nCc2BaJsWzz8CgYEA0U6P
    OBcmD8YESvV5HDRu++n1B3g3PlHHvMi95Hu6waWkE1xMd7Ty3LqXPmY74vYpf4no
    NhVsuAMUj62xzf5/WomUIo0UJw6mPqahCJ01bQde61hH5oUPHGwtQ/8ZNtnkWowu
    9zCsGEK+ldYLk+J+4Pv4aNyP/6JokiOsHLvg9Q8CgYBcuiRwdf0SD8W2cdV3TY1P
    oXowbHbMYDY/8OySjTVzJAQMpr5wCTV7j7vXndcfa1Gu/rUbVV14tbgj0Q6E0q1F
    uuwwLXHFkX7FJl+CJtkoe3JAYuwQMGG2pLtcehXKs10v6+5gs+jh+Yij2iGrOqmC
    mQPP9DsveZ18pSAWR8WiHQKBgG+QJB6NmCgIL/mUZf12pUF5LrXQigGZrZEenrjO
    inj1RUNcixWzSVAF1N/Ztkn/U5c7dp59RPnACpGaz48w+8jSVDcmY3t9/3adcnAY
    +4UlzJ486/YfLjLEJkx8CICIG4N3/QCc3N4BlXxgHsOwklhxdbLO/aIQexSKFw8p
    xXpZAoGABbUnqd0CPjSyhKq1a5xKcYOTp4RFhNiVywRgvUsq5oY//Jhfn25LiE7T
    Oxv2l1M5oFPyqUVGc8dXH0YE49ceU6GDvD8BGwps1pR1WnTJpEEkl8jAxo983qkY
    /w58J2hC8Z/71RYDEYNzCUwFf7v61+xdb+XIWfJ3CSH+TCjNNp4=
    -----END RSA PRIVATE KEY-----
    """

    private let message = Data("The quick brown fox".utf8)

    private func referenceKey() throws -> _RSA.Signing.PrivateKey {
        try _RSA.Signing.PrivateKey(pemRepresentation: pem)
    }

    private func assertSignsLikeTheReference(_ jwk: JWK, file: StaticString = #filePath, line: UInt = #line) throws {
        let reference = try referenceKey()
        let signature = try XCTUnwrap(SigningAlgorithm.RS256.cryptoSigner).sign(data: message, key: jwk)

        XCTAssertTrue(
            reference.publicKey.isValidSignature(
                _RSA.Signing.RSASignature(rawRepresentation: signature),
                for: SHA256.hash(data: message),
                padding: .insecurePKCS1v1_5
            ),
            file: file,
            line: line
        )
    }

    func testPrivateKeyDataBecomesAJWK() throws {
        let der = try referenceKey().derRepresentation

        let jwk = try DataKey(type: .rsa, isPrivate: true, isKeyAgreement: false, key: der).jwk

        XCTAssertEqual(jwk, try JWK(pem: pem))
        try assertSignsLikeTheReference(jwk)
    }

    func testPublicKeyDataStillBecomesAJWK() throws {
        let publicKey = try referenceKey().publicKey

        let jwk = try DataKey(type: .rsa, isPrivate: false, isKeyAgreement: false, key: publicKey.pkcs1DERRepresentation).jwk

        XCTAssertEqual(jwk, try publicKey.jwk)
        XCTAssertNil(jwk.d)
    }

    func testDataThatIsNotAKeyIsRefused() {
        XCTAssertThrowsError(
            try DataKey(type: .rsa, isPrivate: true, isKeyAgreement: false, key: Data("not a key".utf8))
        ) { error in
            guard case JSONWebAlgorithms.CryptoError.rsaKeyDataNotReadable(let errors) = error else {
                return XCTFail("Unexpected error \(error)")
            }
            XCTAssertEqual(errors.count, 2)
        }
    }

    #if canImport(Security)
    func testPrivateSecKeyBecomesAJWK() throws {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate
        ]
        var error: Unmanaged<CFError>?
        let der = try referenceKey().derRepresentation
        guard let secKey = SecKeyCreateWithData(der as CFData, attributes as CFDictionary, &error) else {
            throw error!.takeRetainedValue()
        }

        let jwk = try secKey.jwk

        XCTAssertEqual(jwk, try JWK(pem: pem))
        try assertSignsLikeTheReference(jwk)

        let publicJWK = try XCTUnwrap(SecKeyCopyPublicKey(secKey)).jwk
        XCTAssertEqual(publicJWK, try referenceKey().publicKey.jwk)
    }
    #endif
}
