import _CryptoExtras
import Foundation
import JSONWebAlgorithms
@testable import JSONWebEncryption
import JSONWebKey
import XCTest

final class JWENativeRSAKeyTests: XCTestCase {
    func testASwiftCryptoRSAKeyEncryptsAndDecryptsAJWE() throws {
        let privateKey = try _RSA.Encryption.PrivateKey(keySize: .bits2048)
        let payload = Data("payload".utf8)

        for algorithm in [KeyManagementAlgorithm.rsaOAEP, .rsaOAEP256] {
            let jwe = try JWE(
                payload: payload,
                keyManagementAlg: algorithm,
                encryptionAlgorithm: .a256GCM,
                recipientKey: privateKey.publicKey
            )
            XCTAssertEqual(
                try JWE.decrypt(compactString: jwe.compactSerialization, recipientKey: privateKey),
                payload,
                algorithm.rawValue
            )
            XCTAssertEqual(
                try JWE.decrypt(compactString: jwe.compactSerialization, recipientKey: privateKey.jwk),
                payload,
                algorithm.rawValue
            )
        }
    }
}
