#if !os(Android)
import _CryptoExtras
@preconcurrency import CryptoSwift
import Foundation
@testable import JSONWebAlgorithms
import JSONWebKey
import XCTest

final class RSAPKCS1SignatureTests: XCTestCase {
    private struct Case {
        let algorithm: SigningAlgorithm
        let variant: RSA.SignatureVariant
    }

    private static let cases = [
        Case(algorithm: .RS256, variant: .message_pkcs1v15_SHA256),
        Case(algorithm: .RS384, variant: .message_pkcs1v15_SHA384),
        Case(algorithm: .RS512, variant: .message_pkcs1v15_SHA512)
    ]

    // Generated once: RSA key generation is slow, above all at 4096 bits.
    private static let keys: [Int: JWK] = {
        var keys = [Int: JWK]()
        for bits in [2048, 3072, 4096] {
            keys[bits] = try! JWK(pem: _RSA.Signing.PrivateKey(keySize: .init(bitCount: bits)).pemRepresentation)
        }
        return keys
    }()

    // 1024 bits with primes: below what swift-crypto's direct import accepts.
    private static let smallKey: JWK = {
        try! JWK(pem: _RSA.Signing.PrivateKey(unsafeKeySize: .init(bitCount: 1024)).pemRepresentation)
    }()

    private let message = Data("The quick brown fox jumps over the lazy dog".utf8)

    private func key(_ bits: Int) throws -> JWK {
        try XCTUnwrap(Self.keys[bits])
    }

    private func publicKey(of key: JWK) -> JWK {
        JWK(keyType: .rsa, e: key.e, n: key.n)
    }

    private func cryptoSwiftKey(_ key: JWK) throws -> RSA {
        try makeRSAKey(n: XCTUnwrap(key.n), e: XCTUnwrap(key.e), d: key.d, p: key.p, q: key.q)
    }

    private func signer(_ testCase: Case) throws -> any Signer {
        try XCTUnwrap(testCase.algorithm.cryptoSigner)
    }

    private func verifier(_ testCase: Case) throws -> any Verifier {
        try XCTUnwrap(testCase.algorithm.cryptoVerifier)
    }

    // MARK: Which implementation a key goes to

    func testKeysOf2048BitsOrMoreWithPrimesUseSwiftCrypto() throws {
        for bits in [2048, 3072, 4096] {
            let key = try key(bits)
            XCTAssertNotNil(try SwiftCryptoRSAKey.signingPrivateKey(key), "\(bits)")
            XCTAssertNotNil(try SwiftCryptoRSAKey.signingPublicKey(key), "\(bits)")
            XCTAssertNotNil(try SwiftCryptoRSAKey.signingPublicKey(publicKey(of: key)), "\(bits)")
        }
    }

    func testKeysBelow2048BitsUseCryptoSwift() throws {
        XCTAssertNil(try SwiftCryptoRSAKey.signingPrivateKey(Self.smallKey))
        XCTAssertNil(try SwiftCryptoRSAKey.signingPublicKey(Self.smallKey))
    }

    func testPrivateKeyWithoutPrimesUsesCryptoSwift() throws {
        var key = try key(2048)
        key.p = nil
        key.q = nil
        XCTAssertNil(try SwiftCryptoRSAKey.signingPrivateKey(key))
    }

    // MARK: Same signatures as CryptoSwift

    // CryptoSwift needs seconds for one signature above 2048 bits, so the larger keys are compared once.
    func testSignatureEqualsCryptoSwiftSignature() throws {
        let comparisons: [(bits: Int, cases: [Case])] = [
            (2048, Self.cases),
            (3072, [Self.cases[1]]),
            (4096, [Self.cases[2]])
        ]
        for comparison in comparisons {
            let key = try key(comparison.bits)
            let reference = try cryptoSwiftKey(key)
            for testCase in comparison.cases {
                let label = "\(testCase.algorithm.rawValue) \(comparison.bits)"
                let signature = try signer(testCase).sign(data: message, key: key)
                let expected = try Data(reference.sign(Array(message), variant: testCase.variant))
                XCTAssertEqual(signature, expected, label)
                XCTAssertEqual(signature.count, comparison.bits / 8, label)
            }
        }
    }

    func testSignatureVerifiesWithCryptoSwiftAndWithTheVerifier() throws {
        for bits in [2048, 3072, 4096] {
            let key = try key(bits)
            let reference = try cryptoSwiftKey(publicKey(of: key))
            for testCase in Self.cases {
                let label = "\(testCase.algorithm.rawValue) \(bits)"
                let signature = try signer(testCase).sign(data: message, key: key)
                XCTAssertTrue(
                    try reference.verify(signature: Array(signature), for: Array(message), variant: testCase.variant),
                    label
                )
                XCTAssertTrue(try verifier(testCase).verify(data: message, signature: signature, key: key), label)
                XCTAssertTrue(
                    try verifier(testCase).verify(data: message, signature: signature, key: publicKey(of: key)),
                    label
                )
            }
        }
    }

    func testCryptoSwiftSignatureVerifiesWithTheVerifier() throws {
        let key = try key(2048)
        let reference = try cryptoSwiftKey(key)
        for testCase in Self.cases {
            let signature = try Data(reference.sign(Array(message), variant: testCase.variant))
            XCTAssertTrue(
                try verifier(testCase).verify(data: message, signature: signature, key: publicKey(of: key)),
                testCase.algorithm.rawValue
            )
        }
    }

    func testEmptyAndLargeMessages() throws {
        let key = try key(2048)
        for data in [Data(), Data(repeating: 0xA5, count: 100_000)] {
            for testCase in Self.cases {
                let signature = try signer(testCase).sign(data: data, key: key)
                XCTAssertTrue(
                    try verifier(testCase).verify(data: data, signature: signature, key: publicKey(of: key)),
                    "\(testCase.algorithm.rawValue) \(data.count)"
                )
            }
        }
    }

    // MARK: Refusals

    func testTamperedSignatureIsRefused() throws {
        let key = try key(2048)
        for testCase in Self.cases {
            var signature = try signer(testCase).sign(data: message, key: key)
            signature[signature.count / 2] ^= 0x01
            XCTAssertFalse(
                try verifier(testCase).verify(data: message, signature: signature, key: publicKey(of: key)),
                testCase.algorithm.rawValue
            )
        }
    }

    func testTamperedMessageIsRefused() throws {
        let key = try key(2048)
        for testCase in Self.cases {
            let signature = try signer(testCase).sign(data: message, key: key)
            XCTAssertFalse(
                try verifier(testCase).verify(data: message + [0x00], signature: signature, key: publicKey(of: key)),
                testCase.algorithm.rawValue
            )
        }
    }

    func testSignatureOfAnotherHashIsRefused() throws {
        let key = try key(2048)
        let signature = try RS256Signer().sign(data: message, key: key)
        XCTAssertFalse(try RS384Verifier().verify(data: message, signature: signature, key: publicKey(of: key)))
        XCTAssertFalse(try RS512Verifier().verify(data: message, signature: signature, key: publicKey(of: key)))
    }

    func testSignatureOfAnotherKeyIsRefused() throws {
        let signature = try RS256Signer().sign(data: message, key: key(2048))
        let other = try JWK(pem: _RSA.Signing.PrivateKey(keySize: .bits2048).pemRepresentation)
        XCTAssertFalse(try RS256Verifier().verify(data: message, signature: signature, key: publicKey(of: other)))
    }

    func testSignatureOfTheWrongLengthThrowsAsWithCryptoSwift() throws {
        let key = try key(2048)
        let reference = try cryptoSwiftKey(publicKey(of: key))
        let signature = try RS256Signer().sign(data: message, key: key)
        for malformed in [Data(), Data(signature.dropLast()), signature + [0x00]] {
            var expected: Error?
            XCTAssertThrowsError(
                try reference.verify(signature: Array(malformed), for: Array(message), variant: .message_pkcs1v15_SHA256)
            ) { expected = $0 }
            XCTAssertThrowsError(
                try RS256Verifier().verify(data: message, signature: malformed, key: publicKey(of: key)),
                "\(malformed.count)"
            ) { XCTAssertEqual(String(reflecting: $0), expected.map { String(reflecting: $0) }) }
        }
    }

    func testSignatureOfTheRightLengthThatIsNotASignatureIsRefused() throws {
        let key = try key(2048)
        for malformed in [Data(repeating: 0xFF, count: 256), Data(repeating: 0x00, count: 256)] {
            XCTAssertFalse(try RS256Verifier().verify(data: message, signature: malformed, key: publicKey(of: key)))
        }
    }

    func testMissingKeyComponentsThrow() throws {
        let key = try key(2048)
        for testCase in Self.cases {
            XCTAssertThrowsError(try signer(testCase).sign(data: message, key: JWK(keyType: .rsa, e: key.e)))
            XCTAssertThrowsError(try signer(testCase).sign(data: message, key: JWK(keyType: .rsa, n: key.n)))
            XCTAssertThrowsError(try verifier(testCase).verify(data: message, signature: Data(), key: nil))
        }
    }

    func testSigningWithAPublicKeyThrows() throws {
        let key = try key(2048)
        for testCase in Self.cases {
            XCTAssertThrowsError(try signer(testCase).sign(data: message, key: publicKey(of: key)))
        }
    }

    func testInconsistentPrivateKeysAreStillRejected() throws {
        let key = try key(2048)
        var wrongExponent = key
        var d = try XCTUnwrap(key.d)
        d[d.count - 1] ^= 0x02
        wrongExponent.d = d

        var wrongModulus = key
        wrongModulus.n = try self.key(3072).n

        for testCase in Self.cases {
            XCTAssertThrowsError(try signer(testCase).sign(data: message, key: wrongExponent))
            XCTAssertThrowsError(try signer(testCase).sign(data: message, key: wrongModulus))
        }
    }

    // MARK: Keys that stay on CryptoSwift

    func testKeyBelow2048BitsStillSignsAndVerifies() throws {
        let key = Self.smallKey
        let reference = try cryptoSwiftKey(key)
        for testCase in Self.cases {
            let signature = try signer(testCase).sign(data: message, key: key)
            XCTAssertEqual(signature, try Data(reference.sign(Array(message), variant: testCase.variant)))
            XCTAssertTrue(try verifier(testCase).verify(data: message, signature: signature, key: publicKey(of: key)))
        }
    }

    func testPrivateKeyWithoutPrimesStillSignsTheSameSignature() throws {
        let full = try key(2048)
        var withoutPrimes = full
        withoutPrimes.p = nil
        withoutPrimes.q = nil
        let signature = try RS256Signer().sign(data: message, key: withoutPrimes)
        XCTAssertEqual(signature, try RS256Signer().sign(data: message, key: full))
        XCTAssertTrue(try RS256Verifier().verify(data: message, signature: signature, key: withoutPrimes))
    }
}
#endif
