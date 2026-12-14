#if !os(Android)
import Crypto
import _CryptoExtras
@preconcurrency import CryptoSwift
import Foundation
@testable import JSONWebAlgorithms
import JSONWebKey
import XCTest

final class RSAKeyBuildingTests: XCTestCase {
    // Generated once: RSA key generation is slow, above all at 4096 bits.
    private static let keys: [Int: JWK] = {
        var keys = [Int: JWK]()
        for bits in [2048, 4096] {
            keys[bits] = try! JWK(pem: _RSA.Signing.PrivateKey(keySize: .init(bitCount: bits)).pemRepresentation)
        }
        return keys
    }()

    private static let smallKey: JWK = {
        try! JWK(pem: _RSA.Signing.PrivateKey(unsafeKeySize: .init(bitCount: 1024)).pemRepresentation)
    }()

    private let message = Data("The quick brown fox jumps over the lazy dog".utf8)
    private let cek = Data((0..<32).map { UInt8($0) })

    private func key(_ bits: Int) throws -> JWK {
        try XCTUnwrap(Self.keys[bits])
    }

    private func publicKey(of key: JWK) -> JWK {
        JWK(keyType: .rsa, e: key.e, n: key.n)
    }

    // MARK: The key building this part replaces, kept as the reference

    private func referencePrivateDER(_ key: JWK) throws -> Data {
        try makeRSAKey(n: XCTUnwrap(key.n), e: XCTUnwrap(key.e), d: key.d, p: key.p, q: key.q)
            .externalRepresentation()
    }

    private func referencePublicDER(_ key: JWK) throws -> Data {
        try RSA(n: BigUInteger(XCTUnwrap(key.n)), e: BigUInteger(XCTUnwrap(key.e))).publicKeyExternalRepresentation()
    }

    private func referencePSSSign<Hash: HashFunction>(_ data: Data, key: JWK, hash: Hash.Type) throws -> Data {
        try _RSA.Signing.PrivateKey(derRepresentation: referencePrivateDER(key))
            .signature(for: Hash.hash(data: data), padding: .PSS)
            .rawRepresentation
    }

    private func referencePSSVerify<Hash: HashFunction>(
        _ data: Data,
        signature: Data,
        key: JWK,
        hash: Hash.Type
    ) throws -> Bool {
        try _RSA.Signing.PublicKey(derRepresentation: referencePublicDER(key)).isValidSignature(
            _RSA.Signing.RSASignature(rawRepresentation: signature),
            for: Hash.hash(data: data),
            padding: .PSS
        )
    }

    private func referenceOAEPEncrypt(_ data: Data, key: JWK, padding: _RSA.Encryption.Padding) throws -> Data {
        try _RSA.Encryption.PublicKey(unsafeDERRepresentation: referencePublicDER(key)).encrypt(data, padding: padding)
    }

    private func referenceOAEPDecrypt(_ data: Data, key: JWK, padding: _RSA.Encryption.Padding) throws -> Data {
        try _RSA.Encryption.PrivateKey(unsafeDERRepresentation: referencePrivateDER(key))
            .decrypt(data, padding: padding)
    }

    // MARK: Which key building a key goes to

    func testKeysOf2048BitsOrMoreAreBuiltDirectly() throws {
        for bits in [2048, 4096] {
            let key = try key(bits)
            XCTAssertNotNil(try SwiftCryptoRSAKey.encryptionPrivateKey(key), "\(bits)")
            XCTAssertNotNil(SwiftCryptoRSAKey.encryptionPublicKey(publicKey(of: key)), "\(bits)")
        }
    }

    func testKeysBelow2048BitsAndKeysWithoutPrimesKeepTheDERRoute() throws {
        XCTAssertNil(try SwiftCryptoRSAKey.encryptionPrivateKey(Self.smallKey))
        XCTAssertNil(SwiftCryptoRSAKey.encryptionPublicKey(Self.smallKey))

        var withoutPrimes = try key(2048)
        withoutPrimes.p = nil
        withoutPrimes.q = nil
        XCTAssertNil(try SwiftCryptoRSAKey.encryptionPrivateKey(withoutPrimes))
    }

    func testDirectlyBuiltKeyEqualsTheKeyBuiltThroughDER() throws {
        for bits in [2048, 4096] {
            let key = try key(bits)
            let direct = try XCTUnwrap(SwiftCryptoRSAKey.signingPrivateKey(key))
            let throughDER = try _RSA.Signing.PrivateKey(derRepresentation: referencePrivateDER(key))
            XCTAssertEqual(direct.publicKey.derRepresentation, throughDER.publicKey.derRepresentation, "\(bits)")
        }
    }

    // MARK: PS256, PS384, PS512

    private func checkPSS<Hash: HashFunction>(
        _ algorithm: SigningAlgorithm,
        hash: Hash.Type,
        file: StaticString = #filePath,
        line: UInt = #line
    ) throws {
        let signer = try XCTUnwrap(algorithm.cryptoSigner)
        let verifier = try XCTUnwrap(algorithm.cryptoVerifier)
        for bits in [2048, 4096] {
            let key = try key(bits)
            let label = "\(algorithm.rawValue) \(bits)"

            let signature = try signer.sign(data: message, key: key)
            XCTAssertEqual(signature.count, bits / 8, label, file: file, line: line)
            XCTAssertTrue(
                try referencePSSVerify(message, signature: signature, key: key, hash: hash),
                label, file: file, line: line
            )
            XCTAssertTrue(
                try verifier.verify(data: message, signature: signature, key: publicKey(of: key)),
                label, file: file, line: line
            )
            XCTAssertTrue(
                try verifier.verify(data: message, signature: signature, key: key),
                label, file: file, line: line
            )

            let referenceSignature = try referencePSSSign(message, key: key, hash: hash)
            XCTAssertTrue(
                try verifier.verify(data: message, signature: referenceSignature, key: publicKey(of: key)),
                label, file: file, line: line
            )

            var tampered = signature
            tampered[tampered.count / 2] ^= 0x01
            XCTAssertFalse(
                try verifier.verify(data: message, signature: tampered, key: publicKey(of: key)),
                label, file: file, line: line
            )
            XCTAssertFalse(
                try verifier.verify(data: message + [0x00], signature: signature, key: publicKey(of: key)),
                label, file: file, line: line
            )
        }
    }

    func testPS256SignaturesVerifyAcrossBothKeyBuildings() throws {
        try checkPSS(.PS256, hash: SHA256.self)
    }

    func testPS384SignaturesVerifyAcrossBothKeyBuildings() throws {
        try checkPSS(.PS384, hash: SHA384.self)
    }

    func testPS512SignaturesVerifyAcrossBothKeyBuildings() throws {
        try checkPSS(.PS512, hash: SHA512.self)
    }

    func testPSWithAKeyBelow2048BitsIsStillRefused() throws {
        let signature = try referencePSSSign(message, key: key(2048), hash: SHA256.self)
        XCTAssertThrowsError(try PS256Signer().sign(data: message, key: Self.smallKey))
        XCTAssertThrowsError(
            try PS256Verifier().verify(data: message, signature: signature, key: publicKey(of: Self.smallKey))
        )
    }

    func testPSSigningWithAPublicKeyOrWithoutPrimesBehavesAsBefore() throws {
        let key = try key(2048)
        var withoutPrimes = key
        withoutPrimes.p = nil
        withoutPrimes.q = nil
        for candidate in [publicKey(of: key), withoutPrimes] {
            let expected = try? referencePSSSign(message, key: candidate, hash: SHA256.self)
            let actual = try? PS256Signer().sign(data: message, key: candidate)
            XCTAssertEqual(actual == nil, expected == nil)
            if let actual {
                XCTAssertTrue(try PS256Verifier().verify(data: message, signature: actual, key: publicKey(of: key)))
            }
        }
    }

    func testPSMissingKeyComponentsThrow() throws {
        let key = try key(2048)
        XCTAssertThrowsError(try PS256Signer().sign(data: message, key: JWK(keyType: .rsa, e: key.e)))
        XCTAssertThrowsError(try PS256Signer().sign(data: message, key: JWK(keyType: .rsa, n: key.n)))
        XCTAssertThrowsError(try PS256Verifier().verify(data: message, signature: Data(), key: nil))
    }

    // MARK: RSA-OAEP and RSA-OAEP-256

    private func checkOAEP(
        wrapper: any KeyWrapping,
        unwrapper: any KeyUnwrapping,
        padding: _RSA.Encryption.Padding,
        keys: [JWK],
        file: StaticString = #filePath,
        line: UInt = #line
    ) throws {
        for key in keys {
            let wrapped = try wrapper.contentKeyEncrypt(cek: cek, using: publicKey(of: key), arguments: []).encryptedKey
            XCTAssertEqual(
                try unwrapper.contentKeyDecrypt(encryptedKey: wrapped, using: key, arguments: []),
                cek, file: file, line: line
            )
            XCTAssertEqual(try referenceOAEPDecrypt(wrapped, key: key, padding: padding), cek, file: file, line: line)

            let referenceWrapped = try referenceOAEPEncrypt(cek, key: key, padding: padding)
            XCTAssertEqual(
                try unwrapper.contentKeyDecrypt(encryptedKey: referenceWrapped, using: key, arguments: []),
                cek, file: file, line: line
            )

            var tampered = wrapped
            tampered[tampered.count / 2] ^= 0x01
            XCTAssertThrowsError(
                try unwrapper.contentKeyDecrypt(encryptedKey: tampered, using: key, arguments: []),
                file: file, line: line
            )
        }
    }

    func testRSAOAEPWrapsAndUnwrapsAcrossBothKeyBuildings() throws {
        try checkOAEP(
            wrapper: RSAOAEPKeyWrapper(),
            unwrapper: RSAOAEPKeyUnwrap(),
            padding: .PKCS1_OAEP,
            keys: [key(2048), key(4096)]
        )
    }

    func testRSAOAEP256WrapsAndUnwrapsAcrossBothKeyBuildings() throws {
        try checkOAEP(
            wrapper: RSAOAEP256KeyWrapper(),
            unwrapper: RSAOAEP256KeyUnwrap(),
            padding: .PKCS1_OAEP_SHA256,
            keys: [key(2048), key(4096)]
        )
    }

    func testRSAOAEPWithAKeyBelow2048BitsStillWorks() throws {
        try checkOAEP(
            wrapper: RSAOAEPKeyWrapper(),
            unwrapper: RSAOAEPKeyUnwrap(),
            padding: .PKCS1_OAEP,
            keys: [Self.smallKey]
        )
        try checkOAEP(
            wrapper: RSAOAEP256KeyWrapper(),
            unwrapper: RSAOAEP256KeyUnwrap(),
            padding: .PKCS1_OAEP_SHA256,
            keys: [Self.smallKey]
        )
    }

    func testRSAOAEPPaddingsAreNotInterchangeable() throws {
        let key = try key(2048)
        let wrapped = try RSAOAEPKeyWrapper().contentKeyEncrypt(cek: cek, using: publicKey(of: key), arguments: [])
        XCTAssertThrowsError(
            try RSAOAEP256KeyUnwrap().contentKeyDecrypt(encryptedKey: wrapped.encryptedKey, using: key, arguments: [])
        )
    }

    func testRSAOAEPUnwrapWithAPublicKeyOrWithoutPrimesBehavesAsBefore() throws {
        let key = try key(2048)
        let wrapped = try RSAOAEPKeyWrapper().contentKeyEncrypt(cek: cek, using: publicKey(of: key), arguments: [])
        var withoutPrimes = key
        withoutPrimes.p = nil
        withoutPrimes.q = nil
        for candidate in [publicKey(of: key), withoutPrimes] {
            let expected = try? referenceOAEPDecrypt(wrapped.encryptedKey, key: candidate, padding: .PKCS1_OAEP)
            let actual = try? RSAOAEPKeyUnwrap().contentKeyDecrypt(
                encryptedKey: wrapped.encryptedKey,
                using: candidate,
                arguments: []
            )
            XCTAssertEqual(actual, expected)
        }
    }

    func testRSAOAEPMissingKeyComponentsThrowTheSameErrors() throws {
        let key = try key(2048)
        let withoutN = JWK(keyType: .rsa, e: key.e)
        let withoutE = JWK(keyType: .rsa, n: key.n)
        XCTAssertThrowsError(try RSAOAEPKeyWrapper().contentKeyEncrypt(cek: cek, using: withoutN, arguments: [])) {
            XCTAssertEqual($0 as? JWK.Error, .missingNComponent)
        }
        XCTAssertThrowsError(try RSAOAEPKeyWrapper().contentKeyEncrypt(cek: cek, using: withoutE, arguments: [])) {
            XCTAssertEqual($0 as? JWK.Error, .missingEComponent)
        }
        XCTAssertThrowsError(
            try RSAOAEP256KeyUnwrap().contentKeyDecrypt(encryptedKey: cek, using: withoutN, arguments: [])
        ) { XCTAssertEqual($0 as? JWK.Error, .missingNComponent) }
        XCTAssertThrowsError(
            try RSAOAEP256KeyUnwrap().contentKeyDecrypt(encryptedKey: cek, using: withoutE, arguments: [])
        ) { XCTAssertEqual($0 as? JWK.Error, .missingEComponent) }
    }

    // MARK: Inconsistent keys

    func testInconsistentPrivateKeysAreStillRejected() throws {
        let key = try key(2048)
        var wrongExponent = key
        var d = try XCTUnwrap(key.d)
        d[d.count - 1] ^= 0x02
        wrongExponent.d = d

        var wrongModulus = key
        wrongModulus.n = try self.key(4096).n

        let wrapped = try RSAOAEPKeyWrapper().contentKeyEncrypt(cek: cek, using: publicKey(of: key), arguments: [])
        for candidate in [wrongExponent, wrongModulus] {
            XCTAssertThrowsError(try PS256Signer().sign(data: message, key: candidate))
            XCTAssertThrowsError(
                try RSAOAEPKeyUnwrap().contentKeyDecrypt(
                    encryptedKey: wrapped.encryptedKey,
                    using: candidate,
                    arguments: []
                )
            )
            XCTAssertThrowsError(
                try RSAOAEP256KeyUnwrap().contentKeyDecrypt(
                    encryptedKey: wrapped.encryptedKey,
                    using: candidate,
                    arguments: []
                )
            )
        }
    }
}
#endif
