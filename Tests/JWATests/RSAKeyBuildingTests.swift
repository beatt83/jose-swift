#if !os(Android)
import Crypto
import _CryptoExtras
@preconcurrency import CryptoSwift
import Foundation
@testable import JSONWebAlgorithms
import JSONWebKey
import XCTest

final class RSAKeyBuildingTests: XCTestCase {
    // The 2048 and 1024-bit keys are fixed. CryptoSwift exports both with an integer DER does not allow, which only
    // happens to about 1 random key in 100 (#93). The 4096-bit key is random, generated once because that is slow.
    private static let keys: [Int: JWK] = [
        2048: try! JWK(pem: paddedKeyPEM),
        4096: try! JWK(pem: _RSA.Signing.PrivateKey(keySize: .init(bitCount: 4096)).pemRepresentation)
    ]

    private static let smallKey = try! JWK(pem: paddedSmallKeyPEM)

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
        try RSAKeyDER.externalRepresentation(
            of: makeRSAKey(n: XCTUnwrap(key.n), e: XCTUnwrap(key.e), d: key.d, p: key.p, q: key.q)
        )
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

    // MARK: Fixed keys, `d mod (q - 1)` is a byte shorter than usual in both

    private static let paddedKeyPEM = """
    -----BEGIN RSA PRIVATE KEY-----
    MIIEoQIBAAKCAQEA4TETu8+aDKI5qcwO1v58tHJp7R+Fp7w53NiIW3YdbP4E/XWV
    hd51aPkHt/T5F46cAEIRUxDGA7FLdAw+6VbqWWY1DrdIvvjdO3EBUiAe3DyZOHNf
    P0UbZdgwObP9Bkx+KQ0HPvz+typGq24Nsg11ExlL4GV6O8ZHYKBaixb5F2iXFVK3
    7wHHnuEARo5QDfPhh4nj1OuZwx23TpVUA4JJlCe+dlSLo0efEyna7lYdeyjNagwO
    X/cq17WlSEENpBogDs+bmmSSJAbqn6OTV5YkeGdacTEPTpmwddvyAEPBLRdNzetM
    KFtaVLKj7oogVUl0B/mvobwpPJDlII7AujYO/QIDAQABAoIBAAbUyUu6wXtfslDG
    xqXNPQysA5XuN//urgJollvylg2H5uOEYW1lt5dGnZjb/cXlPDFRRzkg2qqAz1jz
    qq46377J2jVArKT+9NrXOiT2ofKf/D4snP3ujiU2kTbhCNLK02AfBWNzcBRA5Mpz
    ts+TuZj/Dg112c1Vd3oK2JRNk16SsfMTSu8+XTw1es7AP0oceXb7kI2jYdLDtRKK
    2yhCJbrqcBGHO3MWSMJtzLkuofDwUig65WiEuufrYnYilD5BkxpH7eI5UwlSgtXx
    lOde/I2cnZPBKIxkp89mfV9QiIcEJ8n5y7I8Yo981J9VbpEem88i0qBSlipjyg42
    c9wmehUCgYEA+h08Bew7/ZAE9jMwPuPZSc7DZdPH81NSLtiNv+QYmzG+76d/6Fjl
    fzbTgY2pW06OvEZcPVo0jVkp81xlDuXJNk5NQTnSX86RmDTW0iGxtnNattnAPpLZ
    yPwNw6snqvD4COLA1SPqcCGA0eGMbuMb4yIAzWH8ZU3AE0ZubPz/IGcCgYEA5n2z
    qaP4IKdmniEn4EoT0F9a13Aev8A3K4bfhNGhwck0enpG5rCQsI5TfO/sIYbM4j1d
    asC4+u5JqkHPsAkjAhll7PBTteClfJg6H9pM9w4glRZn7PlnRKvOX5TcuAafAbgQ
    YmSnpoKPWiwK/Hs0GXXANG+danEikrz3wXduJvsCgYEA0IMGwzlKWf1y5X2PPx7c
    yzdglseT7jsMTJmkstEJ4nf6YfkWHTHfQcsHUP40rjYzsKpHw64sGZq36nagmWbf
    9DIbHcGCrPSdVHLYlJ4adax9d+rY5lGu1murXfCWRWBWp7HCaO5kR87mghKy7M7R
    NO3oFVEXBa1n76nL7XiNiQkCfwgaYzaTjSWYvQLSJ5S7BfdNYuQwDOSw3T+qfjEt
    LYKikDW+FsAFdRC/8C90P9jt5EYP4jjejaJEvlI9/g8yQwjP28V4rXi3bRn0QBbe
    ldYZqQuUvhKWsgq3/4lcsmXF1dE5p1nOMBaqgF+rLLeznSFIAnnVcrNLRuvhuNQU
    XssCgYAFoNa0KGXBZ3FpENaZC84RzYRjKbWEltTSbVm2tYTIpgq+GI5h5y0f+EjJ
    HSZxsBkxHl7KDbk7ot+hIYkDXp1Xw41zBy4mAMN/ltoeyqwOO/DFvbxAOTI7TrZh
    dT+9RtQzx4prSul+Jvlky5PpMEYJD8nZ6A0KF7vJ3KrP/Fh2yA==
    -----END RSA PRIVATE KEY-----
    """

    private static let paddedSmallKeyPEM = """
    -----BEGIN RSA PRIVATE KEY-----
    MIICXAIBAAKBgQDWtTjBHVzZr9/Eumlq/YVEaeZAi4ZCqr252y3LK/P0G0i5KyO9
    PFQqoXzdKgR5TyDCfd1QCRukdKphuGPqF2IUbJuDCsuzFhxpAuoY2tSDWjO66ebY
    /YIfAPoFgZ8omKhDcPV7lS76jPR9JSM01EygLtf0G6OLOPeIEmvqwJpqtwIDAQAB
    AoGAEj/sF4oJ4tzunbekjzoGUlbYAeN6IX+Gyd3l6g+N2FFbYJXYn1SZ6Ne6F8hj
    AfamV7HAFnX3ugZKlyzHnVWoeeDyUovmTZjypVpf3bVj6EyBmednPEpbSwNy3Uyd
    3MM73T6gK7H/UJoc5tn5V6bKZ82OwG3k+esDnFEguCZULa0CQQD/l3DGiKk9pkYf
    UG1IbO6PZJaUHQdHr8tjxyxrMsN3s+kQxmDbVIG8JqBpQSEs+SxPC3mOa011BM7y
    YqbjJmWDAkEA1w0OX4VaiI4cl5QPSRNtKKgbKqbiKIw/xdRlcHHM6rJ5vc0Qj9lL
    pNLfhR3/hMOgurWds5j88cPsoZvIxMhTvQJBAJGs1glCEPvjTipA49iYxauS0EQg
    +2o/ZvQ6rDV5HHGYaCk4eDHqS3tapKj5Bxij+D4hMyoaPG6KzAzYb3geBVMCP1kL
    Duh+Tv472Zrps2qOoKQ09wqyDvK7H6zKRTZJ6I9FVyM/xZvKXYfhyKtVwHc4iVTF
    3oZ+0j1I4rIHzxmr2QJBAJD8gAmq3HjX6lOYxPBgTTAB/FSzbRK+eA6gl/Mu4Ci8
    WIaxnnKe7Q41zBJBnMqSvBcrHsA0nCISh1TL57UtsgM=
    -----END RSA PRIVATE KEY-----
    """
}
#endif
