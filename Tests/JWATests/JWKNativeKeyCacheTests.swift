#if !os(Android)
import Crypto
import _CryptoExtras
import Foundation
@testable import JSONWebAlgorithms
@testable import JSONWebKey
import XCTest

final class JWKNativeKeyCacheTests: XCTestCase {
    private static let rsaJWK: JWK = {
        try! JWK(pem: _RSA.Signing.PrivateKey(keySize: .bits2048).pemRepresentation)
    }()

    private let message = Data("The quick brown fox jumps over the lazy dog".utf8)

    private func freshRSAJWK() throws -> JWK {
        let source = Self.rsaJWK
        return JWK(keyType: .rsa, e: source.e, p: source.p, q: source.q, n: source.n, d: source.d)
    }

    private func publicJWK(of key: JWK) -> JWK {
        JWK(keyType: .rsa, e: key.e, n: key.n)
    }

    // MARK: The slot

    func testAJWKUsedDirectlyKeepsNoNativeKey() throws {
        let jwk = try freshRSAJWK()
        _ = try RS256Signer().sign(data: message, key: jwk)
        XCTAssertNil(jwk.nativeKeys.get(_RSA.Signing.PrivateKey.self))

        let ecJWK = JWK(keyType: .ellipticCurve, curve: .p256, d: P256.Signing.PrivateKey().rawRepresentation)
        _ = try ES256Signer().sign(data: message, key: ecJWK)
        XCTAssertNil(ecJWK.nativeKeys.get(P256.Signing.PrivateKey.self))
    }

    func testAPreparedCopyHoldsTheKeyUntilReleased() throws {
        let original = try freshRSAJWK()
        let prepared = original.preparedForOperation()

        let first = try RS256Signer().sign(data: message, key: prepared)
        let cached = try XCTUnwrap(prepared.nativeKeys.get(_RSA.Signing.PrivateKey.self))
        XCTAssertNil(original.nativeKeys.get(_RSA.Signing.PrivateKey.self), "the caller's JWK must stay empty")

        let second = try RS256Signer().sign(data: message, key: prepared)
        XCTAssertEqual(first, second)
        XCTAssertEqual(
            prepared.nativeKeys.get(_RSA.Signing.PrivateKey.self)?.derRepresentation,
            cached.derRepresentation
        )

        prepared.releaseNativeKey()
        XCTAssertNil(prepared.nativeKeys.get(_RSA.Signing.PrivateKey.self))
        XCTAssertEqual(try RS256Signer().sign(data: message, key: prepared), first)
    }

    func testPreparingAJWKDropsANativeKeyItCarried() throws {
        let nativeKey = try _RSA.Signing.PrivateKey(keySize: .bits2048)
        let prepared = try nativeKey.jwk.preparedForOperation()
        XCTAssertNil(prepared.nativeKeys.get(_RSA.Signing.PrivateKey.self))
    }

    func testTheCacheDoesNotChangeEqualityHashingOrCoding() throws {
        let used = try freshRSAJWK().preparedForOperation()
        let unused = try freshRSAJWK()
        _ = try RS256Signer().sign(data: message, key: used)
        XCTAssertNotNil(used.nativeKeys.get(_RSA.Signing.PrivateKey.self))

        XCTAssertEqual(used, unused)
        XCTAssertEqual(used.hashValue, unused.hashValue)
        XCTAssertEqual(Set([used, unused]).count, 1)

        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        XCTAssertEqual(try encoder.encode(used), try encoder.encode(unused))
        let decoded = try JSONDecoder().decode(JWK.self, from: encoder.encode(used))
        XCTAssertEqual(decoded, used)
        XCTAssertNil(decoded.nativeKeys.get(_RSA.Signing.PrivateKey.self))
    }

    // MARK: The private key does not leak

    func testThePublicKeyOfANativePrivateKeyJWKCannotSign() throws {
        let rsaJWK = try _RSA.Signing.PrivateKey(keySize: .bits2048).jwk
        let rsaPublic = rsaJWK.publicKey
        XCTAssertNil(rsaPublic.nativeKeys.get(_RSA.Signing.PrivateKey.self))
        XCTAssertNotNil(rsaJWK.nativeKeys.get(_RSA.Signing.PrivateKey.self), "the private JWK keeps its key")
        XCTAssertThrowsError(try RS256Signer().sign(data: message, key: rsaPublic))
        XCTAssertThrowsError(try PS256Signer().sign(data: message, key: rsaPublic))

        let ecJWK = P256.Signing.PrivateKey().jwk
        let ecPublic = ecJWK.publicKey
        XCTAssertNil(ecPublic.nativeKeys.get(P256.Signing.PrivateKey.self))
        XCTAssertThrowsError(try ES256Signer().sign(data: message, key: ecPublic))
        let signature = try ES256Signer().sign(data: message, key: ecJWK)
        XCTAssertTrue(try ES256Verifier().verify(data: message, signature: signature, key: ecPublic))
    }

    func testRemovingDFromANativePrivateKeyJWKStopsItSigning() throws {
        var rsaJWK = try _RSA.Signing.PrivateKey(keySize: .bits2048).jwk
        rsaJWK.d = nil
        XCTAssertThrowsError(try RS256Signer().sign(data: message, key: rsaJWK))

        var encryptionJWK = try _RSA.Encryption.PrivateKey(keySize: .bits2048).jwk
        let wrapped = try RSAOAEP256KeyWrapper().contentKeyEncrypt(
            cek: Data(repeating: 7, count: 32),
            using: encryptionJWK,
            arguments: []
        )
        encryptionJWK.d = nil
        XCTAssertThrowsError(
            try RSAOAEP256KeyUnwrap().contentKeyDecrypt(
                encryptedKey: wrapped.encryptedKey,
                using: encryptionJWK,
                arguments: []
            )
        )

        var ecJWK = P256.KeyAgreement.PrivateKey().jwk
        ecJWK.d = nil
        XCTAssertThrowsError(try ecJWK.cryptoKitRepresentation(type: P256.KeyAgreement.PrivateKey.self))
    }

    // MARK: RSA

    func testVerifyingWithAPrivateJWKKeepsThePrivateKeyCached() throws {
        let jwk = try freshRSAJWK().preparedForOperation()
        let signature = try RS256Signer().sign(data: message, key: jwk)
        for _ in 0..<3 {
            XCTAssertTrue(try RS256Verifier().verify(data: message, signature: signature, key: jwk))
            XCTAssertTrue(try PS256Verifier().verify(
                data: message,
                signature: PS256Signer().sign(data: message, key: jwk),
                key: jwk
            ))
            XCTAssertNotNil(jwk.nativeKeys.get(_RSA.Signing.PrivateKey.self))
        }
    }

    func testVerifyingWithAPublicJWKCachesThePublicKey() throws {
        let signature = try RS256Signer().sign(data: message, key: freshRSAJWK())
        let publicKey = publicJWK(of: Self.rsaJWK).preparedForOperation()
        XCTAssertTrue(try RS256Verifier().verify(data: message, signature: signature, key: publicKey))
        XCTAssertNotNil(publicKey.nativeKeys.get(_RSA.Signing.PublicKey.self))
        XCTAssertTrue(try RS256Verifier().verify(data: message, signature: signature, key: publicKey))
    }

    func testOneJWKUsedForSigningAndForEncryptionStaysCorrect() throws {
        let jwk = try freshRSAJWK().preparedForOperation()
        let cek = Data((0..<32).map { UInt8($0) })
        for _ in 0..<3 {
            let signature = try RS256Signer().sign(data: message, key: jwk)
            XCTAssertTrue(try RS256Verifier().verify(data: message, signature: signature, key: jwk))
            let wrapped = try RSAOAEPKeyWrapper().contentKeyEncrypt(cek: cek, using: jwk, arguments: [])
            XCTAssertEqual(
                try RSAOAEPKeyUnwrap().contentKeyDecrypt(encryptedKey: wrapped.encryptedKey, using: jwk, arguments: []),
                cek
            )
        }
    }

    func testAnInconsistentPrivateJWKIsStillRejectedOnEveryUse() throws {
        var jwk = try freshRSAJWK()
        let signature = try RS256Signer().sign(data: message, key: jwk)
        var d = try XCTUnwrap(jwk.d)
        d[d.count - 1] ^= 0x02
        jwk.d = d
        for candidate in [jwk, jwk.preparedForOperation()] {
            for _ in 0..<2 {
                XCTAssertThrowsError(try RS256Signer().sign(data: message, key: candidate))
                XCTAssertThrowsError(try RS256Verifier().verify(data: message, signature: signature, key: candidate))
                XCTAssertThrowsError(try PS256Verifier().verify(data: message, signature: signature, key: candidate))
            }
        }
    }

    func testChangingTheKeyAfterSigningSignsWithTheNewKey() throws {
        var jwk = try freshRSAJWK()
        _ = try RS256Signer().sign(data: message, key: jwk)

        let other = try JWK(pem: _RSA.Signing.PrivateKey(keySize: .bits2048).pemRepresentation)
        jwk.n = other.n
        jwk.e = other.e
        jwk.d = other.d
        jwk.p = other.p
        jwk.q = other.q

        let signature = try RS256Signer().sign(data: message, key: jwk)
        XCTAssertTrue(try RS256Verifier().verify(data: message, signature: signature, key: publicJWK(of: other)))
        XCTAssertFalse(try RS256Verifier().verify(data: message, signature: signature, key: publicJWK(of: Self.rsaJWK)))
    }

    // MARK: swift-crypto RSA keys as keys

    func testASwiftCryptoRSASigningKeyTravelsInsideItsJWK() throws {
        let nativeKey = try _RSA.Signing.PrivateKey(keySize: .bits2048)
        let jwk = try nativeKey.jwk
        XCTAssertEqual(
            jwk.nativeKeys.get(_RSA.Signing.PrivateKey.self)?.derRepresentation,
            nativeKey.derRepresentation
        )
        XCTAssertNotNil(jwk.d)

        for algorithm in [SigningAlgorithm.RS256, .RS384, .RS512, .PS256, .PS384, .PS512] {
            let signature = try XCTUnwrap(algorithm.cryptoSigner).sign(data: message, key: nativeKey.jwk)
            XCTAssertTrue(
                try XCTUnwrap(algorithm.cryptoVerifier).verify(
                    data: message,
                    signature: signature,
                    key: nativeKey.publicKey.jwk
                ),
                algorithm.rawValue
            )
        }

        let publicJWK = try nativeKey.publicKey.jwk
        XCTAssertNil(publicJWK.d)
        XCTAssertNotNil(publicJWK.nativeKeys.get(_RSA.Signing.PublicKey.self))
    }

    func testASwiftCryptoRSAEncryptionKeyTravelsInsideItsJWK() throws {
        let nativeKey = try _RSA.Encryption.PrivateKey(keySize: .bits2048)
        let cek = Data((0..<32).map { UInt8($0) })
        let wrapped = try RSAOAEP256KeyWrapper().contentKeyEncrypt(
            cek: cek,
            using: nativeKey.publicKey.jwk,
            arguments: []
        )
        let jwk = try nativeKey.jwk
        XCTAssertNotNil(jwk.nativeKeys.get(_RSA.Encryption.PrivateKey.self))
        XCTAssertEqual(
            try RSAOAEP256KeyUnwrap().contentKeyDecrypt(encryptedKey: wrapped.encryptedKey, using: jwk, arguments: []),
            cek
        )
    }

    func testASwiftCryptoRSAKeyGivesTheSameJWKAsItsPEM() throws {
        let signing = try _RSA.Signing.PrivateKey(keySize: .bits2048)
        XCTAssertEqual(try signing.jwk, try JWK(pem: signing.pemRepresentation))
        XCTAssertEqual(try signing.jwk, try JWK(rsaPrivateKeyPKCS1DER: signing.derRepresentation))
        XCTAssertEqual(try signing.publicKey.jwk, try JWK(pem: signing.publicKey.pemRepresentation))
        XCTAssertEqual(try signing.publicKey.jwk.n, try signing.jwk.n)
        XCTAssertEqual(try signing.publicKey.jwk.e, try signing.jwk.e)

        let encryption = try _RSA.Encryption.PrivateKey(keySize: .bits2048)
        XCTAssertEqual(try encryption.jwk, try JWK(pem: encryption.pemRepresentation))
        XCTAssertEqual(try encryption.jwk, try JWK(rsaPrivateKeyPKCS1DER: encryption.derRepresentation))
        XCTAssertEqual(try encryption.publicKey.jwk, try JWK(pem: encryption.publicKey.pemRepresentation))
        XCTAssertEqual(
            try encryption.publicKey.jwk,
            try JWK(rsaPublicKeyPKCS1DER: encryption.publicKey.pkcs1DERRepresentation)
        )
    }

    // MARK: Elliptic curves

    func testACryptoKitKeyTravelsInsideItsJWK() throws {
        let nativeKey = P256.Signing.PrivateKey()
        let jwk = nativeKey.jwk
        XCTAssertEqual(
            jwk.nativeKeys.get(P256.Signing.PrivateKey.self)?.rawRepresentation,
            nativeKey.rawRepresentation
        )
        let signature = try ES256Signer().sign(data: message, key: jwk)
        XCTAssertTrue(try ES256Verifier().verify(data: message, signature: signature, key: nativeKey.publicKey.jwk))
        XCTAssertTrue(try ES256Verifier().verify(data: message, signature: signature, key: jwk))
        XCTAssertNotNil(jwk.nativeKeys.get(P256.Signing.PrivateKey.self))
    }

    func testAPreparedECJWKBuildsItsKeyOnceForEachCurve() throws {
        let p256 = JWK(keyType: .ellipticCurve, curve: .p256, d: P256.Signing.PrivateKey().rawRepresentation)
            .preparedForOperation()
        _ = try ES256Signer().sign(data: message, key: p256)
        XCTAssertNotNil(p256.nativeKeys.get(P256.Signing.PrivateKey.self))

        let p384 = JWK(keyType: .ellipticCurve, curve: .p384, d: P384.Signing.PrivateKey().rawRepresentation)
            .preparedForOperation()
        _ = try ES384Signer().sign(data: message, key: p384)
        XCTAssertNotNil(p384.nativeKeys.get(P384.Signing.PrivateKey.self))

        let p521 = JWK(keyType: .ellipticCurve, curve: .p521, d: P521.Signing.PrivateKey().rawRepresentation)
            .preparedForOperation()
        _ = try ES512Signer().sign(data: message, key: p521)
        XCTAssertNotNil(p521.nativeKeys.get(P521.Signing.PrivateKey.self))
    }

    func testASigningKeyUsedForKeyAgreementBuildsTheRightKey() throws {
        let signingKey = P256.Signing.PrivateKey()
        let jwk = signingKey.jwk
        let agreement = try jwk.cryptoKitRepresentation(type: P256.KeyAgreement.PrivateKey.self)
        XCTAssertEqual(agreement.rawRepresentation, signingKey.rawRepresentation)
        let signature = try ES256Signer().sign(data: message, key: jwk)
        XCTAssertTrue(try ES256Verifier().verify(data: message, signature: signature, key: signingKey.publicKey.jwk))
    }

    // MARK: Concurrency

    func testConcurrentSigningWithOnePreparedJWK() throws {
        let jwk = try freshRSAJWK().preparedForOperation()
        let publicKey = publicJWK(of: jwk)
        let message = self.message
        let failures = Counter()
        DispatchQueue.concurrentPerform(iterations: 64) { _ in
            do {
                let signature = try RS256Signer().sign(data: message, key: jwk)
                if try !RS256Verifier().verify(data: message, signature: signature, key: publicKey) {
                    failures.increment()
                }
            } catch {
                failures.increment()
            }
        }
        XCTAssertEqual(failures.value, 0)
    }
}

private final class Counter: @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0

    var value: Int {
        lock.lock()
        defer { lock.unlock() }
        return count
    }

    func increment() {
        lock.lock()
        defer { lock.unlock() }
        count += 1
    }
}
#endif
