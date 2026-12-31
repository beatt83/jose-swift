#if !os(Android)
import JSONWebAlgorithms
import JSONWebKey
import JSONWebSignature
import JSONWebEncryption
import Crypto
import _CryptoExtras
import XCTest
#if canImport(Security)
import Security
#endif

// Tests that run the code blocks about keys of the "Migrating to 7.0.0" article and of the README's
// "Hardware and non-exportable keys" section. Each test copies one block.
final class KeyRolesMigrationExampleTests: XCTestCase {
    struct AuditedSigner: Signer {
        let algorithm = "ES256"

        // 6.x
        // func sign(data: Data, key: JWK) throws -> Data {
        //     try SigningAlgorithm.ES256.cryptoSigner!.sign(data: data, key: key)
        // }

        // 7.0.0
        func sign(data: Data, key: some KeyRepresentable) throws -> Data {
            let jwk = try key.jwk // when you need the key's JWK
            _ = jwk.keyID
            return try SigningAlgorithm.ES256.cryptoSigner!.sign(data: data, key: key)
        }
    }

    struct AuditedVerifier: Verifier {
        let algorithm = "ES256"

        // 6.x
        // func verify(data: Data, signature: Data, key: JWK?) throws -> Bool

        // 7.0.0
        func verify(data: Data, signature: Data, key: (any KeyRepresentable)?) throws -> Bool {
            try SigningAlgorithm.ES256.cryptoVerifier!.verify(data: data, signature: signature, key: key)
        }
    }

    struct AuditedKeyWrapper: KeyWrapping {
        // 6.x: using: JWK
        func contentKeyEncrypt(
            cek: Data,
            using: some KeyRepresentable,
            arguments: [KeyEncryptionArguments]
        ) throws -> KeyEncriptionResultMetadata {
            try KeyManagementAlgorithm.rsa1_5.wrapper!.contentKeyEncrypt(cek: cek, using: using, arguments: arguments)
        }
    }

    struct AuditedKeyUnwrapper: KeyUnwrapping {
        // 6.x: using: JWK
        func contentKeyDecrypt(
            encryptedKey: Data,
            using: some KeyRepresentable,
            arguments: [KeyEncryptionArguments]
        ) throws -> Data {
            try KeyManagementAlgorithm.rsa1_5.unwrapper!
                .contentKeyDecrypt(encryptedKey: encryptedKey, using: using, arguments: arguments)
        }
    }

    struct AuditedKeyAgreement: KeyAgreementZ {
        // 6.x: privateKey: JWK
        func agreeUponZ(
            privateKey: some KeyRepresentable,
            publicKey: JWK,
            ephemeralKey: JWK?,
            sender: Bool
        ) throws -> Data {
            try KeyManagementAlgorithm.ecdhES.agreement!
                .agreeUponZ(privateKey: privateKey, publicKey: publicKey, ephemeralKey: ephemeralKey, sender: sender)
        }
    }

    func testMigratingTo7CustomSignerAndVerifier() throws {
        let key = P256.Signing.PrivateKey()
        let data = Data("Hello".utf8)

        let signature = try AuditedSigner().sign(data: data, key: key)

        XCTAssertTrue(try AuditedVerifier().verify(data: data, signature: signature, key: key.publicKey))
        XCTAssertTrue(try AuditedVerifier().verify(data: data, signature: signature, key: key.publicKey.jwk))
    }

    func testMigratingTo7CustomKeyWrapping() throws {
        let key = try _RSA.Encryption.PrivateKey(keySize: .bits2048)
        let cek = Data((0..<32).map { UInt8($0) })

        let wrapped = try AuditedKeyWrapper().contentKeyEncrypt(cek: cek, using: key.publicKey, arguments: [])
        let unwrapped = try AuditedKeyUnwrapper().contentKeyDecrypt(
            encryptedKey: wrapped.encryptedKey,
            using: key,
            arguments: []
        )

        XCTAssertEqual(unwrapped, cek)
    }

    func testMigratingTo7CustomKeyAgreement() throws {
        let alice = P256.KeyAgreement.PrivateKey()
        let bob = P256.KeyAgreement.PrivateKey()

        let fromAlice = try AuditedKeyAgreement().agreeUponZ(
            privateKey: alice,
            publicKey: bob.publicKey.jwk,
            ephemeralKey: nil,
            sender: true
        )
        let fromBob = try AuditedKeyAgreement().agreeUponZ(
            privateKey: bob,
            publicKey: alice.publicKey.jwk,
            ephemeralKey: nil,
            sender: false
        )

        XCTAssertEqual(fromAlice, fromBob)
    }

    func testMigratingTo7KeyWrappingWithAnExplicitJWK() throws {
        let cek = Data((0..<32).map { UInt8($0) })
        let secret = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }

        // 6.x
        // let wrapped = try KeyManagementAlgorithm.a256KW.wrapper!.contentKeyEncrypt(
        //     cek: cek,
        //     using: .init(keyType: .octetSequence, key: secret),
        //     arguments: []
        // )

        // 7.0.0
        let wrapped = try KeyManagementAlgorithm.a256KW.wrapper!.contentKeyEncrypt(
            cek: cek,
            using: JWK(keyType: .octetSequence, key: secret),
            arguments: []
        )

        XCTAssertFalse(wrapped.encryptedKey.isEmpty)
    }

    #if canImport(Security)
    func testReadmeNonExportableSecKey() throws {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrIsExtractable as String: false
        ]
        let privateKey = SecKeyCreateRandomKey(attributes as CFDictionary, nil)!
        let publicKey = SecKeyCopyPublicKey(privateKey)!

        let jws = try JWS(
            payload: Data("Hello".utf8),
            protectedHeader: DefaultJWSHeaderImpl(algorithm: .ES256),
            key: privateKey
        )
        let isValid = try jws.verify(key: publicKey)

        XCTAssertTrue(isValid)
    }
    #endif
}
#endif
