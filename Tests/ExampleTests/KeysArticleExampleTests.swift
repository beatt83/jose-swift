#if !os(Android)
import JSONWebAlgorithms
import JSONWebKey
import JSONWebToken
import JSONWebSignature
import JSONWebEncryption
import Crypto
import XCTest
#if canImport(Security)
import Security
#endif

// Tests that run the code blocks of the key articles: Crypto Agility and Keys, Hardware Security Modules and Writing
// Your Own Key. Each test copies one block; the devices the articles leave abstract are stand-ins backed by
// swift-crypto, defined below.
final class KeysArticleExampleTests: XCTestCase {
    final class SigningDevice: @unchecked Sendable {
        let privateKey = P256.Signing.PrivateKey()
        private(set) var signatures = 0

        func signECDSASHA256(_ message: Data, keyLabel: String) throws -> Data {
            signatures += 1
            return try privateKey.signature(for: message).rawRepresentation
        }
    }

    final class WrappingDevice: @unchecked Sendable {
        let key: SymmetricKey
        private(set) var operations = 0

        init(key: SymmetricKey = SymmetricKey(size: .bits256)) {
            self.key = key
        }

        func wrapAES256(_ key: Data, keyLabel: String) throws -> Data {
            operations += 1
            return try AES.KeyWrap.wrap(SymmetricKey(data: key), using: self.key)
        }

        func unwrapAES256(_ wrappedKey: Data, keyLabel: String) throws -> Data {
            operations += 1
            return try AES.KeyWrap.unwrap(wrappedKey, using: key).withUnsafeBytes { Data($0) }
        }
    }

    struct DeviceSigningKey: SigningKey, KeyRepresentable {
        let device: SigningDevice
        let keyLabel: String
        let publicKeyMaterial: PublicKeyMaterial?

        func supports(_ algorithm: SignatureAlgorithm) -> Bool {
            algorithm == .ecdsaSHA256
        }

        func sign(_ message: Data, using algorithm: SignatureAlgorithm) throws -> Data {
            try device.signECDSASHA256(message, keyLabel: keyLabel)
        }
    }

    struct DeviceWrappingKey: KeyEncryptionKey, KeyDecryptionKey, KeyRepresentable {
        let device: WrappingDevice
        let keyLabel: String

        var publicKeyMaterial: PublicKeyMaterial? { nil }

        func supports(_ algorithm: KeyEncryptionAlgorithm) -> Bool {
            algorithm == .aes256KeyWrap
        }

        func wrapKey(_ key: Data, using algorithm: KeyEncryptionAlgorithm, nonce: Data?) throws -> WrappedKey {
            WrappedKey(encryptedKey: try device.wrapAES256(key, keyLabel: keyLabel))
        }

        func unwrapKey(_ wrappedKey: WrappedKey, using algorithm: KeyEncryptionAlgorithm) throws -> Data {
            try device.unwrapAES256(wrappedKey.encryptedKey, keyLabel: keyLabel)
        }
    }

    // A key agreement key of a device, used by the testing section.
    struct DeviceAgreementKey: KeyAgreementKey, KeyRepresentable {
        let privateKey = P256.KeyAgreement.PrivateKey()

        var publicKeyMaterial: PublicKeyMaterial? { get throws { try privateKey.publicKeyMaterial } }

        func supports(_ algorithm: KeyAgreementAlgorithm) -> Bool {
            algorithm == .ecdh
        }

        func sharedSecret(with publicKey: PublicKeyMaterial, using algorithm: KeyAgreementAlgorithm) throws -> Data {
            try privateKey.sharedSecret(with: publicKey, using: algorithm)
        }
    }

    // MARK: - Crypto Agility and Keys

    func testCryptoAgilityOverview() throws {
        let payload = Data("Hello".utf8)
        let device = SigningDevice()
        let deviceKey = DeviceSigningKey(
            device: device,
            keyLabel: "token-signing",
            publicKeyMaterial: try device.privateKey.publicKey.jwk.publicKeyMaterial
        )

        let keys: [KeyRepresentable] = [P256.Signing.PrivateKey(), P256.Signing.PrivateKey().jwk, deviceKey]

        for key in keys {
            let header = DefaultJWSHeaderImpl(algorithm: .ES256)

            // The same call signs with a key in memory, with a Secure Enclave key or with your own key.
            let jws = try JWS(payload: payload, protectedHeader: header, key: key)

            XCTAssertTrue(try jws.verify(key: JWK(publicKeyMaterial: key.jwk.publicKeyMaterial)))
        }

        XCTAssertEqual(device.signatures, 1)
    }

    #if canImport(Security)
    func testCryptoAgilityKeyThatCantBeExported() throws {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrIsExtractable as String: false
        ]
        var error: Unmanaged<CFError>?
        guard let privateKey = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw error!.takeRetainedValue() as Error
        }
        let publicKey = SecKeyCopyPublicKey(privateKey)!

        let jws = try JWS(
            payload: Data("Hello".utf8),
            protectedHeader: DefaultJWSHeaderImpl(algorithm: .ES256),
            key: privateKey
        )
        let isValid = try jws.verify(key: publicKey)

        let jwe = try JWE(
            payload: Data("Secret".utf8),
            keyManagementAlg: .ecdhES,
            encryptionAlgorithm: .a256GCM,
            recipientKey: publicKey
        )
        let decrypted = try JWE.decrypt(compactString: jwe.compactSerialization, recipientKey: privateKey)

        XCTAssertTrue(isValid)
        XCTAssertEqual(decrypted, Data("Secret".utf8))

        if SecKeyCopyExternalRepresentation(privateKey, nil) == nil {
            let publicJWK = try privateKey.jwk // x and y, no d

            XCTAssertNotNil(publicJWK.x)
            XCTAssertNotNil(publicJWK.y)
            XCTAssertNil(publicJWK.d)
        }
    }
    #endif

    #if canImport(CryptoKit) && (os(iOS) || os(macOS) || os(watchOS) || os(visionOS))
    func testCryptoAgilitySecureEnclaveKey() async throws {
        guard SecureEnclave.isAvailable else { throw XCTSkip("The Secure Enclave is not available here") }

        let signingKey = try SecureEnclave.P256.Signing.PrivateKey()
        let jwt = try JWT.signed(
            claims: { IssuerClaim(value: "issuer") },
            protectedHeader: DefaultJWSHeaderImpl(algorithm: .ES256),
            key: signingKey
        )
        let verified = try await JWT.verify(jwtString: jwt.jwtString, signerKey: signingKey.publicKey)

        XCTAssertEqual(verified.jwtString, jwt.jwtString)
    }
    #endif

    // MARK: - Writing Your Own Key

    func testWritingYourOwnKeySigningKey() throws {
        let device = SigningDevice()
        let publicKeyMaterial = try device.privateKey.publicKey.jwk.publicKeyMaterial

        let key = DeviceSigningKey(device: device, keyLabel: "token-signing", publicKeyMaterial: publicKeyMaterial)

        let jws = try JWS(
            payload: Data("Hello".utf8),
            protectedHeader: DefaultJWSHeaderImpl(algorithm: .ES256),
            key: key
        )

        XCTAssertEqual(device.signatures, 1)
        XCTAssertTrue(try jws.verify(key: device.privateKey.publicKey))
        XCTAssertNil(try key.jwk.d)
    }

    func testWritingYourOwnKeyRefusedAlgorithm() throws {
        let device = SigningDevice()
        let key = DeviceSigningKey(
            device: device,
            keyLabel: "token-signing",
            publicKeyMaterial: try device.privateKey.publicKey.jwk.publicKeyMaterial
        )

        XCTAssertThrowsError(try JWS(
            payload: Data("Hello".utf8),
            protectedHeader: DefaultJWSHeaderImpl(algorithm: .ES384),
            key: key
        )) { error in
            guard case .notValidPrivateKey? = error as? JSONWebAlgorithms.CryptoError else {
                return XCTFail("Unexpected error \(error)")
            }
        }
        XCTAssertEqual(device.signatures, 0)
    }

    func testWritingYourOwnKeyWrappingKey() throws {
        let device = WrappingDevice()

        let wrappingKey = DeviceWrappingKey(device: device, keyLabel: "token-wrapping")

        let jwe = try JWE(
            payload: Data("Secret".utf8),
            keyManagementAlg: .a256KW,
            encryptionAlgorithm: .a256GCM,
            recipientKey: wrappingKey
        )
        let decrypted = try JWE.decrypt(compactString: jwe.compactSerialization, recipientKey: wrappingKey)

        XCTAssertEqual(decrypted, Data("Secret".utf8))
        XCTAssertEqual(device.operations, 2)
    }

    func testWritingYourOwnKeyTestingASigningKey() throws {
        let device = SigningDevice()
        let key = DeviceSigningKey(
            device: device,
            keyLabel: "token-signing",
            publicKeyMaterial: try device.privateKey.publicKey.jwk.publicKeyMaterial
        )

        let publicJWK = try JWK(publicKeyMaterial: key.publicKeyMaterial)

        for algorithm in [SigningAlgorithm.ES256] {
            let jws = try JWS(payload: Data("Test".utf8), protectedHeader: DefaultJWSHeaderImpl(algorithm: algorithm), key: key)
            let isValid = try JWS(jwsString: jws.compactSerialization).verify(key: publicJWK)
            // isValid must be true
            XCTAssertTrue(isValid)
        }
    }

    func testWritingYourOwnKeyTestingAWrappingKey() throws {
        let testKey = SymmetricKey(size: .bits256)
        let testKeyMaterial = testKey.withUnsafeBytes { Data($0) }
        let wrappingKey = DeviceWrappingKey(device: WrappingDevice(key: testKey), keyLabel: "token-wrapping")

        let softwareKey = JWK(keyType: .octetSequence, key: testKeyMaterial)

        let wrappedByDevice = try JWE(
            payload: Data("Test".utf8),
            keyManagementAlg: .a256KW,
            encryptionAlgorithm: .a256GCM,
            recipientKey: wrappingKey
        )
        let decryptedInSoftware = try JWE.decrypt(compactString: wrappedByDevice.compactSerialization, recipientKey: softwareKey)

        let wrappedInSoftware = try JWE(
            payload: Data("Test".utf8),
            keyManagementAlg: .a256KW,
            encryptionAlgorithm: .a256GCM,
            recipientKey: softwareKey
        )
        let decryptedByDevice = try JWE.decrypt(compactString: wrappedInSoftware.compactSerialization, recipientKey: wrappingKey)

        XCTAssertEqual(decryptedInSoftware, Data("Test".utf8))
        XCTAssertEqual(decryptedByDevice, Data("Test".utf8))
    }

    func testWritingYourOwnKeyTestingAKeyAgreementKey() throws {
        let agreementKey = DeviceAgreementKey()

        let peer = P256.KeyAgreement.PrivateKey()

        let fromYourKey = try agreementKey.sharedSecret(with: peer.publicKeyMaterial!, using: .ecdh)
        let fromPeer = try peer.sharedSecretFromKeyAgreement(
            publicKeyShare: JWK(publicKeyMaterial: agreementKey.publicKeyMaterial)
        )
        // fromYourKey must equal fromPeer
        XCTAssertEqual(fromYourKey, fromPeer)
    }
}
#endif
