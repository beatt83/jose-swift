/*
 * Copyright 2024 Gonçalo Frade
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

import Crypto
#if canImport(CryptoKit)
import CryptoKit
#endif
import Foundation
import JSONWebKey

/// Hybrid Public Key Encryption (HPKE, RFC 9180) with the cipher suites of the JOSE HPKE algorithms and
/// JWK keys.
///
/// This is the single-shot encryption both JOSE modes are built on. Integrated Encryption seals the
/// payload and Key Encryption seals the content encryption key. What goes in `info` and in the additional
/// authenticated data for each mode is decided by the caller.
///
/// The recipient key is an `EC` JWK on P-256, P-384 or P-521, or an `OKP` JWK on X25519, as the algorithm
/// requires. A key that names another algorithm in `alg` is refused.
///
/// On Apple platforms HPKE needs iOS 17, macOS 14, watchOS 10, tvOS 17 or visionOS 1. On older systems
/// `seal` and `open` throw ``CryptoError/algorithmNotAvailableOnThisOSVersion(alg:)``. On Linux, Android
/// and Windows it is always available.
///
/// For more information, see [Use of HPKE with JWE](https://datatracker.ietf.org/doc/draft-ietf-jose-hpke-encrypt/).
public struct HPKEEncryption: Sendable {

    /// The result of sealing a message.
    public struct SealedMessage: Sendable, Equatable {
        /// The HPKE encapsulated secret the recipient needs to open the message.
        public let encapsulatedKey: Data

        /// The encrypted message with its authentication tag.
        public let ciphertext: Data
    }

    /// The HPKE algorithm, which selects the KEM, the KDF and the AEAD.
    public let algorithm: KeyManagementAlgorithm

    private let suite: HPKESuite

    /// Creates an HPKE encryption for an algorithm.
    ///
    /// - Parameter algorithm: One of the HPKE key management algorithms.
    /// - Throws: ``CryptoError/algorithmNotSupported(alg:)`` if the algorithm is not an HPKE algorithm.
    public init(algorithm: KeyManagementAlgorithm) throws {
        guard let suite = HPKESuite(algorithm: algorithm) else {
            throw CryptoError.algorithmNotSupported(alg: algorithm.rawValue)
        }
        self.algorithm = algorithm
        self.suite = suite
    }

    /// The smallest pre-shared key accepted, in bytes. RFC 9180 requires at least 32 bytes of entropy.
    public static let minimumPresharedKeySize = 32

    /// Encrypts a message to a recipient, in the base mode of HPKE or, when a pre-shared key is given,
    /// in its pre-shared key mode.
    ///
    /// - Parameters:
    ///   - plaintext: The message to encrypt.
    ///   - recipientKey: The recipient's key. Only its public part is used. A CryptoKit public key of the
    ///     algorithm's curve is used as it is.
    ///   - info: Data bound to the key derivation. The recipient must supply the same value.
    ///   - additionalAuthenticatedData: Data that is authenticated but not encrypted. The recipient must
    ///     supply the same value.
    ///   - presharedKey: A key both sides hold, at least 32 bytes. It selects the pre-shared key mode
    ///     and must come with its identifier.
    ///   - presharedKeyID: The identifier of the pre-shared key.
    /// - Returns: The encapsulated secret and the ciphertext.
    /// - Throws: ``CryptoError/notValidPublicKey`` if the key type or curve does not fit the algorithm,
    ///   ``CryptoError/keyAlgorithmMismatch(expected:found:)`` if the key names another algorithm,
    ///   ``CryptoError/invalidPresharedKey`` if the pre-shared key and its identifier are not both
    ///   given or the key is too short, and
    ///   ``CryptoError/algorithmNotAvailableOnThisOSVersion(alg:)`` on systems without HPKE.
    public func seal(
        _ plaintext: Data,
        to recipientKey: some KeyRepresentable,
        info: Data = Data(),
        additionalAuthenticatedData: Data = Data(),
        presharedKey: Data? = nil,
        presharedKeyID: Data? = nil
    ) throws -> SealedMessage {
        let recipientJWK = try suite.kem.isPublicKey(recipientKey) ? nil : recipientKey.jwk
        if let recipientJWK {
            guard suite.kem.matches(recipientJWK) else { throw CryptoError.notValidPublicKey }
            try checkAlgorithm(of: recipientJWK)
        }
        let psk = try Self.presharedKey(presharedKey, id: presharedKeyID)

        guard #available(iOS 17.0, macOS 14.0, watchOS 10.0, tvOS 17.0, macCatalyst 17.0, visionOS 1.0, *) else {
            throw CryptoError.algorithmNotAvailableOnThisOSVersion(alg: algorithm.rawValue)
        }

        let ciphersuite = suite.ciphersuite
        func seal<K: HPKEDiffieHellmanPublicKey>(_ type: K.Type) throws -> SealedMessage {
            let key = try Self.cryptoKitKey(recipientKey, jwk: recipientJWK, as: type, invalid: .notValidPublicKey)
            var sender: HPKE.Sender
            if let psk {
                sender = try HPKE.Sender(
                    recipientKey: key,
                    ciphersuite: ciphersuite,
                    info: info,
                    presharedKey: psk.key,
                    presharedKeyIdentifier: psk.id
                )
            } else {
                sender = try HPKE.Sender(recipientKey: key, ciphersuite: ciphersuite, info: info)
            }
            let ciphertext = try sender.seal(plaintext, authenticating: additionalAuthenticatedData)
            return SealedMessage(encapsulatedKey: sender.encapsulatedKey, ciphertext: ciphertext)
        }

        switch suite.kem {
        case .p256: return try seal(P256.KeyAgreement.PublicKey.self)
        case .p384: return try seal(P384.KeyAgreement.PublicKey.self)
        case .p521: return try seal(P521.KeyAgreement.PublicKey.self)
        case .x25519: return try seal(Curve25519.KeyAgreement.PublicKey.self)
        }
    }

    /// Decrypts a message sealed for a recipient, in the base mode of HPKE or, when a pre-shared key is
    /// given, in its pre-shared key mode.
    ///
    /// - Parameters:
    ///   - ciphertext: The encrypted message with its authentication tag.
    ///   - encapsulatedKey: The HPKE encapsulated secret produced by the sender.
    ///   - recipientKey: The recipient's private key. A CryptoKit private key of the algorithm's curve, or a
    ///     Secure Enclave P-256 key for a P-256 algorithm, is used as it is.
    ///   - info: The data the sender bound to the key derivation.
    ///   - additionalAuthenticatedData: The data the sender authenticated with the message.
    ///   - presharedKey: A key both sides hold, at least 32 bytes. It selects the pre-shared key mode
    ///     and must come with its identifier.
    ///   - presharedKeyID: The identifier of the pre-shared key.
    /// - Returns: The decrypted message.
    /// - Throws: ``CryptoError/notValidPrivateKey`` if the key type or curve does not fit the algorithm,
    ///   ``CryptoError/keyAlgorithmMismatch(expected:found:)`` if the key names another algorithm,
    ///   ``CryptoError/invalidPresharedKey`` if the pre-shared key and its identifier are not both
    ///   given or the key is too short,
    ///   ``CryptoError/algorithmNotAvailableOnThisOSVersion(alg:)`` on systems without HPKE, and an
    ///   error if the message, the encapsulated secret, `info` or the authenticated data do not match.
    public func open(
        _ ciphertext: Data,
        encapsulatedKey: Data,
        using recipientKey: some KeyRepresentable,
        info: Data = Data(),
        additionalAuthenticatedData: Data = Data(),
        presharedKey: Data? = nil,
        presharedKeyID: Data? = nil
    ) throws -> Data {
        let recipientJWK = try suite.kem.isPrivateKey(recipientKey) ? nil : recipientKey.jwk
        if let recipientJWK {
            guard suite.kem.matches(recipientJWK) else { throw CryptoError.notValidPrivateKey }
            try checkAlgorithm(of: recipientJWK)
        }
        let psk = try Self.presharedKey(presharedKey, id: presharedKeyID)

        guard #available(iOS 17.0, macOS 14.0, watchOS 10.0, tvOS 17.0, macCatalyst 17.0, visionOS 1.0, *) else {
            throw CryptoError.algorithmNotAvailableOnThisOSVersion(alg: algorithm.rawValue)
        }

        let ciphersuite = suite.ciphersuite
        func open<K: HPKEDiffieHellmanPrivateKey>(_ type: K.Type) throws -> Data {
            let key = try Self.cryptoKitKey(recipientKey, jwk: recipientJWK, as: type, invalid: .notValidPrivateKey)
            var recipient: HPKE.Recipient
            if let psk {
                recipient = try HPKE.Recipient(
                    privateKey: key,
                    ciphersuite: ciphersuite,
                    info: info,
                    encapsulatedKey: encapsulatedKey,
                    presharedKey: psk.key,
                    presharedKeyIdentifier: psk.id
                )
            } else {
                recipient = try HPKE.Recipient(
                    privateKey: key,
                    ciphersuite: ciphersuite,
                    info: info,
                    encapsulatedKey: encapsulatedKey
                )
            }
            return try recipient.open(ciphertext, authenticating: additionalAuthenticatedData)
        }

        #if canImport(CryptoKit) && (os(iOS) || os(macOS) || os(watchOS) || os(visionOS))
        if suite.kem.isSecureEnclaveKey(recipientKey) {
            return try open(SecureEnclave.P256.KeyAgreement.PrivateKey.self)
        }
        #endif
        switch suite.kem {
        case .p256: return try open(P256.KeyAgreement.PrivateKey.self)
        case .p384: return try open(P384.KeyAgreement.PrivateKey.self)
        case .p521: return try open(P521.KeyAgreement.PrivateKey.self)
        case .x25519: return try open(Curve25519.KeyAgreement.PrivateKey.self)
        }
    }

    private static func presharedKey(_ key: Data?, id: Data?) throws -> (key: SymmetricKey, id: Data)? {
        if key == nil && id == nil { return nil }
        guard let key, let id, key.count >= minimumPresharedKeySize, !id.isEmpty else {
            throw CryptoError.invalidPresharedKey
        }
        return (SymmetricKey(data: key), id)
    }

    private static func cryptoKitKey<Key>(
        _ key: some KeyRepresentable,
        jwk: JWK?,
        as type: Key.Type,
        invalid: CryptoError
    ) throws -> Key {
        if let key = key as? Key { return key }
        guard let jwk else { throw invalid }
        return try jwk.cryptoKitRepresentation(type: type)
    }

    private func checkAlgorithm(of key: JWK) throws {
        guard let keyAlgorithm = key.algorithm else { return }
        guard keyAlgorithm == algorithm.rawValue else {
            throw CryptoError.keyAlgorithmMismatch(expected: algorithm.rawValue, found: keyAlgorithm)
        }
    }
}
