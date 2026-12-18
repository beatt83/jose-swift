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

struct HPKESuite: Sendable {
    enum KEM: Sendable {
        case p256
        case p384
        case p521
        case x25519

        func matches(_ key: JWK) -> Bool {
            switch self {
            case .p256: return key.keyType == .ellipticCurve && key.curve == .p256
            case .p384: return key.keyType == .ellipticCurve && key.curve == .p384
            case .p521: return key.keyType == .ellipticCurve && key.curve == .p521
            case .x25519: return key.keyType == .octetKeyPair && key.curve == .x25519
            }
        }

        func isPublicKey(_ key: some KeyRepresentable) -> Bool {
            switch self {
            case .p256: return key is P256.KeyAgreement.PublicKey
            case .p384: return key is P384.KeyAgreement.PublicKey
            case .p521: return key is P521.KeyAgreement.PublicKey
            case .x25519: return key is Curve25519.KeyAgreement.PublicKey
            }
        }

        func isSecureEnclaveKey(_ key: some KeyRepresentable) -> Bool {
            #if canImport(CryptoKit) && (os(iOS) || os(macOS) || os(watchOS) || os(visionOS))
            return key is SecureEnclave.P256.KeyAgreement.PrivateKey
            #else
            return false
            #endif
        }

        func isPrivateKey(_ key: some KeyRepresentable) -> Bool {
            switch self {
            case .p256: return key is P256.KeyAgreement.PrivateKey || isSecureEnclaveKey(key)
            case .p384: return key is P384.KeyAgreement.PrivateKey
            case .p521: return key is P521.KeyAgreement.PrivateKey
            case .x25519: return key is Curve25519.KeyAgreement.PrivateKey
            }
        }
    }

    enum KDF: Sendable {
        case hkdfSHA256
        case hkdfSHA384
        case hkdfSHA512
    }

    enum AEAD: Sendable {
        case aes128GCM
        case aes256GCM
        case chaCha20Poly1305
    }

    let kem: KEM
    let kdf: KDF
    let aead: AEAD

    init?(algorithm: KeyManagementAlgorithm) {
        switch algorithm {
        case .hpke0, .hpke0KE:
            self.init(kem: .p256, kdf: .hkdfSHA256, aead: .aes128GCM)
        case .hpke1, .hpke1KE:
            self.init(kem: .p384, kdf: .hkdfSHA384, aead: .aes256GCM)
        case .hpke2, .hpke2KE:
            self.init(kem: .p521, kdf: .hkdfSHA512, aead: .aes256GCM)
        case .hpke3, .hpke3KE:
            self.init(kem: .x25519, kdf: .hkdfSHA256, aead: .aes128GCM)
        case .hpke4:
            self.init(kem: .x25519, kdf: .hkdfSHA256, aead: .chaCha20Poly1305)
        case .hpke7, .hpke7KE:
            self.init(kem: .p256, kdf: .hkdfSHA256, aead: .aes256GCM)
        default:
            return nil
        }
    }

    private init(kem: KEM, kdf: KDF, aead: AEAD) {
        self.kem = kem
        self.kdf = kdf
        self.aead = aead
    }

    @available(iOS 17.0, macOS 14.0, watchOS 10.0, tvOS 17.0, macCatalyst 17.0, visionOS 1.0, *)
    var ciphersuite: HPKE.Ciphersuite {
        let kem: HPKE.KEM
        switch self.kem {
        case .p256: kem = .P256_HKDF_SHA256
        case .p384: kem = .P384_HKDF_SHA384
        case .p521: kem = .P521_HKDF_SHA512
        case .x25519: kem = .Curve25519_HKDF_SHA256
        }
        let kdf: HPKE.KDF
        switch self.kdf {
        case .hkdfSHA256: kdf = .HKDF_SHA256
        case .hkdfSHA384: kdf = .HKDF_SHA384
        case .hkdfSHA512: kdf = .HKDF_SHA512
        }
        let aead: HPKE.AEAD
        switch self.aead {
        case .aes128GCM: aead = .AES_GCM_128
        case .aes256GCM: aead = .AES_GCM_256
        case .chaCha20Poly1305: aead = .chaChaPoly
        }
        return HPKE.Ciphersuite(kem: kem, kdf: kdf, aead: aead)
    }
}
