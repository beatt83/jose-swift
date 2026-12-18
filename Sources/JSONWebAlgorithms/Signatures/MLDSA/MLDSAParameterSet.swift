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
import CryptoKeys
import Foundation
import JSONWebKey

enum MLDSAParameterSet {
    case mldsa65
    case mldsa87

    static let seedSize = 32

    var algorithm: SigningAlgorithm {
        switch self {
        case .mldsa65: return .MLDSA65
        case .mldsa87: return .MLDSA87
        }
    }

    var signatureAlgorithm: SignatureAlgorithm {
        switch self {
        case .mldsa65: return .mlDSA65
        case .mldsa87: return .mlDSA87
        }
    }

    var signatureSize: Int {
        switch self {
        case .mldsa65: return 3309
        case .mldsa87: return 4627
        }
    }

    var publicKeySize: Int {
        switch self {
        case .mldsa65: return 1952
        case .mldsa87: return 2592
        }
    }

    func sign(data: Data, key: some KeyRepresentable) throws -> Data {
        if let signingKey = key as? any SigningKey {
            let signature = try signingKey.signIfSupported(data, using: signatureAlgorithm)
            return try RoleKeyOutput.checkedLength(signature, expected: signatureSize, algorithm: algorithm.rawValue)
        }
        return try sign(data: data, jwk: key.jwk)
    }

    func verify(data: Data, signature: Data, key: (any KeyRepresentable)?) throws -> Bool {
        if let verificationKey = key as? any VerificationKey {
            return try verificationKey.verifyIfSupported(signature, for: data, using: signatureAlgorithm)
        }
        return try verify(data: data, signature: signature, jwk: key?.jwk)
    }

    private func sign(data: Data, jwk key: JWK) throws -> Data {
        guard key.keyType == .algorithmKeyPair else { throw CryptoError.notValidPrivateKey }
        try checkAlgorithm(of: key)
        guard let seed = key.priv, seed.count == Self.seedSize else {
            throw CryptoError.notValidPrivateKey
        }
        if let pub = key.pub, pub.count != publicKeySize {
            throw CryptoError.notValidPublicKey
        }

        guard #available(iOS 26.0, macOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *) else {
            throw CryptoError.algorithmNotAvailableOnThisOSVersion(alg: algorithm.rawValue)
        }

        switch self {
        case .mldsa65:
            if let cached = key.nativeKeys.get(MLDSA65.PrivateKey.self) {
                return try cached.signature(for: data)
            }
            let privateKey = try expand(seed: seed, publicKey: key.pub) { pub in
                try MLDSA65.PublicKey(rawRepresentation: pub)
            } privateKey: { seed, publicKey in
                try MLDSA65.PrivateKey(seedRepresentation: seed, publicKey: publicKey)
            }
            return try privateKey.signature(for: data)
        case .mldsa87:
            if let cached = key.nativeKeys.get(MLDSA87.PrivateKey.self) {
                return try cached.signature(for: data)
            }
            let privateKey = try expand(seed: seed, publicKey: key.pub) { pub in
                try MLDSA87.PublicKey(rawRepresentation: pub)
            } privateKey: { seed, publicKey in
                try MLDSA87.PrivateKey(seedRepresentation: seed, publicKey: publicKey)
            }
            return try privateKey.signature(for: data)
        }
    }

    private func verify(data: Data, signature: Data, jwk key: JWK?) throws -> Bool {
        guard let key, key.keyType == .algorithmKeyPair else { throw CryptoError.notValidPublicKey }
        try checkAlgorithm(of: key)
        guard let pub = key.pub, pub.count == publicKeySize else {
            throw CryptoError.notValidPublicKey
        }

        guard #available(iOS 26.0, macOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *) else {
            throw CryptoError.algorithmNotAvailableOnThisOSVersion(alg: algorithm.rawValue)
        }

        switch self {
        case .mldsa65:
            return try MLDSA65.PublicKey(rawRepresentation: pub).isValidSignature(signature, for: data)
        case .mldsa87:
            return try MLDSA87.PublicKey(rawRepresentation: pub).isValidSignature(signature, for: data)
        }
    }

    private func checkAlgorithm(of key: JWK) throws {
        guard key.algorithm == algorithm.rawValue else {
            throw CryptoError.keyAlgorithmMismatch(expected: algorithm.rawValue, found: key.algorithm)
        }
    }

    private func expand<PublicKey, PrivateKey>(
        seed: Data,
        publicKey pub: Data?,
        publicKey makePublicKey: (Data) throws -> PublicKey,
        privateKey makePrivateKey: (Data, PublicKey?) throws -> PrivateKey
    ) throws -> PrivateKey {
        guard let pub else {
            return try makePrivateKey(seed, nil)
        }
        do {
            return try makePrivateKey(seed, makePublicKey(pub))
        } catch {
            throw CryptoError.notValidPublicKey
        }
    }
}
