/*
 * Copyright 2026 Gonçalo Frade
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

import CryptoKeys
import Foundation

/// A key written against `CryptoKeys` alone, with no JOSE import. Its "cryptography" is a stand-in: it only shows
/// that every role can be adopted and called through the contracts.
final class ContractOnlyKey: SigningKey, VerificationKey, KeyAgreementKey, KeyDecryptionKey, KeyEncryptionKey {
    private(set) var calls: [String] = []
    let secret = Data([0x2A, 0x17, 0x99])

    var publicKeyMaterial: PublicKeyMaterial? {
        .octetKeyPair(curve: .x25519, x: Data(repeating: 1, count: 32))
    }

    func supports(_ algorithm: SignatureAlgorithm) -> Bool {
        algorithm == .ecdsaSHA256
    }

    func sign(_ message: Data, using algorithm: SignatureAlgorithm) throws -> Data {
        calls.append("sign \(algorithm.name)")
        return mixed(message)
    }

    func verify(_ signature: Data, for message: Data, using algorithm: SignatureAlgorithm) throws -> Bool {
        calls.append("verify \(algorithm.name)")
        return signature == mixed(message)
    }

    func supports(_ algorithm: KeyAgreementAlgorithm) -> Bool {
        algorithm == .ecdh
    }

    func sharedSecret(with publicKey: PublicKeyMaterial, using algorithm: KeyAgreementAlgorithm) throws -> Data {
        calls.append("sharedSecret \(algorithm.name)")
        guard case let .octetKeyPair(_, x) = publicKey else { return Data() }
        return mixed(x)
    }

    func supports(_ algorithm: KeyEncryptionAlgorithm) -> Bool {
        algorithm == .rsaOAEPSHA256
    }

    func unwrapKey(_ wrappedKey: WrappedKey, using algorithm: KeyEncryptionAlgorithm) throws -> Data {
        calls.append("unwrap \(algorithm.name)")
        return mixed(wrappedKey.encryptedKey)
    }

    func wrapKey(_ key: Data, using algorithm: KeyEncryptionAlgorithm, nonce: Data?) throws -> WrappedKey {
        calls.append("wrap \(algorithm.name)")
        return WrappedKey(encryptedKey: mixed(key), nonce: nonce ?? Data(repeating: 0, count: 12), tag: Data([1]))
    }

    private func mixed(_ data: Data) -> Data {
        Data(data.enumerated().map { $0.element ^ secret[$0.offset % secret.count] })
    }
}
