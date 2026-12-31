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

// A secret key written against `CryptoKeys` alone, in a device that does not expose its length. Its "cryptography"
// is a stand-in: it only shows that the secret-key roles can be adopted and called through the contracts.
final class ContractOnlySecretKey: MACKey, KeyWrappingKey {
    let parameter: KeyParameter? = nil
    private(set) var calls: [String] = []
    private let secret = Data([0x5C, 0x36, 0x81])

    func supports(_ algorithm: MACAlgorithm) -> Bool {
        algorithm == .hmacSHA256
    }

    func authenticationCode(for message: Data, using algorithm: MACAlgorithm) throws -> Data {
        calls.append("mac \(algorithm.name)")
        return mixed(message)
    }

    func isValidAuthenticationCode(_ code: Data, for message: Data, using algorithm: MACAlgorithm) throws -> Bool {
        calls.append("check \(algorithm.name)")
        return code == mixed(message)
    }

    func supports(_ algorithm: KeyWrappingAlgorithm) -> Bool {
        algorithm == .aes256GCM
    }

    func wrapKey(_ key: Data, using algorithm: KeyWrappingAlgorithm, nonce: Data?) throws -> WrappedKey {
        calls.append("wrap \(algorithm.name)")
        return WrappedKey(encryptedKey: mixed(key), nonce: nonce ?? Data(repeating: 0, count: 12), tag: Data([1]))
    }

    func unwrapKey(_ wrappedKey: WrappedKey, using algorithm: KeyWrappingAlgorithm) throws -> Data {
        calls.append("unwrap \(algorithm.name)")
        return mixed(wrappedKey.encryptedKey)
    }

    private func mixed(_ data: Data) -> Data {
        Data(data.enumerated().map { $0.element ^ secret[$0.offset % secret.count] })
    }
}
