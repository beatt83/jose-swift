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

import Crypto
import CryptoKeys
import Foundation
import JSONWebAlgorithms

/// An HMAC-SHA256 key held in memory, as a device would hold it: it computes and checks codes, and never gives its
/// bytes. It counts its calls.
final class HeldHMACKey: MACKey, KeyRepresentable {
    let secret = SymmetricKey(size: .bits256)
    let parameter: KeyParameter? = .symmetric(keyLength: 32)
    private(set) var macCalls = 0
    private(set) var checkCalls = 0

    func supports(_ algorithm: MACAlgorithm) -> Bool {
        algorithm == .hmacSHA256
    }

    func authenticationCode(for message: Data, using algorithm: MACAlgorithm) throws -> Data {
        macCalls += 1
        return Data(HMAC<SHA256>.authenticationCode(for: message, using: secret))
    }

    func isValidAuthenticationCode(_ code: Data, for message: Data, using algorithm: MACAlgorithm) throws -> Bool {
        checkCalls += 1
        return HMAC<SHA256>.isValidAuthenticationCode(code, authenticating: message, using: secret)
    }
}
