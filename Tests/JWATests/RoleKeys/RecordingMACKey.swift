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
import JSONWebAlgorithms
import JSONWebKey

/// A secret key that computes and checks MACs through the role protocol, in software underneath, and records every
/// call.
final class RecordingMACKey: MACKey, KeyRepresentable {
    let secretJWK: JWK
    let macAlgorithm: MACAlgorithm
    let softwareAlgorithm: SigningAlgorithm
    let truncatesOutput: Bool
    private(set) var macCalls = 0
    private(set) var checkCalls = 0

    init(secretJWK: JWK, macAlgorithm: MACAlgorithm, softwareAlgorithm: SigningAlgorithm, truncatesOutput: Bool = false) {
        self.secretJWK = secretJWK
        self.macAlgorithm = macAlgorithm
        self.softwareAlgorithm = softwareAlgorithm
        self.truncatesOutput = truncatesOutput
    }

    var parameter: KeyParameter? {
        secretJWK.key.map { .symmetric(keyLength: $0.count) }
    }

    func supports(_ algorithm: MACAlgorithm) -> Bool {
        algorithm == macAlgorithm
    }

    func authenticationCode(for message: Data, using algorithm: MACAlgorithm) throws -> Data {
        macCalls += 1
        let code = try softwareAlgorithm.cryptoSigner!.sign(data: message, key: secretJWK)
        return truncatesOutput ? code.dropLast() : code
    }

    func isValidAuthenticationCode(_ code: Data, for message: Data, using algorithm: MACAlgorithm) throws -> Bool {
        checkCalls += 1
        return try softwareAlgorithm.cryptoVerifier!.verify(data: message, signature: code, key: secretJWK)
    }
}
