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
import JSONWebKey

extension MACKey {
    package func authenticationCodeIfSupported(for message: Data, using algorithm: MACAlgorithm) throws -> Data {
        guard supports(algorithm) else {
            throw CryptoError.notValidPrivateKey
        }
        return try authenticationCode(for: message, using: algorithm)
    }

    package func isValidAuthenticationCodeIfSupported(
        _ code: Data,
        for message: Data,
        using algorithm: MACAlgorithm
    ) throws -> Bool {
        guard supports(algorithm) else {
            throw CryptoError.notValidPublicKey
        }
        return try isValidAuthenticationCode(code, for: message, using: algorithm)
    }
}
