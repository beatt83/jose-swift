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

import CryptoKeys
import Foundation
import JSONWebKey

/// Verifies ML-DSA-87 signatures, [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html).
///
/// The key has to be an AKP key with `alg` set to `ML-DSA-87` and the public key in `pub`.
public struct MLDSA87Verifier: Verifier {

    public var algorithm: String { SigningAlgorithm.MLDSA87.rawValue }

    public func verify(data: Data, signature: Data, key: (any KeyRepresentable)?) throws -> Bool {
        try MLDSAParameterSet.mldsa87.verify(data: data, signature: signature, key: key)
    }
}
