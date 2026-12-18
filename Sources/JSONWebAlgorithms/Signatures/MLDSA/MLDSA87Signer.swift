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

/// Signs with ML-DSA-87, [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html).
///
/// The key has to be an AKP key with `alg` set to `ML-DSA-87` and the 32 byte seed in `priv`.
/// ML-DSA signatures are randomised, signing the same data twice gives two different signatures.
public struct MLDSA87Signer: Signer {

    public var algorithm: String { SigningAlgorithm.MLDSA87.rawValue }

    public func sign(data: Data, key: some KeyRepresentable) throws -> Data {
        try MLDSAParameterSet.mldsa87.sign(data: data, key: key)
    }
}
