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

/// An ML-DSA-87 public key is a public key that holds only data: the library verifies with it in software.
@available(iOS 26.0, macOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *)
extension MLDSA87.PublicKey: CryptoKeys.PublicKey {
    /// The key's algorithm, ML-DSA-87.
    public var parameter: KeyParameter? { .algorithmKey(.mlDSA87) }

    /// The key's encoding.
    public var material: PublicKeyMaterial {
        .algorithmKey(algorithm: .mlDSA87, publicKey: rawRepresentation)
    }
}
