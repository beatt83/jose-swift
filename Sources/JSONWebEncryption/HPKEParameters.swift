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

import Foundation

/// Inputs for the HPKE algorithms of JWE that do not travel in the JWE and that both sides must
/// already share.
///
/// Neither is needed for ordinary use. Pass the same values when encrypting and when decrypting.
///
/// For more information, see
/// [Use of HPKE with JWE](https://datatracker.ietf.org/doc/draft-ietf-jose-hpke-encrypt/).
public struct HPKEParameters: Sendable, Equatable {
    /// A key both sides hold, at least 32 bytes. With it HPKE runs in its pre-shared key mode, which
    /// shows the recipient that the sender holds this key.
    ///
    /// The JWE names the key in the `psk_id` header parameter, set with
    /// `JWERegisteredFieldsHeader.presharedKeyID`. A pre-shared key without `psk_id`, or `psk_id`
    /// without a pre-shared key, is refused.
    public var presharedKey: Data?

    /// Application data bound to the key derivation of HPKE. It defaults to empty.
    ///
    /// With Integrated Encryption this is the HPKE `info`. With Key Encryption it is the
    /// `recipient_extra_info` at the end of the `Recipient_structure` used as the HPKE `info`.
    public var info: Data

    /// Creates the HPKE inputs.
    ///
    /// - Parameters:
    ///   - presharedKey: A key both sides hold, at least 32 bytes.
    ///   - info: Application data bound to the key derivation.
    public init(presharedKey: Data? = nil, info: Data = Data()) {
        self.presharedKey = presharedKey
        self.info = info
    }
}
