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

#if canImport(Security)
import CryptoKeys
import Foundation
import Security

/// A `SecKey` is a private key: a key in the Secure Enclave, on a smart card or YubiKey, or created as not extractable
/// can be used as any other key.
extension SecKey: PrivateKey {
    /// The key's curve or modulus length, read from its attributes.
    public var parameter: KeyParameter? {
        SecKeyRoles.parameter(of: self)
    }

    /// The public part of the key, read from `SecKeyCopyPublicKey`.
    public var publicKey: PublicKeyMaterial {
        get throws {
            guard let material = try SecKeyExtended(secKey: SecKeyCopyPublicKey(self) ?? self).jwk().publicKeyMaterial else {
                throw CryptoError.notValidPublicKey
            }
            return material
        }
    }
}
#endif
