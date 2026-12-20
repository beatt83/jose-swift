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

extension KeyRepresentable {
    package func sharedKeyAgreement() throws -> SharedKeyAgreement {
        if !(self is JWK), let agreementKey = roleKey as? any KeyAgreementKey {
            guard agreementKey.supports(.ecdh) else {
                throw CryptoError.notValidPrivateKey
            }
            return agreementKey.roleKeyAgreement
        }
        guard let keyAgreement = try jwk.keyAgreement else {
            throw CryptoError.notValidPrivateKey
        }
        return keyAgreement
    }
}
