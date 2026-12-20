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

/// The public key of a ``HeldP256Key``: it verifies through the role protocol and counts how often it does.
final class HeldP256PublicKey: VerificationKey, KeyRepresentable {
    private let publicKey: P256.Signing.PublicKey
    private(set) var verifyCalls = 0

    init(publicKey: P256.Signing.PublicKey) {
        self.publicKey = publicKey
    }

    let parameter: KeyParameter? = .ellipticCurve(.p256)

    var material: PublicKeyMaterial {
        let point = publicKey.x963Representation.dropFirst()
        return .ellipticCurve(curve: .p256, x: Data(point.prefix(32)), y: Data(point.suffix(32)))
    }

    func supports(_ algorithm: SignatureAlgorithm) -> Bool {
        algorithm == .ecdsaSHA256
    }

    func verify(_ signature: Data, for message: Data, using algorithm: SignatureAlgorithm) throws -> Bool {
        verifyCalls += 1
        let signature = try P256.Signing.ECDSASignature(rawRepresentation: signature)
        return publicKey.isValidSignature(signature, for: message)
    }
}
