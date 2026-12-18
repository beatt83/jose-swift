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

/// A P-256 key that keeps its private part to itself, as a hardware key does, and counts how often it is used.
final class HeldP256Key: SigningKey, VerificationKey, KeyRepresentable {
    private let privateKey = P256.Signing.PrivateKey()
    private(set) var signCalls = 0
    private(set) var verifyCalls = 0

    var publicKeyMaterial: PublicKeyMaterial? {
        let point = privateKey.publicKey.x963Representation.dropFirst()
        return .ellipticCurve(curve: .p256, x: Data(point.prefix(32)), y: Data(point.suffix(32)))
    }

    func supports(_ algorithm: SignatureAlgorithm) -> Bool {
        algorithm == .ecdsaSHA256
    }

    func sign(_ message: Data, using algorithm: SignatureAlgorithm) throws -> Data {
        signCalls += 1
        return try privateKey.signature(for: message).derRepresentation
    }

    func verify(_ signature: Data, for message: Data, using algorithm: SignatureAlgorithm) throws -> Bool {
        verifyCalls += 1
        let signature = try P256.Signing.ECDSASignature(rawRepresentation: signature)
        return privateKey.publicKey.isValidSignature(signature, for: message)
    }
}
