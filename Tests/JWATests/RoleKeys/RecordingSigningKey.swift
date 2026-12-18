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

/// A key that signs and verifies through the role protocols, in software underneath, and records every call.
final class RecordingSigningKey: SigningKey, VerificationKey, KeyRepresentable {
    enum Output {
        case raw
        case der
        case truncated
    }

    let privateJWK: JWK
    let signatureAlgorithm: SignatureAlgorithm
    let softwareAlgorithm: SigningAlgorithm
    let output: Output
    private(set) var signCalls = 0
    private(set) var verifyCalls = 0

    init(
        privateJWK: JWK,
        signatureAlgorithm: SignatureAlgorithm,
        softwareAlgorithm: SigningAlgorithm,
        output: Output = .raw
    ) {
        self.privateJWK = privateJWK
        self.signatureAlgorithm = signatureAlgorithm
        self.softwareAlgorithm = softwareAlgorithm
        self.output = output
    }

    var publicKeyMaterial: PublicKeyMaterial? {
        privateJWK.publicKeyMaterial
    }

    func supports(_ algorithm: SignatureAlgorithm) -> Bool {
        algorithm == signatureAlgorithm
    }

    func sign(_ message: Data, using algorithm: SignatureAlgorithm) throws -> Data {
        signCalls += 1
        let signature = try softwareAlgorithm.cryptoSigner!.sign(data: message, key: privateJWK)
        switch output {
        case .raw:
            return signature
        case .der:
            return Self.derSignature(fromRaw: signature)
        case .truncated:
            return signature.dropLast()
        }
    }

    func verify(_ signature: Data, for message: Data, using algorithm: SignatureAlgorithm) throws -> Bool {
        verifyCalls += 1
        return try softwareAlgorithm.cryptoVerifier!.verify(data: message, signature: signature, key: privateJWK)
    }

    private static func derSignature(fromRaw raw: Data) -> Data {
        let half = raw.count / 2
        let body = derInteger(raw.prefix(half)) + derInteger(raw.suffix(half))
        return Data([0x30]) + derLength(body.count) + body
    }

    private static func derInteger(_ value: Data) -> Data {
        var bytes = Data(value.drop { $0 == 0 })
        if bytes.isEmpty || bytes[bytes.startIndex] & 0x80 != 0 {
            bytes.insert(0, at: bytes.startIndex)
        }
        return Data([0x02]) + derLength(bytes.count) + bytes
    }

    private static func derLength(_ length: Int) -> Data {
        length < 0x80 ? Data([UInt8(length)]) : Data([0x81, UInt8(length)])
    }
}
