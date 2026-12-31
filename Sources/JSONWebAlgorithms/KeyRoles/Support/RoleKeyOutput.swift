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

enum RoleKeyOutput {
    static func ecdsaSignature(_ signature: Data, coordinateLength: Int, algorithm: String) throws -> Data {
        if signature.count == coordinateLength * 2 { return signature }
        guard let raw = try? rawECDSASignature(fromDER: signature, coordinateLength: coordinateLength) else {
            throw CryptoError.invalidKeyOutput(
                alg: algorithm,
                expectedLength: coordinateLength * 2,
                found: signature.count
            )
        }
        return raw
    }

    static func checkedLength(_ output: Data, expected: Int?, algorithm: String) throws -> Data {
        if let expected, output.count != expected {
            throw CryptoError.invalidKeyOutput(alg: algorithm, expectedLength: expected, found: output.count)
        }
        return output
    }

    static func checkedSharedSecret(_ secret: Data, curve: JWK.CryptographicCurve?) throws -> Data {
        let expected: Int?
        switch curve {
        case .p256, .secp256k1, .x25519: expected = 32
        case .p384: expected = 48
        case .p521: expected = 66
        default: expected = nil
        }
        if let expected, secret.count != expected {
            throw CryptoError.invalidKeyOutput(
                alg: curve?.rawValue ?? "ECDH",
                expectedLength: expected,
                found: secret.count
            )
        }
        return secret
    }

    private static func rawECDSASignature(fromDER der: Data, coordinateLength: Int) throws -> Data {
        let bytes = [UInt8](der)
        var index = 0

        func readLength() throws -> Int {
            guard index < bytes.count else { throw CryptoError.invalidSignature }
            let first = Int(bytes[index])
            index += 1
            guard first & 0x80 != 0 else { return first }
            let count = first & 0x7F
            guard count > 0, count <= 2, index + count <= bytes.count else { throw CryptoError.invalidSignature }
            var length = 0
            for _ in 0..<count {
                length = (length << 8) | Int(bytes[index])
                index += 1
            }
            return length
        }

        func readInteger() throws -> Data {
            guard index < bytes.count, bytes[index] == 0x02 else { throw CryptoError.invalidSignature }
            index += 1
            let length = try readLength()
            guard length > 0, index + length <= bytes.count else { throw CryptoError.invalidSignature }
            var value = bytes[index..<(index + length)].drop { $0 == 0 }
            index += length
            if value.isEmpty { value = [0][...] }
            guard value.count <= coordinateLength else { throw CryptoError.invalidSignature }
            return Data(repeating: 0, count: coordinateLength - value.count) + Data(value)
        }

        guard bytes.first == 0x30 else { throw CryptoError.invalidSignature }
        index = 1
        let sequenceLength = try readLength()
        guard index + sequenceLength == bytes.count else { throw CryptoError.invalidSignature }
        let r = try readInteger()
        let s = try readInteger()
        guard index == bytes.count else { throw CryptoError.invalidSignature }
        return r + s
    }
}
