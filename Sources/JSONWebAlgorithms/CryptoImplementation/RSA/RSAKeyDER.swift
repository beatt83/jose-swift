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

@preconcurrency import CryptoSwift
import Foundation

enum RSAKeyDER {
    static func externalRepresentation(of key: RSA) throws -> Data {
        try minimalIntegers(in: key.externalRepresentation())
    }

    // CryptoSwift pads some integers with a leading zero that DER does not allow, which
    // swift-crypto refuses. This rewrites every integer of the sequence in its shortest form.
    static func minimalIntegers(in der: Data) throws -> Data {
        let bytes = [UInt8](der)
        var index = 0
        guard let sequence = try readElement(bytes, at: &index), sequence.tag == 0x30, index == bytes.count else {
            throw CryptoError.securityLayerError(internalStatus: nil, internalError: nil)
        }

        var body = [UInt8]()
        var bodyIndex = sequence.content.startIndex
        while bodyIndex < sequence.content.endIndex {
            guard let element = try readElement(bytes, at: &bodyIndex, end: sequence.content.endIndex) else { break }
            var content = element.content
            if element.tag == 0x02 {
                while content.count > 1, content[content.startIndex] == 0, content[content.startIndex + 1] & 0x80 == 0 {
                    content = content.dropFirst()
                }
            }
            body += [element.tag] + encodedLength(content.count) + content
        }
        return Data([0x30] + encodedLength(body.count) + body)
    }

    private static func readElement(
        _ bytes: [UInt8],
        at index: inout Int,
        end: Int? = nil
    ) throws -> (tag: UInt8, content: ArraySlice<UInt8>)? {
        let end = end ?? bytes.count
        guard index < end else { return nil }
        let invalid = CryptoError.securityLayerError(internalStatus: nil, internalError: nil)
        guard index + 2 <= end else { throw invalid }
        let tag = bytes[index]
        var length = Int(bytes[index + 1])
        index += 2
        if length & 0x80 != 0 {
            let lengthBytes = length & 0x7F
            guard lengthBytes > 0, lengthBytes <= 4, index + lengthBytes <= end else { throw invalid }
            length = bytes[index..<index + lengthBytes].reduce(0) { $0 << 8 | Int($1) }
            index += lengthBytes
        }
        guard length <= end - index else { throw invalid }
        defer { index += length }
        return (tag, bytes[index..<index + length])
    }

    private static func encodedLength(_ length: Int) -> [UInt8] {
        guard length >= 0x80 else { return [UInt8(length)] }
        var value = length
        var encoded = [UInt8]()
        while value > 0 {
            encoded.insert(UInt8(value & 0xFF), at: 0)
            value >>= 8
        }
        return [0x80 | UInt8(encoded.count)] + encoded
    }
}
