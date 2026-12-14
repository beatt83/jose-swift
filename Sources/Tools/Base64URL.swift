// Copyright © 2023 Proxy, Inc.
//
// Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

import Foundation

/// A simple implementation of Base64URL decoding and encoding.
/// For more information, see https://www.rfc-editor.org/rfc/rfc4648#section-5.
public enum Base64URL {
    /// Decodes a Base64URL-encoded string to a Data object.
    ///
    /// - Parameter value: The Base64URL-encoded string to be decoded.
    ///
    /// - Throws: `Base64URLError.invalidBase64` if the input string is not a valid Base64URL-encoded string.
    ///           `Base64URLError.unableToCreateDataFromBase64String` if the input string cannot be converted to a Data object.
    public static func decode(_ value: String) throws -> Data {
        try decode(utf8: value.utf8) { value }
    }

    package static func decode(_ value: Substring) throws -> Data {
        try decode(utf8: value.utf8) { String(value) }
    }

    private static func decode<Bytes: Collection<UInt8>>(utf8: Bytes, string: () -> String) throws -> Data {
        // One pass over the bytes: swap the two URL-safe characters for their standard Base64
        // counterparts and check that nothing outside the two alphabets is present.
        var bytes = Array(utf8)
        for index in bytes.indices {
            switch bytes[index] {
            case UInt8(ascii: "-"):
                bytes[index] = UInt8(ascii: "+")
            case UInt8(ascii: "_"):
                bytes[index] = UInt8(ascii: "/")
            case UInt8(ascii: "A")...UInt8(ascii: "Z"),
                 UInt8(ascii: "a")...UInt8(ascii: "z"),
                 UInt8(ascii: "0")...UInt8(ascii: "9"),
                 UInt8(ascii: "+"), UInt8(ascii: "/"), UInt8(ascii: "="):
                break
            default:
                // Anything else is refused. The string-based route reports it, so the error and
                // the text it carries stay exactly what they have always been.
                return try decodeReplacingOccurrences(string())
            }
        }

        // Properly pad the string.
        switch bytes.count % 4 {
        case 0: break
        case 2: bytes.append(contentsOf: [UInt8(ascii: "="), UInt8(ascii: "=")])
        case 3: bytes.append(UInt8(ascii: "="))
        default: throw Base64URL.Error.invalidBase64
        }

        guard let data = Data(base64Encoded: Data(bytes)) else {
            throw Base64URL.Error.unableToCreateDataFromBase64String(String(decoding: bytes, as: UTF8.self))
        }

        return data
    }

    /// The original, string-based decoding. Kept for input that holds characters outside the Base64
    /// alphabets, which is always refused, so that the error thrown for it does not change.
    private static func decodeReplacingOccurrences(_ value: String) throws -> Data {
        var base64 = value
        base64 = base64.replacingOccurrences(of: "-", with: "+")
        base64 = base64.replacingOccurrences(of: "_", with: "/")

        // Properly pad the string.
        switch base64.count % 4 {
        case 0: break
        case 2: base64 += "=="
        case 3: base64 += "="
        default: throw Base64URL.Error.invalidBase64
        }

        guard let data = Data(base64Encoded: base64) else {
            throw Base64URL.Error.unableToCreateDataFromBase64String(base64)
        }

        return data
    }

    /// Encodes a Data object to a Base64URL-encoded string.
    ///
    /// - Parameter value: The Data object to be encoded.
    public static func encode(_ value: Data) -> String {
        // One pass over the standard Base64 bytes: swap the two characters that differ in the
        // URL-safe alphabet, and stop before the padding, which only ever comes at the end.
        var bytes = [UInt8](value.base64EncodedData())
        var end = bytes.count
        while end > 0, bytes[end - 1] == UInt8(ascii: "=") {
            end -= 1
        }
        for index in 0 ..< end {
            switch bytes[index] {
            case UInt8(ascii: "+"):
                bytes[index] = UInt8(ascii: "-")
            case UInt8(ascii: "/"):
                bytes[index] = UInt8(ascii: "_")
            default:
                break
            }
        }
        return String(decoding: bytes[..<end], as: UTF8.self)
    }
}

extension Base64URL {
    /// Enum for handling Base64URLErrors.
    enum Error: Swift.Error {
        /// The input string is not a valid Base64URL-encoded string.
        case invalidBase64
        /// The input string cannot be converted to a Data object.
        case unableToCreateDataFromBase64String(String)
    }
}
