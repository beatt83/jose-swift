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

@testable import Tools
import XCTest

/// `Base64URL` must keep producing and accepting exactly what it always has. The implementation it
/// replaced is kept here as `Reference` and compared against on fixed, odd and random input.
final class Base64URLTests: XCTestCase {

    /// The string-based implementation used before the single-pass one.
    private enum Reference {
        static func encode(_ value: Data) -> String {
            value.base64EncodedString()
                .replacingOccurrences(of: "=", with: "")
                .replacingOccurrences(of: "+", with: "-")
                .replacingOccurrences(of: "/", with: "_")
        }

        static func decode(_ value: String) throws -> Data {
            var base64 = value
            base64 = base64.replacingOccurrences(of: "-", with: "+")
            base64 = base64.replacingOccurrences(of: "_", with: "/")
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
    }

    /// Decodes with both implementations and describes each outcome, error and its text included.
    private func outcomes(_ value: String) -> (current: String, reference: String) {
        (
            String(describing: Result { try Base64URL.decode(value) }.map { [UInt8]($0) }),
            String(describing: Result { try Reference.decode(value) }.map { [UInt8]($0) })
        )
    }

    // MARK: Known values

    func testRFC4648VectorsEncodeWithoutPadding() {
        let vectors = [
            "": "", "f": "Zg", "fo": "Zm8", "foo": "Zm9v",
            "foob": "Zm9vYg", "fooba": "Zm9vYmE", "foobar": "Zm9vYmFy"
        ]
        for (plain, encoded) in vectors {
            XCTAssertEqual(Base64URL.encode(Data(plain.utf8)), encoded, "encoding \(plain)")
        }
    }

    func testRFC4648VectorsDecode() throws {
        let vectors = [
            "": "", "Zg": "f", "Zm8": "fo", "Zm9v": "foo",
            "Zm9vYg": "foob", "Zm9vYmE": "fooba", "Zm9vYmFy": "foobar"
        ]
        for (encoded, plain) in vectors {
            XCTAssertEqual(try Base64URL.decode(encoded), Data(plain.utf8), "decoding \(encoded)")
        }
    }

    func testURLSafeCharactersAreUsed() throws {
        XCTAssertEqual(Base64URL.encode(Data([0xFB, 0xFF])), "-_8")
        XCTAssertEqual(Base64URL.encode(Data([0xFF, 0xFF, 0xFE])), "___-")
        XCTAssertEqual(try Base64URL.decode("-_8"), Data([0xFB, 0xFF]))
        XCTAssertEqual(try Base64URL.decode("___-"), Data([0xFF, 0xFF, 0xFE]))
    }

    func testPaddedAndStandardAlphabetInputIsStillAccepted() throws {
        XCTAssertEqual(try Base64URL.decode("Zg=="), Data("f".utf8))
        XCTAssertEqual(try Base64URL.decode("Zm8="), Data("fo".utf8))
        XCTAssertEqual(try Base64URL.decode("+/8="), Data([0xFB, 0xFF]))
    }

    func testLengthThatCannotBeBase64IsRefused() {
        XCTAssertThrowsError(try Base64URL.decode("Z")) { error in
            guard case Base64URL.Error.invalidBase64 = error else {
                return XCTFail("Unexpected error \(error)")
            }
        }
    }

    func testCharactersOutsideTheAlphabetAreRefused() {
        for value in ["Zm 9", "Zm9*", "Zmé9", "Zm\n9"] {
            XCTAssertThrowsError(try Base64URL.decode(value), "decoding \(value.debugDescription)") { error in
                guard case Base64URL.Error.unableToCreateDataFromBase64String = error else {
                    return XCTFail("Unexpected error \(error) for \(value.debugDescription)")
                }
            }
        }
    }

    // MARK: Same as the previous implementation

    func testOddInputDecodesExactlyAsBefore() {
        let values = [
            "", "Z", "Zg", "Zg=", "Zg==", "Zg===", "=", "==", "====", "Zm=9v", "Zg=g",
            "+/8=", "-_8", "-_8=", "+_8", "Zm 9v", " Zm9v", "Zm9v ", "Zm9v\n", "Zm9v\r\n", "Zm\r\n9v",
            "Zm9v\u{0}", "Zmé9", "Zm9v🙂", "ｚm9v", "Zm9v.", "Zm9v,Zm9v", "Zm9\u{301}",
            String(repeating: "A", count: 1000), String(repeating: "-", count: 7)
        ]
        for value in values {
            let (current, reference) = outcomes(value)
            XCTAssertEqual(current, reference, "decoding \(value.debugDescription)")
        }
    }

    func testRandomDataEncodesExactlyAsBeforeAndRoundTrips() throws {
        var generator = SystemRandomNumberGenerator()
        for _ in 0 ..< 1000 {
            let length = Int.random(in: 0 ... 64, using: &generator)
            let data = Data((0 ..< length).map { _ in UInt8.random(in: .min ... .max, using: &generator) })

            let encoded = Base64URL.encode(data)

            XCTAssertEqual(encoded, Reference.encode(data), "encoding \([UInt8](data))")
            XCTAssertEqual(try Base64URL.decode(encoded), data, "round trip of \([UInt8](data))")
        }
    }

    func testRandomStringsDecodeExactlyAsBefore() {
        let alphabet = Array("ABCDEFabcdef0189-_+/=") + [" ", "\n", ".", "é"]
        var generator = SystemRandomNumberGenerator()
        for _ in 0 ..< 2000 {
            let length = Int.random(in: 0 ... 12, using: &generator)
            let value = String((0 ..< length).map { _ in alphabet.randomElement(using: &generator)! })

            let (current, reference) = outcomes(value)

            XCTAssertEqual(current, reference, "decoding \(value.debugDescription)")
        }
    }
}
