// Copyright © 2023 Proxy, Inc.
//
// Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

import Crypto
import Foundation
import Tools

public extension JWK {
    
    private struct ThumbprintRequiredMembers: Codable {
        let crv: String
        let kty: String
        let x: String
        let y: String?
    }

    private struct AKPThumbprintRequiredMembers: Codable {
        let alg: String
        let kty: String
        let pub: String
    }
    
    /// Calculates the JWK thumbprint as per [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638)
    ///
    /// - Parameters:
    ///   - with: The hash function to use for the JWK thumbprint calculation. Defaults to SHA-256.
    /// - Returns: The Base64URL-encoded JWK thumbprint.
    /// - Throws: `JWK.Error.notSupported` if the JWK type is not supported.
    func thumbprint<H>(
        with _: H = Crypto.SHA256()
    ) throws -> String where H: HashFunction {
        if keyType == .algorithmKeyPair {
            guard let algorithm else { throw JWK.Error.missingAlgComponent }
            guard let pub else { throw JWK.Error.missingPubComponent }
            return try Self.thumbprint(
                of: AKPThumbprintRequiredMembers(
                    alg: algorithm,
                    kty: keyType.rawValue,
                    pub: Base64URL.encode(pub)
                ),
                with: H.self
            )
        }

        // Get required members of JWK
        // See https://www.rfc-editor.org/rfc/rfc7638#section-3.2
        let requiredMembers: ThumbprintRequiredMembers
        switch keyType {
        case .ellipticCurve:
            guard let curve, let x, let y else {
                throw JWK.Error.notSupported
            }
            requiredMembers = .init(
                crv: curve.rawValue,
                kty: keyType.rawValue,
                x: Base64URL.encode(x),
                y: Base64URL.encode(y)
            )
        case .octetKeyPair:
            guard let curve, let x else {
                throw JWK.Error.notSupported
            }
            requiredMembers = .init(
                crv: curve.rawValue,
                kty: keyType.rawValue,
                x: Base64URL.encode(x),
                y: nil
            )
        default:
            throw JWK.Error.notSupported
        }

        return try Self.thumbprint(of: requiredMembers, with: H.self)
    }

    private static func thumbprint<M: Encodable, H: HashFunction>(
        of requiredMembers: M,
        with _: H.Type
    ) throws -> String {
        // Construct JSON object with sorted keys
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let jsonData = try encoder.encode(requiredMembers)

        // Hash the JSON data using the specified hash function
        let hashData = H.hash(data: jsonData).withUnsafeBytes { Data($0) }

        // Encode the hash data as a Base64URL string and return it
        return Base64URL.encode(hashData)
    }
}
