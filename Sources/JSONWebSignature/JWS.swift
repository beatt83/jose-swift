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

import Foundation
import JSONWebAlgorithms
import JSONWebKey
import Tools

/// `JWS` represents a JSON Web Signature (JWS) structure as defined in [RFC7515](https://tools.ietf.org/html/rfc7515).
/// It encapsulates the protected header, payload, and signature of a JWS,
/// and provides functionality for initializing and manipulating JWS objects in compliance with the standard.
public struct JWS: Sendable {
    /// The protected header fields of the JWS as specified in RFC 7515.
    /// This header contains metadata about the type of signature and algorithm used.
    public let protectedHeader: JWSRegisteredFieldsHeader
    
    /// The payload data that is signed, conforming to RFC 7515 specifications.
    public let payload: Data
    
    /// The signature of the JWS
    /// It is computed based on the protected header and the payload data.
    public let signature: Data
    
    /// The compact serialization of the JWS as a string, following the format outlined in RFC 7515.
    /// This string is a Base64URL encoded representation of the header, payload, and signature.
    public let compactSerialization: String
    
    /// The raw header data, as used in the JWS structure.
    public let protectedHeaderData: Data
    
    /// Initializes a new JWS object using raw header data, payload data, and signature,
    /// as per the structure and encoding rules.
    /// Throws an error if the header data cannot be decoded into a `JWSProtectedFieldsHeader`.
    ///
    /// - Parameters:
    ///   - protectedHeaderData: The raw header data.
    ///   - data: The payload data.
    ///   - signature: The signature data.
    public init(protectedHeaderData: Data, data: Data, signature: Data) throws {
        self.protectedHeaderData = protectedHeaderData
        self.protectedHeader = try JSONDecoder().decode(DefaultJWSHeaderImpl.self, from: protectedHeaderData)
        self.payload = data
        self.signature = signature
        self.compactSerialization = try JWS.buildJWSString(
            header: protectedHeaderData,
            data: data,
            signature: signature
        )
    }
    
    /// Initializes a new JWS object using a `JWSProtectedFieldsHeader` instance, payload data, and signature,
    /// encoding the header.
    ///
    /// - Parameters:
    ///   - protectedHeader: The `JWSProtectedFieldsHeader` instance.
    ///   - data: The payload data.
    ///   - signature: The signature data.
    public init(protectedHeader: JWSRegisteredFieldsHeader, data: Data, signature: Data) throws {
        let headerData = try JSONEncoder.jose.encode(protectedHeader)
        self.protectedHeaderData = headerData
        self.protectedHeader = protectedHeader
        self.payload = data
        self.signature = signature
        self.compactSerialization = try JWS.buildJWSString(header: headerData, data: data, signature: signature)
    }
    
    /// Initializes a new JWS object from a compact serialization string.
    /// Decodes the header, payload, and signature from the string.
    /// Throws an error if the string format is invalid or decoding fails.
    ///
    /// - Parameters:
    ///   - jwsString: The compact serialization string of the JWS.
    ///   - headerType: The type of the header to decode into.
    public init(jwsString: String, headerType: JWSRegisteredFieldsHeader.Type) throws {
        try self.init(jwsString: jwsString, parts: CompactSerialization.parts(of: jwsString), headerType: headerType)
    }

    package init(jwsString: String, parts components: [Substring], headerType: JWSRegisteredFieldsHeader.Type) throws {
        guard components.count == 3 else {
            throw JWSError.invalidString
        }
        let headerDecoded = try Base64URL.decode(components[0])
        self.payload = try Base64URL.decode(components[1])
        self.signature = try Base64URL.decode(components[2])
        self.protectedHeaderData = headerDecoded
        self.protectedHeader = try JSONDecoder().decode(headerType, from: headerDecoded)
        self.compactSerialization = jwsString
    }
    
    /// Initializes a new JWS object from a compact serialization string using a default header type,
    /// following the format and decoding rules specified in RFC 7515.
    ///
    /// - Parameter jwsString: The compact serialization string of the JWS.
    public init(jwsString: String) throws {
        try self.init(jwsString: jwsString, headerType: DefaultJWSHeaderImpl.self)
    }
}
