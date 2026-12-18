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

extension JWE {
    /// Initializes a `JWE` object from a compact serialization string.
    /// This method decodes the serialized string into its respective components.
    /// 
    /// - Parameters:
    ///   - compactString: The compact serialization string of the JWE.
    /// - Throws: `JWEError.invalidJWECompactString` if the compact string format is invalid.
    public init(
        compactString: String
    ) throws {
        try self.init(compactParts: CompactSerialization.parts(of: compactString))
    }

    package init(compactParts components: [Substring]) throws {
        guard components.count == 5 else {
            throw JWEError.invalidJWECompactString
        }
        
        try self.init(
            protectedHeader: Base64URL.decode(components[0]),
            encryptedKey: Base64URL.decode(components[1]),
            initializationVector: Base64URL.decode(components[2]),
            cipher: Base64URL.decode(components[3]),
            authenticationTag: Base64URL.decode(components[4])
        )
    }
    
    /// Decrypts the `JWE` object and returns the decrypted data.
    ///
    /// This method decrypts a `JWE` object using the provided keys and optional password.
    /// It determines the appropriate decryption algorithm based on the JWE headers.
    ///
    /// This initializer supports different types for the `KeyRepresentable`.
    /// The following types by default extend `KeyRepresentable` and can be used as the Key `JWK`, `SecKey`, `CryptoSwift.RSA`
    /// and CriptoKit EC Keys and Curve25519.
    ///
    /// - Parameters:
    ///   - senderKey: The sender's key, if applicable. Used in certain key agreement protocols.
    ///   - recipientKey: The recipient's key, if applicable. Typically used for asymmetric decryption.
    ///   - password: An optional password for decryption algorithms that require it.
    ///   - hpkeParameters: Optional pre-shared key and application `info` for the HPKE algorithms.
    /// - Returns: The decrypted data as `Data`.
    /// - Throws: `JWEError` for errors related to missing algorithms, keys, or failed decryption.
    public func decrypt(
        senderKey: KeyRepresentable? = nil,
        recipientKey: KeyRepresentable? = nil,
        password: Data? = nil,
        hpkeParameters: HPKEParameters? = nil
    ) throws -> Data {
        guard let alg = getKeyAlgorithm(
            protectedHeader: protectedHeader,
            unprotectedHeader: unprotectedHeader,
            recipientHeader: nil
        ) else {
            throw JWEError.missingKeyAlgorithm
        }

        let senderKey = try senderKey.map { try prepareSenderKey(key: $0) }
        let recipientKey = try recipientKey.map { try prepareDecryptionKey(key: $0, singleRecipient: true) }
        defer {
            (senderKey as? JWK)?.releaseNativeKey()
            (recipientKey as? JWK)?.releaseNativeKey()
        }
        let decryptor = try JWE
            .encryptionModuleContainer
            .encryptionModule
            .decryptor(alg: alg)
        if
            let header = protectedHeader as? DefaultJWEHeaderImpl,
            unprotectedHeaderData == nil || unprotectedHeader is DefaultJWEHeaderImpl
        {
            return try decryptor.decrypt(
                protectedHeader: header,
                unprotectedHeader: unprotectedHeader as? DefaultJWEHeaderImpl,
                cipher: cipher,
                recipientHeader: nil as DefaultJWEHeaderImpl?,
                encryptedKey: encryptedKey,
                initializationVector: initializationVector,
                authenticationTag: authenticationTag,
                additionalAuthenticationData: AAD.computeAAD(
                    header: protectedHeaderData,
                    aad: additionalAuthenticatedData
                ),
                senderKey: senderKey,
                recipientKey: recipientKey,
                password: password,
                hpkeParameters: hpkeParameters
            )
        }
        return try decryptor.decrypt(
            encodedProtectedHeader: protectedHeaderData,
            encodedUnprotectedHeaderData: unprotectedHeaderData,
            cipher: cipher,
            encryptedKey: encryptedKey,
            initializationVector: initializationVector,
            authenticationTag: authenticationTag,
            additionalAuthenticationData: additionalAuthenticatedData,
            senderKey: senderKey,
            recipientKey: recipientKey,
            password: password
        )
    }
    
    /// Static method to decrypt a JWE from a compact serialization string.
    ///
    /// This method is used to decrypt a `JWE` that is represented as a compact serialization string.
    ///
    /// This initializer supports different types for the `KeyRepresentable`.
    /// The following types by default extend `KeyRepresentable` and can be used as the Key `JWK`, `SecKey`, `CryptoSwift.RSA`
    /// and CriptoKit EC Keys and Curve25519.
    ///
    /// - Parameters:
    ///   - compactString: The compact serialization string of the JWE.
    ///   - senderKey: The sender's key, if applicable.
    ///   - recipientKey: The recipient's key, if applicable.
    ///   - password: An optional password for decryption algorithms that require it.
    ///   - hpkeParameters: Optional pre-shared key and application `info` for the HPKE algorithms.
    /// - Returns: The decrypted data as `Data`.
    /// - Throws: `JWEError` for errors related to parsing the compact string, missing algorithms, keys, or failed decryption.
    public static func decrypt(
        compactString: String,
        senderKey: KeyRepresentable? = nil,
        recipientKey: KeyRepresentable? = nil,
        password: Data? = nil,
        hpkeParameters: HPKEParameters? = nil
    ) throws -> Data {
        try JWE(compactString: compactString)
            .decrypt(
                senderKey: senderKey,
                recipientKey: recipientKey,
                password: password,
                hpkeParameters: hpkeParameters
            )
    }
    
    /// Static method to decrypt a JWE from a JSON representation.
    ///
    /// This method is used to decrypt a `JWE` that is represented as JSON data.
    ///
    /// This initializer supports different types for the `KeyRepresentable`.
    /// The following types by default extend `KeyRepresentable` and can be used as the Key `JWK`, `SecKey`, `CryptoSwift.RSA`
    /// and CriptoKit EC Keys and Curve25519.
    ///
    /// - Parameters:
    ///   - jweJson: The JSON data representing the JWE.
    ///   - senderKey: The sender's key, if applicable.
    ///   - recipientKey: The recipient's key, if applicable.
    ///   - password: An optional password for decryption algorithms that require it.
    ///   - tryAllRecipients: A flag to try all recipient keys in the JSON data for decryption.
    ///   - hpkeParameters: Optional pre-shared key and application `info` for the HPKE algorithms.
    /// - Returns: The decrypted data as `Data`.
    /// - Throws: `JWEError` for errors related to parsing the JSON data, missing algorithms, keys, or failed decryption.
    public static func decrypt(
        jweJson: Data,
        senderKey: KeyRepresentable? = nil,
        recipientKey: KeyRepresentable? = nil,
        password: Data? = nil,
        tryAllRecipients: Bool = false,
        hpkeParameters: HPKEParameters? = nil
    ) throws -> Data {
        let jsonObj = try JSONDecoder().decode(JWEJson<DefaultJWEHeaderImpl, DefaultJWEHeaderImpl, DefaultJWEHeaderImpl>.self, from: jweJson)
        return try decrypt(
            jweJson: jsonObj,
            senderKey: senderKey,
            recipientKey: recipientKey,
            password: password,
            tryAllRecipients: tryAllRecipients,
            hpkeParameters: hpkeParameters
        )
    }
    
    /// Static method to decrypt a JWE from a JSON representation using custom header types.
    ///
    /// This method allows for decryption of a `JWE` represented as a `JWEJson` object with custom header types.
    ///
    /// This initializer supports different types for the `KeyRepresentable`.
    /// The following types by default extend `KeyRepresentable` and can be used as the Key `JWK`, `SecKey`, `CryptoSwift.RSA`
    /// and CriptoKit EC Keys and Curve25519.
    ///
    /// - Parameters:
    ///   - jweJson: The `JWEJson` object representing the JWE.
    ///   - senderKey: The sender's key, if applicable.
    ///   - recipientKey: The recipient's key, if applicable.
    ///   - password: An optional password for decryption algorithms that require it.
    ///   - tryAllRecipients: A flag to try all recipient keys in the `JWEJson` object for decryption.
    ///   - hpkeParameters: Optional pre-shared key and application `info` for the HPKE algorithms.
    /// - Returns: The decrypted data as `Data`.
    /// - Throws: `JWEError` for errors related to missing algorithms, keys, or failed decryption.
    public static func decrypt<
        P: JWERegisteredFieldsHeader, 
        U: JWERegisteredFieldsHeader,
        R: JWERegisteredFieldsHeader
    >(
        jweJson: JWEJson<P, U, R>,
        senderKey: KeyRepresentable? = nil,
        recipientKey: KeyRepresentable? = nil,
        password: Data? = nil,
        tryAllRecipients: Bool = false,
        hpkeParameters: HPKEParameters? = nil
    ) throws -> Data {
        let aad = try AAD.computeAAD(
            header: jweJson.protectedData,
            aad: jweJson.addtionalAuthenticatedData
        )
        
        let senderKey = try senderKey.map { try prepareSenderKey(key: $0) }
        let recipientKey = try recipientKey.map { try prepareDecryptionKey(key: $0, singleRecipient: false) }
        defer {
            (senderKey as? JWK)?.releaseNativeKey()
            (recipientKey as? JWK)?.releaseNativeKey()
        }
        return try encryptionModuleContainer.encryptionModule.multiDecryptor.decrypt(
            encodedProtectedHeader: jweJson.protectedData,
            encodedUnprotectedHeaderData: jweJson.sharedProtectedData,
            cipher: jweJson.cipherText,
            recipients: jweJson.recipients.map { ($0.header, $0.encryptedKey)},
            initializationVector: jweJson.initializationVector,
            authenticationTag: jweJson.authenticationTag,
            senderKey: senderKey,
            recipientKey: recipientKey,
            additionalAuthenticationData: aad,
            tryAllRecipients: tryAllRecipients, 
            password: password,
            hpkeParameters: hpkeParameters
        )
    }
}

extension JWEJson {
    func getRecipient(jwk: JWK) -> Recipient? {
        recipients.first {
            if let thumbprint = try? jwk.thumbprint() {
                if thumbprint == $0.header?.keyID {
                    return true
                }
                
                if
                    let hThumbprint = try? $0.header?.jwk?.thumbprint(),
                    hThumbprint == thumbprint
                {
                    return true
                }
            }
            guard let header = $0.header else { return false }
            
            if let x509Url = header.x509URL, x509Url == jwk.x509URL { return true }
            if
                let x509CertificateSHA256Thumbprint = header.x509CertificateSHA256Thumbprint,
                x509CertificateSHA256Thumbprint == jwk.x509CertificateSHA256Thumbprint
            { return true }
            
            if
                let x509CertificateSHA1Thumbprint = header.x509CertificateSHA1Thumbprint,
                x509CertificateSHA1Thumbprint == jwk.x509CertificateSHA1Thumbprint
            { return true }
            
            if let keyID = header.keyID, keyID == jwk.keyID { return true }
            
            return false
        }
    }
}
