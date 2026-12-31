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
import JSONWebEncryption
import JSONWebKey
import JSONWebSignature
import Tools
import X509

extension JWT {
    
    /// An enumeration of validators for various JWT claims.
    ///
    /// Each case represents a specific validator used during JWT verification. Custom validators
    /// conforming to `ClaimValidator` can also be provided using the `.custom` case.
    public enum Validator {
        /// Validates the 'iss' (issuer) claim.
        case iss(expectedIssuer: String, required: Bool = true)
        /// Validates the 'sub' (subject) claim.
        case sub(expectedSubject: String, required: Bool = true)
        /// Validates the 'aud' (audience) claim.
        case aud(expectedAudience: [String], required: Bool = true)
        /// Validates the 'exp' (expiration time) claim.
        case exp(required: Bool = true)
        /// Validates the 'nbf' (not before) claim.
        case nbf(required: Bool = true)
        /// Validates the 'iat' (issued at) claim.
        case iat(required: Bool = true)
        /// Validates the 'x5c' (x509CertificateChain) header, with common `RFC5280Policy` for custom policies, use the validator initializer and pass it as a `.custom`
        case x5c(
            rootCertificates: [Certificate],
            required: Bool = true
        )
        /// Validates if the JWT header has a algorithm set and its not `none`.
        case blackListedAlgorithms(blackList: [SigningAlgorithm] = [.none], algorithmRequired: Bool = true)
        /// Uses a custom validator conforming to `ClaimValidator`.
        case custom(ClaimValidator)
        
        /// A Boolean value indicating whether the validator is marked as required.
        var isRequired: Bool {
            switch self {
            case .iss(expectedIssuer: _, required: let required),
                 .sub(expectedSubject: _, required: let required),
                 .aud(expectedAudience: _, required: let required),
                 .exp(required: let required),
                 .nbf(required: let required),
                 .iat(required: let required),
                 .x5c(rootCertificates: _, required: let required),
                 .blackListedAlgorithms(_, let required):
                return required
            case .custom(let validator):
                return validator.required
            }
        }
        
        /// Returns the concrete `ClaimValidator` associated with the enum case.
        var validator: ClaimValidator {
            switch self {
            case .iss(let expectedIssuer, let required):
                return IssuerValidator(expectedIssuer: expectedIssuer, required: required)
            case .sub(let expectedSubject, let required):
                return SubjectValidator(expectedSubject: expectedSubject, required: required)
            case .aud(let expectedAudience, let required):
                return ExpectedAudienceValidator(expectedAudience: expectedAudience, required: required)
            case .exp(let required):
                return ExpirationTimeValidator(required: required)
            case .nbf(let required):
                return NotBeforeTimeValidator(required: required)
            case .iat(let required):
                return IssuedAtValidator(required: required)
            case .x5c(rootCertificates: let certificates, required: let required):
                return X5CValidator(rootCertificates: certificates, required: required)
            case .blackListedAlgorithms(let blackList, let required):
                return SigningAlgorithmBlackListValidator(blackList: blackList, algorithmRequired: required)
            case .custom(let claimValidator):
                return claimValidator
            }
        }
        
        public static var defaultValidatorCluster: [Validator] {
            [
                .blackListedAlgorithms(algorithmRequired: true),
                .exp(required: false),
                .nbf(required: false),
                .iat(required: false)
            ]
        }
    }
    
    /// Verifies a JWT string and returns a decoded JWT if successful.
    ///
    /// This method supports both JWS (JSON Web Signature) and JWE (JSON Web Encryption) formats. It first determines the format of the JWT based on the number of components separated by dots in the JWT string. The method also handles nested JWTs, verifying each layer as needed.
    ///
    /// This method supports different types for the `KeyRepresentable`.
    /// The following types by default extend `KeyRepresentable` and can be used as the Key `JWK`, `SecKey`, `CryptoSwift.RSA`
    /// and CriptoKit EC Keys and Curve25519.
    ///
    /// Unsecured JWTs (`alg` is `none`) are always refused, whatever `validators` are passed. See the "Unsecured Tokens" article in the jose-swift documentation.
    ///
    /// For a nested JWT whose outer layer is a JWS (`cty` is `JWT`), the outer signature is verified first, with
    /// `senderKey` or, when it is `nil`, with one of `nestedKeys`. The inner JWT is then verified with `nestedKeys`.
    /// See the "Verifying Nested JWTs" article in the jose-swift documentation.
    ///
    /// - Parameters:
    ///   - jwtString: The JWT string to be verified and decoded.
    ///   - senderKey: An optional `KeyRepresentable` representing the sender's key, used for verifying a JWS.
    ///   - recipientKey: An optional `KeyRepresentable` representing the recipient's key, used for decrypting a JWE.
    ///   - nestedKeys: An array of `KeyRepresentable` used for verifying nested JWTs.
    ///   - validators: An array of `ClaimValidator` used to validate the JWT claims, if not set as default the `ExpirationTimeValidator`, `NotBeforeTimeValidator` and `IssuedAtValidator` will be used.
    ///   - hpkeParameters: Optional pre-shared key and application `info` for the HPKE algorithms. In a nested JWT they apply to every encrypted layer.
    /// - Returns: A `JWT` instance containing the payload and format.
    /// - Throws: `JWTError` if verification fails, the signature is invalid, claims validation fails, the JWT format is incorrect, or if nested JWT keys are missing.
    public static func verify(
        jwtString: String,
        senderKey: KeyRepresentable? = nil,
        recipientKey: KeyRepresentable? = nil,
        nestedKeys: [KeyRepresentable] = [],
        validators: [Validator] = Validator.defaultValidatorCluster,
        hpkeParameters: HPKEParameters? = nil
    ) async throws -> JWT {
        let components = CompactSerialization.parts(of: jwtString)
        switch components.count {
        case 3:
            let jws = try JWS(jwsString: jwtString, parts: components, headerType: DefaultJWSHeaderImpl.self)
            if jws.protectedHeader.contentType == "JWT" {
                try verifyOuterLayer(jws: jws, key: senderKey, nestedKeys: nestedKeys)
                return try await verifyNestedWithMultipleKeys(
                    jwtString: jws.payload.tryToString(),
                    senderKey: senderKey,
                    recipientKey: recipientKey,
                    nestedKeys: nestedKeys,
                    validators: validators,
                    hpkeParameters: hpkeParameters
                )
            }
            guard try jws.verify(key: senderKey) else {
                throw JWTError.invalidSignature
            }
            let jwt = JWT(payload: jws.payload, format: .jws(jws))
            try await validateClaimsCluster(jwt, validators: validators.map(\.validator))
            return jwt
        case 5:
            let jwe = try JWE(compactParts: components)
            
            let decryptedPayload = try jwe.decrypt(
                senderKey: senderKey,
                recipientKey: recipientKey,
                hpkeParameters: hpkeParameters
            )
            
            if jwe.protectedHeader.contentType == "JWT" {
                guard let key = try getKeyForJWEHeader(
                    keys: nestedKeys,
                    header: jwe.protectedHeader
                ) else {
                    return try await verifyNestedWithMultipleKeys(
                        jwtString: decryptedPayload.tryToString(),
                        senderKey: senderKey,
                        recipientKey: recipientKey,
                        nestedKeys: nestedKeys,
                        validators: validators,
                        hpkeParameters: hpkeParameters
                    )
                }
                
                return try await verify(
                    jwtString: decryptedPayload.tryToString(),
                    senderKey: senderKey,
                    recipientKey: key,
                    nestedKeys: nestedKeys,
                    validators: validators,
                    hpkeParameters: hpkeParameters
                )
            }
            
            let jwt = JWT(payload: decryptedPayload, format: .jwe(jwe))
            try await validateClaimsCluster(jwt, validators: validators.map(\.validator))
            return jwt
        default:
            throw JWTError.somethingWentWrong
        }
    }
    
    /// Verifies a JSON Web Token (JWT) string by checking its signature and claims.
    ///
    /// This method supports different types for the `KeyRepresentable`.
    /// The following types by default extend `KeyRepresentable` and can be used as the Key `JWK`, `SecKey`, `CryptoSwift.RSA`
    /// and CriptoKit EC Keys and Curve25519.
    ///
    /// Unsecured JWTs (`alg` is `none`) are always refused, whatever `validators` are passed. See the "Unsecured Tokens" article in the jose-swift documentation.
    ///
    /// For a nested JWT whose outer layer is a JWS (`cty` is `JWT`), the outer signature is verified first, with
    /// `signerKey` or, when it is `nil`, with one of `nestedKeys`. The inner JWT is then verified with `nestedKeys`.
    /// See the "Verifying Nested JWTs" article in the jose-swift documentation.
    ///
    /// - Parameters:
    ///   - jwtString: The JWT string to be verified.
    ///   - signerKey: The cryptographic key used for verifying the JWS, which can be of type `KeyRepresentable`.
    ///   - senderKey: The cryptographic key used for verifying the JWS, which can be of type `KeyRepresentable`.
    ///   - recipientKey: The cryptographic key used for verifying the JWS, which can be of type `KeyRepresentable`.
    ///   - nestedKeys: An array of `KeyRepresentable` used for verifying nested JWTs, if applicable.
    ///   - validators: An array of `ClaimValidator` used to validate the JWT claims, if not set as default the `ExpirationTimeValidator`, `NotBeforeTimeValidator` and `IssuedAtValidator` will be used.
    ///   - hpkeParameters: Optional pre-shared key and application `info` for the HPKE algorithms. In a nested JWT they apply to every encrypted layer.
    ///
    /// - Throws: An error if the verification process fails.
    /// - Returns: A `JWT` instance representing the verified JWT.
    public static func verify(
        jwtString: String,
        signerKey: KeyRepresentable? = nil,
        senderKey: KeyRepresentable? = nil,
        recipientKey: KeyRepresentable? = nil,
        nestedKeys: [KeyRepresentable] = [],
        validators: [Validator] = Validator.defaultValidatorCluster,
        hpkeParameters: HPKEParameters? = nil
    ) async throws -> JWT {
        let components = CompactSerialization.parts(of: jwtString)
        switch components.count {
        case 3:
            let jws = try JWS(jwsString: jwtString, parts: components, headerType: DefaultJWSHeaderImpl.self)
            if jws.protectedHeader.contentType == "JWT" {
                try verifyOuterLayer(jws: jws, key: signerKey, nestedKeys: nestedKeys)
                return try await verifyNestedWithMultipleKeys(
                    jwtString: jws.payload.tryToString(),
                    senderKey: senderKey,
                    recipientKey: recipientKey,
                    nestedKeys: nestedKeys,
                    validators: validators,
                    hpkeParameters: hpkeParameters
                )
            }
            
            guard try jws.verify(key: signerKey) else {
                throw JWTError.invalidSignature
            }
            let jwt = JWT(payload: jws.payload, format: .jws(jws))
            try await validateClaimsCluster(jwt, validators: validators.map(\.validator))
            return jwt
        case 5:
            let jwe = try JWE(compactParts: components)
            
            let decryptedPayload = try jwe.decrypt(
                senderKey: senderKey,
                recipientKey: recipientKey,
                hpkeParameters: hpkeParameters
            )
            
            if jwe.protectedHeader.contentType == "JWT" {
                guard let key = try getKeyForJWEHeader(
                    keys: nestedKeys,
                    header: jwe.protectedHeader
                ) else {
                    return try await verifyNestedWithMultipleKeys(
                        jwtString: decryptedPayload.tryToString(),
                        senderKey: senderKey,
                        recipientKey: recipientKey,
                        nestedKeys: nestedKeys,
                        validators: validators,
                        hpkeParameters: hpkeParameters
                    )
                }
                
                return try await verify(
                    jwtString: decryptedPayload.tryToString(),
                    senderKey: senderKey,
                    recipientKey: key,
                    nestedKeys: nestedKeys,
                    validators: validators,
                    hpkeParameters: hpkeParameters
                )
            }
            let jwt = JWT(payload: decryptedPayload, format: .jwe(jwe))
            try await validateClaimsCluster(jwt, validators: validators.map(\.validator))
            return jwt
        default:
            throw JWTError.somethingWentWrong
        }
    }
    
    /// Validates the claims of this JWT instance using the provided validators.
    ///
    /// This method applies each validator from the given array to the claims in `payload`. For an encrypted JWT
    /// returned by `verify`, `payload` holds the decrypted claims, so those are the claims that are validated.
    ///
    /// - Parameter validators: An array of `Validator` used to validate specific claims within the JWT.
    /// - Throws: A `JWT.JWTError` if any of the validations fail, such as when a required claim is missing or invalid.
    public func validateClaims(validators: [Validator]) async throws {
        try await validateClaimsCluster(self, validators: validators.map(\.validator))
    }

    /// Validates the claims of a JWT string using the provided validators.
    ///
    /// This static method takes a JWT string and an array of `Validator` instances. It maps each validator to its
    /// concrete `ClaimValidator` implementation and then passes them to an internal validation cluster function.
    /// If any validator fails, the method throws the corresponding `JWT.JWTError`.
    ///
    /// The claims of an encrypted JWT can't be read from its compact string, so the built-in claim validators
    /// throw `JWT.JWTError.cannotRetrievePayloadFromJWE` for one. Validate the `JWT` returned by `verify` instead.
    ///
    /// - Parameters:
    ///   - jwtString: The JWT string whose claims are to be validated.
    ///   - validators: An array of `Validator` used to validate specific claims within the JWT.
    /// - Throws: A `JWT.JWTError` if any of the claim validations fail.
    public static func validateClaims(_ jwtString: String, validators: [Validator]) async throws {
        try await validateClaimsCluster(jwtString, validators: validators.map(\.validator))
    }
    
    private static func verifyNestedWithMultipleKeys(
        jwtString: String,
        senderKey: KeyRepresentable?,
        recipientKey: KeyRepresentable?,
        nestedKeys: [KeyRepresentable],
        validators: [Validator],
        hpkeParameters: HPKEParameters?
    ) async throws -> JWT {
        var errors = [Error]()
        for key in nestedKeys {
            do {
                switch try jwtFormat(jwtString: jwtString) {
                case .jws:
                    return try await verify(
                        jwtString: jwtString,
                        senderKey: key,
                        recipientKey: recipientKey,
                        nestedKeys: nestedKeys,
                        validators: validators,
                        hpkeParameters: hpkeParameters
                    )
                case .jwe:
                    return try await verify(
                        jwtString: jwtString,
                        senderKey: senderKey,
                        recipientKey: key,
                        nestedKeys: nestedKeys,
                        validators: validators,
                        hpkeParameters: hpkeParameters
                    )
                }
                
            } catch {
                errors.append(error)
            }
        }
        if let validationError = errors.first(where: isValidationError) {
            throw validationError
        }
        throw JWTError.missingNestedJWTKey
    }

    private static func isValidationError(_ error: Error) -> Bool {
        guard let error = error as? JWTError else { return false }
        switch error {
        case .invalidSignature, .missingNestedJWTKey:
            return false
        default:
            return true
        }
    }

    private static func verifyOuterLayer(jws: JWS, key: KeyRepresentable?, nestedKeys: [KeyRepresentable]) throws {
        if let key {
            guard try jws.verify(key: key) else {
                throw JWTError.invalidSignature
            }
            return
        }
        guard nestedKeys.contains(where: { (try? jws.verify(key: $0)) ?? false }) else {
            throw JWTError.invalidSignature
        }
    }
}

private func validateClaimsCluster(_ jwt: JWT, validators: [ClaimValidator]) async throws {
    try await validateClaimsCluster(validators: validators) { try await $0.isValid(jwt) }
}

private func validateClaimsCluster(_ jwtString: String, validators: [ClaimValidator]) async throws {
    try await validateClaimsCluster(validators: validators) { try await $0.isValid(jwtString) }
}

private func validateClaimsCluster(
    validators: [ClaimValidator],
    validate: (ClaimValidator) async throws -> Void
) async throws {
    var collectedErrors = [Error]()
    for validator in validators {
        do {
            try await validate(validator)
        } catch {
            collectedErrors.append(error)
        }
    }
    
    if collectedErrors.isEmpty { return }
    if collectedErrors.count == 1, let error = collectedErrors.first {
        throw error
    } else {
        throw JWT.JWTError.multipleValidatingErrors(collectedErrors)
    }
}

private func getKeyForJWEHeader(
    keys: [KeyRepresentable],
    header: JWERegisteredFieldsHeader?
) throws -> KeyRepresentable? {
    try keys.first {
        let jwk = try $0.jwk
        if let thumbprint = try? jwk.thumbprint() {
            if thumbprint == header?.keyID {
                return true
            }
            
            if
                let hThumbprint = try? header?.jwk?.thumbprint(),
                hThumbprint == thumbprint
            {
                return true
            }
        }
        guard let header else { return false }
        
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
