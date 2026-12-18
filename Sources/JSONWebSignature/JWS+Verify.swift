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

extension JWS {
    /// Verifies the signature of the JWS using the provided key.
    ///
    /// This initializer supports different types for the `Key` parameter, including `Data`, and `KeyRepresentable`.
    /// The following types by default extend `KeyRepresentable` and can be used as the Key `JWK`, `SecKey`, `CryptoSwift.RSA`
    /// and CriptoKit EC Keys and Curve25519.
    ///
    /// - Parameters:
    ///   - key: The cryptographic key used for signing, which can be of type `Data` and `KeyRepresentable`. A raw `Data` key can't verify `HS256`, `HS384` or `HS512`: pass a `SymmetricKey` or an `oct` JWK instead.
    ///   - allowUnsecured: Accept tokens whose `alg` is `none`. Defaults to `false`, which refuses them with `JWSError.unsecuredJWSNotAllowed`. See the "Unsecured Tokens" article in the jose-swift documentation.
    ///
    /// - Throws: An error if the verification process fails due to a missing key, unsupported algorithm, or other issues.
    /// - Returns: A Boolean value indicating whether the signature is valid (`true`) or not (`false`).
    public func verify<Key>(key: Key?, allowUnsecured: Bool = false) throws -> Bool {
        if SigningAlgorithm.none == protectedHeader.algorithm {
            guard signature.isEmpty else {
                throw JWSError.algorithmNoneButSignatureFound
            }
            guard allowUnsecured else {
                throw JWSError.unsecuredJWSNotAllowed
            }
            return true
        }
        guard let key else { throw JWSError.missingKey }
        let hmacAlgorithms: [SigningAlgorithm] = [.HS256, .HS384, .HS512]
        if key is Data, let algorithm = protectedHeader.algorithm, hmacAlgorithms.contains(algorithm) {
            throw JWSError.rawDataKeyNotAllowedForHMAC(algorithm: algorithm)
        }
        let jwkKey = try prepareJWK(header: protectedHeaderData, key: key)
        defer { jwkKey.releaseNativeKey() }
        if let algorithm = protectedHeader.algorithm, hmacAlgorithms.contains(algorithm), jwkKey.keyType != .octetSequence {
            throw JWSError.keyAlgorithmAndHeaderAlgorithmAreNotEqual(header: algorithm.rawValue, key: jwkKey.keyType.rawValue)
        }
        try jwkKey.algorithm.map {
            guard $0 == protectedHeader.algorithm?.rawValue else {
                throw JWSError.keyAlgorithmAndHeaderAlgorithmAreNotEqual(
                    header: protectedHeader.algorithm?.rawValue ?? "",
                    key: $0
                )
            }
        }
        
        guard
            let verifier = protectedHeader.algorithm?.cryptoVerifier
        else {
            throw JWSError.unsupportedAlgorithm(
                keyType: protectedHeader.jwk?.keyType.rawValue,
                algorithm: protectedHeader.algorithm?.rawValue,
                curve: protectedHeader.jwk?.curve?.rawValue
            )
        }
        let signingData = try JWS.buildSigningData(
            header: protectedHeaderData,
            data: payload,
            unencodedPayload: (protectedHeader as? DefaultJWSHeaderImpl).map(JWS.unencodedBase64Payload(header:))
        )
        return try verifier.verify(
            data: signingData,
            signature: signature,
            key: verificationKey(key, preparedJWK: jwkKey)
        )
    }
    
    /// Verifies the signatures of a JWS JSON object using a single key.
    ///
    /// Deprecated: to check that `key` signed the object, use `verify(jwsJson:key:)`. To require a signature from each
    /// of several signers, use `verify(jwsJson:keys:allNeedToVerify:)` with `allNeedToVerify` set to `true`.
    ///
    /// - With `validateAll` set to `true`, every signature in the object must verify with `key`. An object without
    ///   signatures throws `JWSError.missingSignatures`.
    /// - With `validateAll` set to `false`, only the signatures meant for `key` are verified, and all of them must
    ///   verify. When the key has a `kid`, those are the signatures with the same `kid`; otherwise, when it has an `alg`,
    ///   the signatures with the same `alg`. When none match, it throws `JWSError.noSignatureForJWK`.
    ///
    /// See the "Verifying Multiple Signatures" article in the jose-swift documentation.
    ///
    /// This initializer supports different types for the `Key` parameter, including `Data`, and `KeyRepresentable`.
    /// The following types by default extend `KeyRepresentable` and can be used as the Key `JWK`, `SecKey`, `CryptoSwift.RSA`
    /// and CriptoKit EC Keys and Curve25519.
    ///
    /// - Parameters:
    ///   - jwsJson: The JWS JSON data to be verified.
    ///   - key: The cryptographic key used for signing, which can be of type `Data` and `KeyRepresentable`. A raw `Data` key can't verify `HS256`, `HS384` or `HS512`: pass a `SymmetricKey` or an `oct` JWK instead.
    ///   - validateAll: If `true`, every signature must verify with `key`; otherwise, the signatures whose `kid` (or, when the key has no `kid`, `alg`) matches the key must verify.
    ///   - allowUnsecured: Accept tokens whose `alg` is `none`. Defaults to `false`, which refuses them: with `validateAll` set to `true` an unsecured entry makes the result `false`, otherwise it throws `JWSError.unsecuredJWSNotAllowed`. See the "Unsecured Tokens" article in the jose-swift documentation.
    /// - Returns: `true` if the signature(s) are valid according to the provided parameters, `false` otherwise.
    /// - Throws: `JWSError` for errors encountered during verification.
    @available(*, deprecated, message: "Use verify(jwsJson:key:) to check that the key signed the JWS, or verify(jwsJson:keys:allNeedToVerify: true) to require a signature from each of several signers.")
    public static func verify<Key>(jwsJson: Data, key: Key, validateAll: Bool, allowUnsecured: Bool = false) throws -> Bool {
        let json: JWSJson<DefaultJWSHeaderImpl, DefaultJWSHeaderImpl> = try decodeFullOrFlattenedJson(json: jwsJson)
        let jwkKey = try prepareJWK(header: JSONEncoder.jose.encode(json), key: key)
        defer { jwkKey.releaseNativeKey() }
        let operationKey = verificationKey(key, preparedJWK: jwkKey)
        if validateAll {
            guard !json.signatures.isEmpty else {
                throw JWSError.missingSignatures
            }
            return try json.signatures
                .map { try $0.jws(payload: json.payload) }
                .allSatisfy { (try? $0.verify(key: operationKey, allowUnsecured: allowUnsecured)) ?? false }
        } else {
            let filteredSignatures = json.findSignaturesForJWK(jwk: jwkKey)
            guard !filteredSignatures.isEmpty else {
                throw JWSError.noSignatureForJWK(jwkAlg: jwkKey.algorithm, jwkKid: jwkKey.keyID)
            }
            return try filteredSignatures.map { try $0.jws(payload: json.payload) }.allSatisfy { try $0.verify(key: operationKey, allowUnsecured: allowUnsecured) }
        }
    }
    
    /// Verifies the signature of a JSON Web Signature (JWS) object using the provided key.
    ///
    /// This initializer supports different types for the `Key` parameter, including `Data`, and `KeyRepresentable`.
    /// The following types by default extend `KeyRepresentable` and can be used as the Key `JWK`, `SecKey`, `CryptoSwift.RSA`
    /// and CriptoKit EC Keys and Curve25519.
    ///
    /// - Parameters:
    ///   - jwsJson: The JSON-encoded JWS object as `Data`.
    ///   - key: The cryptographic key used for signing, which can be of type `Data` and `KeyRepresentable`. A raw `Data` key can't verify `HS256`, `HS384` or `HS512`: pass a `SymmetricKey` or an `oct` JWK instead.
    ///   - allowUnsecured: Accept tokens whose `alg` is `none`. Defaults to `false`, which never counts an unsecured signature entry as verified. See the "Unsecured Tokens" article in the jose-swift documentation.
    ///
    /// - Throws: An error if the verification process fails due to an invalid JWS format, missing key, or other issues.
    /// - Returns: A Boolean value indicating whether at least one signature in the JWS is valid (`true`) or not (`false`).
    public static func verify<Key>(jwsJson: Data, key: Key, allowUnsecured: Bool = false) throws -> Bool {
        let json: JWSJson<DefaultJWSHeaderImpl, DefaultJWSHeaderImpl> = try decodeFullOrFlattenedJson(json: jwsJson)
        guard try json.signatures
            .map({ try $0.jws(payload: json.payload) })
            .contains(where: { (try? $0.verify(key: key, allowUnsecured: allowUnsecured)) ?? false })
        else {
            return false
        }
        return true
    }
    
    /// Verifies the signatures of a JWS JSON object using several keys.
    ///
    /// Each key is checked with `verify(jwsJson:key:)`, which succeeds when at least one signature verifies with it.
    /// With `allNeedToVerify` set to `true`, every key must have a valid signature, so use it to require a signature
    /// from each of several signers. With `false`, one key with a valid signature is enough. Signatures made with
    /// keys that are not in `keys` are not checked. See the "Verifying Multiple Signatures" article in the jose-swift
    /// documentation.
    ///
    /// This initializer supports different types for the `KeyRepresentable`.
    /// The following types by default extend `KeyRepresentable` and can be used as the Key `JWK`, `SecKey`, `CryptoSwift.RSA`
    /// and CriptoKit EC Keys and Curve25519.
    ///
    /// - Parameters:
    ///   - jwsJson: The JWS JSON data to be verified.
    ///   - keys: An array of cryptographic keys used for signing, each of which can be of type `KeyRepresentable`.
    ///   - allNeedToVerify: If `true`, every key must verify at least one signature; otherwise, at least one key must.
    ///   - allowUnsecured: Accept tokens whose `alg` is `none`. Defaults to `false`, which never counts an unsecured signature entry as verified. See the "Unsecured Tokens" article in the jose-swift documentation.
    /// - Returns: `true` if the signature(s) are valid according to the provided parameters, `false` otherwise.
    /// - Throws: `JWSError` for errors encountered during verification.
    public static func verify(jwsJson: Data, keys: [KeyRepresentable], allNeedToVerify: Bool = false, allowUnsecured: Bool = false) throws -> Bool {
        if allNeedToVerify {
            return try keys.allSatisfy { try JWS.verify(jwsJson: jwsJson, key: $0, allowUnsecured: allowUnsecured) }
        } else {
            return try keys.contains { try JWS.verify(jwsJson: jwsJson, key: $0, allowUnsecured: allowUnsecured) }
        }
    }
    
    /// Verifies the signatures of a JWS JSON object using several keys.
    ///
    /// Each key is checked with `verify(jwsJson:key:)`, which succeeds when at least one signature verifies with it.
    /// With `allNeedToVerify` set to `true`, every key must have a valid signature, so use it to require a signature
    /// from each of several signers. With `false`, one key with a valid signature is enough. Signatures made with
    /// keys that are not in `keys` are not checked. See the "Verifying Multiple Signatures" article in the jose-swift
    /// documentation.
    ///
    /// This initializer supports different types for the `Key` parameter, including `Data`, and `KeyRepresentable`.
    /// The following types by default extend `KeyRepresentable` and can be used as the Key `JWK`, `SecKey`, `CryptoSwift.RSA`
    /// and CriptoKit EC Keys and Curve25519.
    /// When using `Data` as the key type, the `alg` (algorithm) field must be set in the header.
    ///
    /// - Parameters:
    ///   - jwsJson: The JSON-encoded JWS object as `Data`.
    ///   - keys: An array of cryptographic keys used for signing, each of which can be of type `KeyRepresentable`.
    ///   - allNeedToVerify: If `true`, every key must verify at least one signature; otherwise, at least one key must. Default is `false`.
    ///   - allowUnsecured: Accept tokens whose `alg` is `none`. Defaults to `false`, which never counts an unsecured signature entry as verified. See the "Unsecured Tokens" article in the jose-swift documentation.
    ///
    /// - Throws: An error if the verification process fails due to an invalid JWS format, missing key, or other issues.
    /// - Returns: `true` if every key (`allNeedToVerify` is `true`) or at least one key (`false`) verifies a signature.
    public static func verify<Key>(jwsJson: Data, keys: [Key], allNeedToVerify: Bool = false, allowUnsecured: Bool = false) throws -> Bool {
        if allNeedToVerify {
            return try keys.allSatisfy { try JWS.verify(jwsJson: jwsJson, key: $0, allowUnsecured: allowUnsecured) }
        } else {
            return try keys.contains { try JWS.verify(jwsJson: jwsJson, key: $0, allowUnsecured: allowUnsecured) }
        }
    }
    
    /// Verifies the signature of a JSON Web Signature (JWS) object when the payload is unencoded.
    ///
    /// This method handles JWS objects that have an unencoded payload, which is indicated by the `b64`
    /// header parameter set to `false`. It first checks if the JWS header specifies an unencoded payload,
    /// and then performs the verification accordingly.
    ///
    /// - Parameters:
    ///   - jwsString: The compact serialized JWS string.
    ///   - payload: The unencoded payload as `Data`.
    ///   - key: The cryptographic key used for signing, which can be of type `KeyRepresentable`.
    ///   - allowUnsecured: Accept tokens whose `alg` is `none`. Defaults to `false`, which refuses them with `JWSError.unsecuredJWSNotAllowed`. See the "Unsecured Tokens" article in the jose-swift documentation.
    ///
    /// - Throws: An error if the verification process fails due to an invalid JWS format, missing key, or other issues.
    /// - Returns: A Boolean value indicating whether the signature is valid (`true`) or not (`false`).
    public static func verify<Key>(jwsString: String, payload: Data, key: Key?, allowUnsecured: Bool = false) throws -> Bool {
        let components = CompactSerialization.parts(of: jwsString)
        guard components.count == 3 else {
            throw JWSError.invalidString
        }
        let header = try Base64URL.decode(components[0])
        guard try unencodedBase64Payload(header: header) else {
            return try JWS(jwsString: jwsString, parts: components, headerType: DefaultJWSHeaderImpl.self)
                .verify(key: key, allowUnsecured: allowUnsecured)
        }
        return try JWS(
            protectedHeaderData: header,
            data: payload,
            signature: try Base64URL.decode(components[2])
        ).verify(key: key, allowUnsecured: allowUnsecured)
    }
}

func decodeFullOrFlattenedJson<
    P: JWSRegisteredFieldsHeader, H: JWSRegisteredFieldsHeader
>(json: Data) throws -> JWSJson<P, H> {
    guard
        let completeJson = try? JSONDecoder()
            .decode(
                JWSJson<P, H>.self,
                from: json
    ) else {
        guard let flattened = try? JSONDecoder().decode(JWSJsonFlattened<P, H>.self, from: json) else {
            throw JWS.JWSError.couldNotDecodeCompleteJsonOrFlattened
        }
        return try flattened.fullJson()
    }
    return completeJson
}
