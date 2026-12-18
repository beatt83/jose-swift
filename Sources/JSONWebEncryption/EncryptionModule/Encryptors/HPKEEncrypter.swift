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

struct HPKEJWEEncryptor: JWEEncryptor {

    let supportedKeyManagmentAlgorithms: [KeyManagementAlgorithm] = [
        .hpke0,
        .hpke1,
        .hpke2,
        .hpke3,
        .hpke4,
        .hpke7,
        .hpke0KE,
        .hpke1KE,
        .hpke2KE,
        .hpke3KE,
        .hpke7KE
    ]

    let supportedContentEncryptionAlgorithms: [ContentEncryptionAlgorithm] = [
        .a128GCM,
        .a192GCM,
        .a256GCM,
        .a128CBCHS256,
        .a192CBCHS384,
        .a256CBCHS512,
        .c20P,
        .xC20P
    ]

    func encrypt<
        P: JWERegisteredFieldsHeader,
        U: JWERegisteredFieldsHeader,
        R: JWERegisteredFieldsHeader
    >(
        payload: Data,
        senderKey: KeyRepresentable?,
        recipientKey: KeyRepresentable?,
        protectedHeader: P?,
        unprotectedHeader: U?,
        recipientHeader: R?,
        cek: Data?,
        initializationVector: Data?,
        additionalAuthenticationData: Data?,
        password: Data?,
        saltLength: Int?,
        iterationCount: Int?,
        ephemeralKey: JWK?,
        hasMultiRecipients: Bool,
        hpkeParameters: HPKEParameters?
    ) throws -> JWEParts<P, R> {
        guard let alg = getKeyAlgorithm(
            protectedHeader: protectedHeader,
            unprotectedHeader: unprotectedHeader,
            recipientHeader: recipientHeader
        ) else {
            throw JWE.JWEError.missingKeyAlgorithm
        }

        guard !alg.isIntegratedEncryption else {
            return try encryptIntegrated(
                alg: alg,
                payload: payload,
                recipientKey: recipientKey,
                protectedHeader: protectedHeader,
                unprotectedHeader: unprotectedHeader,
                recipientHeader: recipientHeader,
                additionalAuthenticationData: additionalAuthenticationData,
                hasMultiRecipients: hasMultiRecipients,
                hpkeParameters: hpkeParameters
            )
        }

        guard let enc = getEncoding(
            protectedHeader: protectedHeader,
            unprotectedHeader: unprotectedHeader,
            recipientHeader: recipientHeader
        ) else {
            throw JWE.JWEError.missingContentEncryptionAlgorithm
        }

        guard isSupported(
            protectedHeader: protectedHeader,
            unprotectedHeader: unprotectedHeader,
            recipientHeader: recipientHeader,
            supportedKeyAlgorithms: supportedKeyManagmentAlgorithms,
            supportedContentEncryptionAlgorithms: supportedContentEncryptionAlgorithms
        ) else {
            throw JWE.JWEError.encryptionNotSupported(
                alg: alg,
                enc: enc,
                supportedAlgs: supportedKeyManagmentAlgorithms,
                supportedEnc: supportedContentEncryptionAlgorithms
            )
        }

        guard let recipientKey else {
            throw JWE.JWEError.missingRecipientKey
        }

        let presharedKey = try HPKEInputs.presharedKey(
            parameters: hpkeParameters,
            presharedKeyID: HPKEInputs.presharedKeyID(
                protectedHeader: protectedHeader,
                unprotectedHeader: unprotectedHeader,
                recipientHeader: recipientHeader
            )
        )

        let cek = try cek ?? enc.encryptor.generateCEK()
        let sealedKey = try HPKEEncryption(algorithm: alg).seal(
            cek,
            to: try recipientKey.jwk,
            info: HPKEInputs.keyEncryptionInfo(enc: enc, recipientExtraInfo: hpkeParameters?.info ?? Data()),
            presharedKey: presharedKey?.key,
            presharedKeyID: presharedKey?.id
        )

        var finalProtectedHeader = protectedHeader
        var finalRecipientHeader = recipientHeader
        if hasMultiRecipients {
            var header = recipientHeader ?? R.init()
            header.encapsulatedKey = sealedKey.encapsulatedKey
            finalRecipientHeader = header
        } else {
            var header = protectedHeader ?? P.init()
            header.encapsulatedKey = sealedKey.encapsulatedKey
            finalProtectedHeader = header
        }

        let contentIv = try initializationVector
        ?? enc.encryptor.generateInitializationVector()
        let (protectedHeaderData, aad) = try AAD.encodedHeaderAndAAD(header: finalProtectedHeader, aad: additionalAuthenticationData)

        let finalPayload: Data
        if let compressAlg = getContentCompressionAlg(
            protectedHeader: protectedHeader,
            unprotectedHeader: unprotectedHeader,
            recipientHeader: recipientHeader
        ) {
            finalPayload = try compressAlg.compressor.compress(input: payload)
        } else {
            finalPayload = payload
        }

        let encryption = try enc.encryptor.encrypt(
            payload: finalPayload,
            using: cek,
            arguments: [
                .initializationVector(contentIv),
                .additionalAuthenticationData(aad)
            ]
        )

        var parts = JWEParts<P, R>(
            protectedHeader: finalProtectedHeader,
            recipientHeader: finalRecipientHeader
            ?? finalProtectedHeader.map { R.init(from: $0) }
            ?? R.init(),
            cipherText: encryption.cipher,
            encryptedKey: sealedKey.ciphertext,
            additionalAuthenticationData: aad,
            initializationVector: contentIv,
            authenticationTag: encryption.authenticationData
        )
        parts.protectedHeaderData = protectedHeaderData
        return parts
    }

    private func encryptIntegrated<
        P: JWERegisteredFieldsHeader,
        U: JWERegisteredFieldsHeader,
        R: JWERegisteredFieldsHeader
    >(
        alg: KeyManagementAlgorithm,
        payload: Data,
        recipientKey: KeyRepresentable?,
        protectedHeader: P?,
        unprotectedHeader: U?,
        recipientHeader: R?,
        additionalAuthenticationData: Data?,
        hasMultiRecipients: Bool,
        hpkeParameters: HPKEParameters?
    ) throws -> JWEParts<P, R> {
        guard !hasMultiRecipients else {
            throw JWE.JWEError.algorithmSupportsOnlyOneRecipient(alg: alg)
        }

        try IntegratedEncryption.checkHeaders(
            alg: alg,
            protectedHeader: protectedHeader,
            unprotectedHeader: unprotectedHeader,
            recipientHeader: recipientHeader
        )

        guard let recipientKey else {
            throw JWE.JWEError.missingRecipientKey
        }

        var finalProtectedHeader = protectedHeader ?? P.init()
        var finalRecipientHeader = recipientHeader
        if finalProtectedHeader.keyManagementAlgorithm != alg {
            finalProtectedHeader.keyManagementAlgorithm = alg
            finalRecipientHeader?.keyManagementAlgorithm = nil
        }

        let presharedKey = try HPKEInputs.presharedKey(
            parameters: hpkeParameters,
            presharedKeyID: HPKEInputs.presharedKeyID(
                protectedHeader: protectedHeader,
                unprotectedHeader: unprotectedHeader,
                recipientHeader: recipientHeader
            )
        )
        if let presharedKey, finalProtectedHeader.presharedKeyID != presharedKey.id {
            finalProtectedHeader.presharedKeyID = presharedKey.id
            finalRecipientHeader?.presharedKeyID = nil
        }

        let (protectedHeaderData, aad) = try AAD.encodedHeaderAndAAD(header: finalProtectedHeader, aad: additionalAuthenticationData)

        let finalPayload: Data
        if let compressAlg = getContentCompressionAlg(
            protectedHeader: protectedHeader,
            unprotectedHeader: unprotectedHeader,
            recipientHeader: recipientHeader
        ) {
            finalPayload = try compressAlg.compressor.compress(input: payload)
        } else {
            finalPayload = payload
        }

        let sealed = try HPKEEncryption(algorithm: alg).seal(
            finalPayload,
            to: try recipientKey.jwk,
            info: hpkeParameters?.info ?? Data(),
            additionalAuthenticatedData: aad,
            presharedKey: presharedKey?.key,
            presharedKeyID: presharedKey?.id
        )

        var parts = JWEParts<P, R>(
            protectedHeader: finalProtectedHeader,
            recipientHeader: finalRecipientHeader ?? R.init(from: finalProtectedHeader),
            cipherText: sealed.ciphertext,
            encryptedKey: sealed.encapsulatedKey,
            additionalAuthenticationData: aad,
            initializationVector: nil,
            authenticationTag: nil
        )
        parts.protectedHeaderData = protectedHeaderData
        return parts
    }
}
