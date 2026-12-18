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

struct HPKEJWEDecryptor: JWEDecryptor {

    let supportedKeyManagementAlgorithms: [KeyManagementAlgorithm] = [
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

    func decrypt<
        P: JWERegisteredFieldsHeader,
        U: JWERegisteredFieldsHeader,
        R: JWERegisteredFieldsHeader
    >(
        protectedHeader: P?,
        unprotectedHeader: U?,
        cipher: Data,
        recipientHeader: R?,
        encryptedKey: Data?,
        initializationVector: Data?,
        authenticationTag: Data?,
        additionalAuthenticationData: Data?,
        senderKey: KeyRepresentable?,
        recipientKey: KeyRepresentable?,
        password: Data?,
        hpkeParameters: HPKEParameters?
    ) throws -> Data {
        guard let alg = getKeyAlgorithm(
            protectedHeader: protectedHeader,
            unprotectedHeader: unprotectedHeader,
            recipientHeader: recipientHeader
        ) else {
            throw JWE.JWEError.missingKeyAlgorithm
        }

        guard !alg.isIntegratedEncryption else {
            return try decryptIntegrated(
                alg: alg,
                protectedHeader: protectedHeader,
                unprotectedHeader: unprotectedHeader,
                cipher: cipher,
                recipientHeader: recipientHeader,
                encryptedKey: encryptedKey,
                initializationVector: initializationVector,
                authenticationTag: authenticationTag,
                additionalAuthenticationData: additionalAuthenticationData,
                recipientKey: recipientKey,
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
            supportedKeyAlgorithms: supportedKeyManagementAlgorithms,
            supportedContentEncryptionAlgorithms: supportedContentEncryptionAlgorithms
        ) else {
            throw JWE.JWEError.decryptionNotSupported(
                alg: alg,
                enc: enc,
                supportedAlgs: supportedKeyManagementAlgorithms,
                supportedEnc: supportedContentEncryptionAlgorithms
            )
        }

        guard let encapsulatedKey = HPKEInputs.encapsulatedKey(
            protectedHeader: protectedHeader,
            unprotectedHeader: unprotectedHeader,
            recipientHeader: recipientHeader
        ), !encapsulatedKey.isEmpty else {
            throw JWE.JWEError.missingEncapsulatedKey
        }

        guard let encryptedKey, !encryptedKey.isEmpty else {
            throw JWE.JWEError.missingEncryptedKey
        }

        guard let contentIv = initializationVector else {
            throw JWE.JWEError.missingContentIV
        }

        guard let contentTag = authenticationTag else {
            throw JWE.JWEError.missingContentAuthenticationTag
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

        let cek = try HPKEEncryption(algorithm: alg).open(
            encryptedKey,
            encapsulatedKey: encapsulatedKey,
            using: try prepareSingleRecipientDecryptionJWK(key: recipientKey),
            info: HPKEInputs.keyEncryptionInfo(enc: enc, recipientExtraInfo: hpkeParameters?.info ?? Data()),
            presharedKey: presharedKey?.key,
            presharedKeyID: presharedKey?.id
        )

        let aad = try AAD.computeAAD(header: protectedHeader, aad: additionalAuthenticationData)
        let payload = try enc.decryptor.decrypt(
            cipher: cipher,
            using: cek,
            arguments: [
                .initializationVector(contentIv),
                .authenticationTag(contentTag),
                .additionalAuthenticationData(aad)
            ]
        )

        return try getContentCompressionAlg(
            protectedHeader: protectedHeader,
            unprotectedHeader: unprotectedHeader,
            recipientHeader: recipientHeader
        )?.decompressor.decompress(input: payload) ?? payload
    }

    private func decryptIntegrated<
        P: JWERegisteredFieldsHeader,
        U: JWERegisteredFieldsHeader,
        R: JWERegisteredFieldsHeader
    >(
        alg: KeyManagementAlgorithm,
        protectedHeader: P?,
        unprotectedHeader: U?,
        cipher: Data,
        recipientHeader: R?,
        encryptedKey: Data?,
        initializationVector: Data?,
        authenticationTag: Data?,
        additionalAuthenticationData: Data?,
        recipientKey: KeyRepresentable?,
        hpkeParameters: HPKEParameters?
    ) throws -> Data {
        guard protectedHeader?.keyManagementAlgorithm == alg else {
            throw JWE.JWEError.headerParameterMustBeProtected(name: "alg", alg: alg)
        }

        let presharedKeyID = HPKEInputs.presharedKeyID(
            protectedHeader: protectedHeader,
            unprotectedHeader: unprotectedHeader,
            recipientHeader: recipientHeader
        )
        guard protectedHeader?.presharedKeyID == presharedKeyID else {
            throw JWE.JWEError.headerParameterMustBeProtected(name: "psk_id", alg: alg)
        }
        let presharedKey = try HPKEInputs.presharedKey(parameters: hpkeParameters, presharedKeyID: presharedKeyID)

        try IntegratedEncryption.checkHeaders(
            alg: alg,
            protectedHeader: protectedHeader,
            unprotectedHeader: unprotectedHeader,
            recipientHeader: recipientHeader
        )

        guard (initializationVector ?? Data()).isEmpty, (authenticationTag ?? Data()).isEmpty else {
            throw JWE.JWEError.unexpectedInitializationVectorOrAuthenticationTag(alg: alg)
        }

        guard let encapsulatedKey = encryptedKey, !encapsulatedKey.isEmpty else {
            throw JWE.JWEError.missingEncryptedKey
        }

        guard let recipientKey else {
            throw JWE.JWEError.missingRecipientKey
        }

        let aad = try AAD.computeAAD(header: protectedHeader, aad: additionalAuthenticationData)
        let payload = try HPKEEncryption(algorithm: alg).open(
            cipher,
            encapsulatedKey: encapsulatedKey,
            using: try prepareSingleRecipientDecryptionJWK(key: recipientKey),
            info: hpkeParameters?.info ?? Data(),
            additionalAuthenticatedData: aad,
            presharedKey: presharedKey?.key,
            presharedKeyID: presharedKey?.id
        )

        return try getContentCompressionAlg(
            protectedHeader: protectedHeader,
            unprotectedHeader: unprotectedHeader,
            recipientHeader: recipientHeader
        )?.decompressor.decompress(input: payload) ?? payload
    }
}
