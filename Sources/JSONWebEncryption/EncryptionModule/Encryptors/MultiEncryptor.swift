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

struct MultiEncryptor: JWEMultiEncryptor {
    func encrypt<
        P: JWERegisteredFieldsHeader,
        U: JWERegisteredFieldsHeader,
        R: JWERegisteredFieldsHeader
    >(
        payload: Data,
        senderKey: JWK?,
        recipients: [(header: R?, key: JWK)],
        protectedHeader: P?,
        unprotectedHeader: U?,
        cek: Data?,
        initializationVector: Data?,
        additionalAuthenticationData: Data?,
        password: Data?,
        saltLength: Int?,
        iterationCount: Int?,
        hpkeParameters: HPKEParameters?
    ) throws -> [JWEParts<P, R>] {
        guard !recipients.isEmpty else {
            throw JWE.JWEError.noRecipients
        }

        if let integrated = try IntegratedEncryption.algorithm(
            recipientHeaders: recipients.map(\.header),
            protectedHeader: protectedHeader,
            unprotectedHeader: unprotectedHeader
        ) {
            return [
                try JWE
                    .encryptionModuleContainer
                    .encryptionModule
                    .encryptor(alg: integrated)
                    .encrypt(
                        payload: payload,
                        senderKey: senderKey,
                        recipientKey: recipients[0].key,
                        protectedHeader: protectedHeader,
                        unprotectedHeader: unprotectedHeader,
                        recipientHeader: recipients[0].header,
                        cek: nil,
                        initializationVector: nil,
                        additionalAuthenticationData: additionalAuthenticationData,
                        password: password,
                        saltLength: saltLength,
                        iterationCount: iterationCount,
                        ephemeralKey: nil,
                        hasMultiRecipients: false,
                        hpkeParameters: hpkeParameters
                    )
            ]
        }

        guard let enc = getEncoding(
            protectedHeader: protectedHeader,
            unprotectedHeader: unprotectedHeader,
            recipientHeader: nil
        ) else {
            throw JWE.JWEError.missingContentEncryptionAlgorithm
        }
        
        let cek = try enc.encryptor.generateCEK()
        var recipients = recipients
        let firstRecipient = recipients.removeFirst()
        
        guard let alg = getKeyAlgorithm(
            protectedHeader: protectedHeader,
            unprotectedHeader: unprotectedHeader,
            recipientHeader: firstRecipient.header
        ) else {
            throw JWE.JWEError.missingKeyAlgorithm
        }
        
        let firstEncryption = try JWE
            .encryptionModuleContainer
            .encryptionModule
            .encryptor(alg: alg)
            .encrypt(
                payload: payload,
                senderKey: senderKey,
                recipientKey: firstRecipient.key,
                protectedHeader: protectedHeader,
                unprotectedHeader: unprotectedHeader,
                recipientHeader: firstRecipient.header ?? R.init(from: firstRecipient.key),
                cek: cek,
                initializationVector: initializationVector,
                additionalAuthenticationData: additionalAuthenticationData,
                password: password,
                saltLength: saltLength,
                iterationCount: iterationCount,
                ephemeralKey: nil,
                hasMultiRecipients: true,
                hpkeParameters: hpkeParameters
            )
        
        return try [firstEncryption] + recipients.map { recipientHeader, key in
            guard let alg = getKeyAlgorithm(
                protectedHeader: firstEncryption.protectedHeader,
                unprotectedHeader: unprotectedHeader,
                recipientHeader: recipientHeader
            ) else {
                throw JWE.JWEError.missingKeyAlgorithm
            }
            
            var encryptor = try JWE
                .encryptionModuleContainer
                .encryptionModule
                .encryptor(alg: alg)
            
            if
                var ecdh1PU = encryptor as? ECDH1PUJWEEncryptor,
                let initializationVector = firstEncryption.initializationVector,
                let authenticationTag = firstEncryption.authenticationTag
            {
                ecdh1PU.messageContent = (initializationVector, firstEncryption.cipherText, authenticationTag)
                encryptor = ecdh1PU
            }
            
            return try encryptor
                .encrypt(
                    payload: payload,
                    senderKey: senderKey,
                    recipientKey: key,
                    protectedHeader: firstEncryption.protectedHeader,
                    unprotectedHeader: unprotectedHeader,
                    recipientHeader: recipientHeader ?? R.init(from: key),
                    cek: cek,
                    initializationVector: initializationVector,
                    additionalAuthenticationData: additionalAuthenticationData,
                    password: password,
                    saltLength: saltLength,
                    iterationCount: iterationCount,
                    ephemeralKey: firstEncryption.ephemeralKey,
                    hasMultiRecipients: true,
                    hpkeParameters: hpkeParameters
                )
        }
    }
}
