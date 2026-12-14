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

enum IntegratedEncryption {
    static func checkHeaders(
        alg: KeyManagementAlgorithm,
        protectedHeader: JWERegisteredFieldsHeader?,
        unprotectedHeader: JWERegisteredFieldsHeader?,
        recipientHeader: JWERegisteredFieldsHeader?
    ) throws {
        guard getEncoding(
            protectedHeader: protectedHeader,
            unprotectedHeader: unprotectedHeader,
            recipientHeader: recipientHeader
        ) == nil else {
            throw JWE.JWEError.headerParameterNotAllowed(name: "enc", alg: alg)
        }

        guard HPKEInputs.encapsulatedKey(
            protectedHeader: protectedHeader,
            unprotectedHeader: unprotectedHeader,
            recipientHeader: recipientHeader
        ) == nil else {
            throw JWE.JWEError.headerParameterNotAllowed(name: "ek", alg: alg)
        }
    }

    static func checkHasOneRecipient<R: JWERegisteredFieldsHeader>(
        recipientHeaders: [R?],
        protectedHeader: JWERegisteredFieldsHeader?,
        unprotectedHeader: JWERegisteredFieldsHeader?
    ) throws {
        _ = try algorithm(
            recipientHeaders: recipientHeaders,
            protectedHeader: protectedHeader,
            unprotectedHeader: unprotectedHeader
        )
    }

    static func algorithm<R: JWERegisteredFieldsHeader>(
        recipientHeaders: [R?],
        protectedHeader: JWERegisteredFieldsHeader?,
        unprotectedHeader: JWERegisteredFieldsHeader?
    ) throws -> KeyManagementAlgorithm? {
        let integrated = recipientHeaders.compactMap {
            getKeyAlgorithm(
                protectedHeader: protectedHeader,
                unprotectedHeader: unprotectedHeader,
                recipientHeader: $0
            )
        }.first { $0.isIntegratedEncryption }

        guard let integrated else { return nil }
        guard recipientHeaders.count == 1 else {
            throw JWE.JWEError.algorithmSupportsOnlyOneRecipient(alg: integrated)
        }
        return integrated
    }
}
