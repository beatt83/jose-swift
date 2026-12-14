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

enum HPKEInputs {
    static func keyEncryptionInfo(enc: ContentEncryptionAlgorithm, recipientExtraInfo: Data = Data()) -> Data {
        Data("JOSE-HPKE rcpt".utf8) + [0xFF] + Data(enc.rawValue.utf8) + [0xFF] + recipientExtraInfo
    }

    static func encapsulatedKey(
        protectedHeader: JWERegisteredFieldsHeader?,
        unprotectedHeader: JWERegisteredFieldsHeader?,
        recipientHeader: JWERegisteredFieldsHeader?
    ) -> Data? {
        recipientHeader?.encapsulatedKey
        ?? protectedHeader?.encapsulatedKey
        ?? unprotectedHeader?.encapsulatedKey
    }

    static func presharedKeyID(
        protectedHeader: JWERegisteredFieldsHeader?,
        unprotectedHeader: JWERegisteredFieldsHeader?,
        recipientHeader: JWERegisteredFieldsHeader?
    ) -> Data? {
        recipientHeader?.presharedKeyID
        ?? protectedHeader?.presharedKeyID
        ?? unprotectedHeader?.presharedKeyID
    }

    static func presharedKey(
        parameters: HPKEParameters?,
        presharedKeyID: Data?
    ) throws -> (key: Data, id: Data)? {
        switch (parameters?.presharedKey, presharedKeyID) {
        case (nil, nil):
            return nil
        case (nil, .some):
            throw JWE.JWEError.missingPresharedKey
        case (.some, nil):
            throw JWE.JWEError.missingPresharedKeyID
        case let (.some(key), .some(id)):
            return (key, id)
        }
    }
}
