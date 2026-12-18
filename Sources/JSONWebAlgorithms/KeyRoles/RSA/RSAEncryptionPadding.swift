/*
 * Copyright 2026 Gonçalo Frade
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

import _CryptoExtras
import CryptoKeys

enum RSAEncryptionPadding {
    static func padding(for algorithm: KeyEncryptionAlgorithm) -> _RSA.Encryption.Padding? {
        switch algorithm {
        case .rsaPKCS1: return ._WEAK_AND_INSECURE_PKCS_V1_5
        case .rsaOAEPSHA1: return .PKCS1_OAEP
        case .rsaOAEPSHA256: return .PKCS1_OAEP_SHA256
        default: return nil
        }
    }
}
