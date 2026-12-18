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

import Crypto
import _CryptoExtras
import CryptoKeys
@preconcurrency import CryptoSwift
import Foundation

struct RSASignatureParameters {
    enum Hash { case sha256, sha384, sha512 }

    let padding: _RSA.Signing.Padding
    let hash: Hash
    let isPKCS1: Bool

    init?(_ algorithm: SignatureAlgorithm) {
        switch algorithm {
        case .rsaPKCS1SHA256: (padding, hash, isPKCS1) = (.insecurePKCS1v1_5, .sha256, true)
        case .rsaPKCS1SHA384: (padding, hash, isPKCS1) = (.insecurePKCS1v1_5, .sha384, true)
        case .rsaPKCS1SHA512: (padding, hash, isPKCS1) = (.insecurePKCS1v1_5, .sha512, true)
        case .rsaPSSSHA256: (padding, hash, isPKCS1) = (.PSS, .sha256, false)
        case .rsaPSSSHA384: (padding, hash, isPKCS1) = (.PSS, .sha384, false)
        case .rsaPSSSHA512: (padding, hash, isPKCS1) = (.PSS, .sha512, false)
        default: return nil
        }
    }
}
