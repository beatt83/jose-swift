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

import Crypto
import _CryptoExtras
@preconcurrency import CryptoSwift
import Foundation
import JSONWebKey

/// `PBES2SHAKeyDerivation` provides methods to derive keys using the PBES2-HMAC-SHA algorithm.
struct PBES2SHAKeyDerivation {
    
    /// `PBES2SHAResult` represents the result of the PBES2-HMAC-SHA key derivation process.
    public struct PBES2SHAResult {
        /// The derived key.
        let derivedKey: Data
        /// The salt input used in the derivation.
        let input: Data
        /// The iteration count used in the derivation.
        let count: Int
    }
    
    /// Derives a key using the PBES2-HMAC-SHA algorithm with the specified parameters.
    /// - Parameters:
    ///   - password: The password to use for key derivation.
    ///   - saltInput: The salt input to use for key derivation.
    ///   - saltCount: The iteration count to use for key derivation.
    ///   - variant: The HMAC variant to use for key derivation.
    /// - Throws: An error if the key derivation fails or if the HMAC variant is unavailable.
    /// - Returns: A `PBES2SHAResult` object containing the derived key, salt input, and iteration count.
    public static func derive(
        password: Data,
        saltInput: Data,
        saltCount: Int,
        variant: CryptoSwift.HMAC.Variant
    ) throws -> PBES2SHAResult {
        guard saltCount > 0 else {
            throw CryptoError.invalidPBES2IterationCount(saltCount)
        }
        let keyLength: Int
        let hashFunction: KDF.Insecure.PBKDF2.HashFunction
        switch variant {
        case .sha2(.sha256):
            keyLength = 16
            hashFunction = .sha256
        case .sha2(.sha384):
            keyLength = 24
            hashFunction = .sha384
        case .sha2(.sha512):
            keyLength = 32
            hashFunction = .sha512
        default:
            throw CryptoError.unavailablePBES2ShaVariant
        }
        let derivedKey = try KDF.Insecure.PBKDF2.deriveKey(
            from: password,
            salt: saltInput,
            using: hashFunction,
            outputByteCount: keyLength,
            unsafeUncheckedRounds: saltCount
        ).withUnsafeBytes { Data($0) }
        
        return .init(
            derivedKey: derivedKey,
            input: saltInput,
            count: saltCount
        )
    }
}
