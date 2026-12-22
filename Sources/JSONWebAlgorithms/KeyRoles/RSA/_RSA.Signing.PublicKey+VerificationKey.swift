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

/// An RSA public key verifies RS256/384/512 and PS256/384/512 without being converted to a JWK.
extension _RSA.Signing.PublicKey: VerificationKey {
    /// The key's modulus length, in bytes.
    public var parameter: KeyParameter? { .rsa(modulusLength: (keySizeInBits + 7) / 8) }

    /// The modulus and exponent.
    public var material: PublicKeyMaterial {
        get throws {
            let jwk = try self.jwk
            guard let n = jwk.n, let e = jwk.e else { throw CryptoError.notValidPublicKey }
            return .rsa(modulus: n, exponent: e)
        }
    }

    /// Whether `algorithm` is RSASSA-PKCS1-v1_5 or RSASSA-PSS.
    public func supports(_ algorithm: SignatureAlgorithm) -> Bool {
        RSASignatureParameters(algorithm) != nil
    }

    /// Verifies with swift-crypto.
    public func verify(_ signature: Data, for message: Data, using algorithm: SignatureAlgorithm) throws -> Bool {
        guard let parameters = RSASignatureParameters(algorithm) else { throw CryptoError.notValidPublicKey }
        if parameters.isPKCS1, signature.count != (keySizeInBits + 7) / 8 {
            throw RSA.Error.invalidSignatureLength
        }
        let rsaSignature = _RSA.Signing.RSASignature(rawRepresentation: signature)
        switch parameters.hash {
        case .sha256: return isValidSignature(rsaSignature, for: SHA256.hash(data: message), padding: parameters.padding)
        case .sha384: return isValidSignature(rsaSignature, for: SHA384.hash(data: message), padding: parameters.padding)
        case .sha512: return isValidSignature(rsaSignature, for: SHA512.hash(data: message), padding: parameters.padding)
        }
    }
}
