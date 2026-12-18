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

import CryptoKeys
import Foundation

extension JWK {
    /// The public part of the key, as its raw components, or `nil` for a symmetric key or a JWK without them.
    public var publicKeyMaterial: PublicKeyMaterial? {
        switch keyType {
        case .ellipticCurve:
            guard let curve, let x, let y else { return nil }
            return .ellipticCurve(curve: EllipticCurve(name: curve.rawValue), x: x, y: y)
        case .octetKeyPair:
            guard let curve, let x else { return nil }
            return .octetKeyPair(curve: EllipticCurve(name: curve.rawValue), x: x)
        case .rsa:
            guard let n, let e else { return nil }
            return .rsa(modulus: n, exponent: e)
        case .algorithmKeyPair:
            guard let algorithm, let pub else { return nil }
            return .algorithmKey(algorithm: SignatureAlgorithm(name: algorithm), publicKey: pub)
        case .octetSequence:
            return nil
        }
    }

    /// Creates the public JWK of a key's public part, or an `oct` JWK without `k` for a symmetric key.
    ///
    /// - Parameter publicKeyMaterial: The public part of the key, or `nil` for a symmetric key.
    /// - Throws: `JWK.Error.notSupported` when the key is on a curve that a JWK can't name.
    public init(publicKeyMaterial: PublicKeyMaterial?) throws {
        switch publicKeyMaterial {
        case let .ellipticCurve(curve, x, y):
            self.init(keyType: .ellipticCurve, curve: try Self.jwkCurve(curve), x: x, y: y)
        case let .octetKeyPair(curve, x):
            self.init(keyType: .octetKeyPair, curve: try Self.jwkCurve(curve), x: x)
        case let .rsa(modulus, exponent):
            self.init(keyType: .rsa, e: exponent, n: modulus)
        case let .algorithmKey(algorithm, publicKey):
            self.init(keyType: .algorithmKeyPair, algorithm: algorithm.name, pub: publicKey)
        case .none:
            self.init(keyType: .octetSequence)
        }
    }

    /// Creates the public JWK of a key that does its own cryptography, such as a hardware or KMS key whose private
    /// part can't be read.
    ///
    /// - Parameters:
    ///   - cryptographicKey: The key.
    ///   - keyID: The `kid` of the JWK.
    /// - Throws: `JWK.Error.notSupported` when the key is on a curve that a JWK can't name, or the error the key
    ///   throws when its public part can't be read.
    public init(cryptographicKey: some CryptographicKey, keyID: String? = nil) throws {
        try self.init(publicKeyMaterial: try cryptographicKey.publicKeyMaterial)
        self.keyID = keyID
    }

    private static func jwkCurve(_ curve: EllipticCurve) throws -> CryptographicCurve {
        guard let jwkCurve = CryptographicCurve(rawValue: curve.name) else { throw Error.notSupported }
        return jwkCurve
    }
}
