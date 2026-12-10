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

@preconcurrency import CryptoSwift
import Foundation

/// Builds the `CryptoSwift.RSA` key used by the RSA signers, verifiers and key unwrappers from
/// the components of a JWK.
///
/// A private exponent `d` is valid when `e * d` is congruent to 1 modulo `p - 1` and modulo
/// `q - 1`. Many of them exist for the same key: swift-crypto, OpenSSL and Security use the
/// inverse of `e` modulo `lcm(p - 1, q - 1)`, CryptoSwift uses the inverse of `e` modulo
/// `(p - 1) * (q - 1)` and rejects any other value with `RSA.Error.invalidPrimes`.
///
/// When the primes are provided this function checks that `d` is a valid private exponent and
/// then gives CryptoSwift the value it expects. Both exponents produce the same signatures and
/// decrypt the same messages, the JWK is not changed.
///
/// - Parameters:
///   - n: The modulus.
///   - e: The public exponent.
///   - d: The private exponent, `nil` for a public key.
///   - p: The first prime factor, when known.
///   - q: The second prime factor, when known.
/// - Throws: `RSA.Error.invalidPrimes` if `n` is not `p * q` or `d` is not a private exponent for
///   the primes.
/// - Returns: The key, with its primes when `d`, `p` and `q` were all provided.
func makeRSAKey(n: Data, e: Data, d: Data?, p: Data?, q: Data?) throws -> RSA {
    let modulus = BigUInteger(n)
    let publicExponent = BigUInteger(e)

    guard let d, let p, let q else {
        return RSA(n: modulus, e: publicExponent, d: d.map { BigUInteger($0) })
    }

    let privateExponent = BigUInteger(d)
    let prime1 = BigUInteger(p)
    let prime2 = BigUInteger(q)

    guard
        prime1 > 1,
        prime2 > 1,
        (publicExponent * privateExponent) % (prime1 - 1) == 1 % (prime1 - 1),
        (publicExponent * privateExponent) % (prime2 - 1) == 1 % (prime2 - 1),
        let expectedByCryptoSwift = publicExponent.inverse((prime1 - 1) * (prime2 - 1))
    else {
        throw RSA.Error.invalidPrimes
    }

    return try RSA(n: modulus, e: publicExponent, d: expectedByCryptoSwift, p: prime1, q: prime2)
}
