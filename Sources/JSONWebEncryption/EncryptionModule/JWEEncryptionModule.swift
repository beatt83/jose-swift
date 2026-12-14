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

/// `JWEEncryptionProvider` represents an encryption provider for JSON Web Encryption (JWE) with a specific algorithm family.
public struct JWEEncryptionProvider: Sendable, Hashable {
    /// The family of key management algorithm.
    public let family: KeyManagementAlgorithm.Family
    
    /// Encryptor conforming to the specified key management algorithm family.
    let encryptor: JWEEncryptor
    
    /// Decryptor conforming to the specified key management algorithm family.
    let decryptor: JWEDecryptor
    
    /// Initializes a new encryption provider with specified algorithm family, encryptor, and decryptor.
    /// - Parameters:
    ///   - family: The family of key management algorithms.
    ///   - encryptor: The encryptor instance.
    ///   - decryptor: The decryptor instance.
    public init(
        family: KeyManagementAlgorithm.Family,
        encryptor: JWEEncryptor,
        decryptor: JWEDecryptor
    ) {
        self.family = family
        self.encryptor = encryptor
        self.decryptor = decryptor
    }
    
    /// Determines if the provider supports a given key management algorithm.
    /// - Parameter alg: The key management algorithm to check.
    /// - Returns: `true` if the provider supports the algorithm, otherwise `false`.
    public func supportsKeyAlgorithm(_ alg: KeyManagementAlgorithm) -> Bool {
        alg.family == family
    }
    
    public func hash(into hasher: inout Hasher) {
        hasher.combine(family.rawValue)
    }
    
    public static func == (lhs: JWEEncryptionProvider, rhs: JWEEncryptionProvider) -> Bool {
        lhs.family == rhs.family
    }
}

/// `JWEEncryptionModule` manages a collection of `JWEEncryptionProvider` instances and provides encryption and decryption functionalities.
public struct JWEEncryptionModule: Sendable {
    /// A set of registered encryption providers.
    public let registeredEncryptions: Set<JWEEncryptionProvider>
    
    /// Multi-encryptor for handling multiple encryption operations.
    public let multiEncryptor: JWEMultiEncryptor
    
    /// Multi-decryptor for handling multiple decryption operations.
    public let multiDecryptor: JWEMultiDecryptor
    
    /// Returns an encryptor for a given key management algorithm.
    /// - Parameter alg: The key management algorithm.
    /// - Throws: `JWE.JWEError.unsupportedEncryption` if no encryptor supports the algorithm.
    /// - Returns: The corresponding `JWEEncryptor`.
    func encryptor(alg: KeyManagementAlgorithm) throws -> JWEEncryptor {
        guard
            let provider = registeredEncryptions.first(where: { $0.supportsKeyAlgorithm(alg) })
        else {
            throw JWE.JWEError.unsupportedEncryption(alg: alg)
        }
        return provider.encryptor
    }
    
    /// Returns a decryptor for a given key management algorithm.
    /// - Parameter alg: The key management algorithm.
    /// - Throws: `JWE.JWEError.unsupportedEncryption` if no decryptor supports the algorithm.
    /// - Returns: The corresponding `JWEDecryptor`.
    func decryptor(alg: KeyManagementAlgorithm) throws -> JWEDecryptor {
        guard
            let provider = registeredEncryptions.first(where: { $0.supportsKeyAlgorithm(alg) })
        else {
            throw JWE.JWEError.unsupportedEncryption(alg: alg)
        }
        return provider.decryptor
    }
}

extension JWEEncryptionModule {
    /// The largest PBES2 iteration count (`p2c`) accepted when decrypting, unless changed with
    /// `withPBES2MaximumIterationCount(_:)`.
    ///
    /// The iteration count is chosen by whoever created the JWE, and each iteration costs CPU time when decrypting.
    /// See the "Password-Based Encryption Limits" article in the jose-swift documentation.
    public static let defaultPBES2MaximumIterationCount = 300_000

    /// Returns a copy of this module whose PBES2 decryptor accepts iteration counts (`p2c`) up to `maximum`.
    ///
    /// Raise the maximum only as far as the senders you trust require, and lower it when you control them.
    /// Install the returned module to apply it:
    ///
    /// ```swift
    /// JWE.encryptionModuleContainer.setEncryptionModule(
    ///     .default.withPBES2MaximumIterationCount(600_000)
    /// )
    /// ```
    ///
    /// - Parameter maximum: The largest iteration count accepted. Iteration counts below 1 are always refused.
    /// - Returns: A module with the same providers, where PBES2 decryption uses the new maximum.
    public func withPBES2MaximumIterationCount(_ maximum: Int) -> JWEEncryptionModule {
        let encryptor = registeredEncryptions.first { $0.family == .pbes2 }?.encryptor ?? PasswordBasedJWEEncryptor()
        var providers = registeredEncryptions.filter { $0.family != .pbes2 }
        providers.insert(.init(
            family: .pbes2,
            encryptor: encryptor,
            decryptor: PasswordBasedJWEDecryptor(maximumIterationCount: maximum)
        ))
        return .init(registeredEncryptions: providers, multiEncryptor: multiEncryptor, multiDecryptor: multiDecryptor)
    }

    /// The default `JWEEncryptionModule` instance with a predefined set of encryption providers.
    public static let `default`: JWEEncryptionModule = .init(
        registeredEncryptions: Set(
            [
                .init(
                    family: .aes,
                    encryptor: AESJWEEncryptor(),
                    decryptor: AESJWEDecryptor()
                ),
                .init(
                    family: .direct,
                    encryptor: DirectJWEEncryptor(),
                    decryptor: DirectJWEDecryptor()
                ),
                .init(
                    family: .ecdh1pu,
                    encryptor: ECDH1PUJWEEncryptor(),
                    decryptor: ECDH1PUJWEDecryptor()
                ),
                .init(
                    family: .ecdhes,
                    encryptor: ECDHJWEEncryptor(),
                    decryptor: ECDHJWEDecryptor()
                ),
                .init(
                    family: .rsa,
                    encryptor: RSAJWEEncryptor(),
                    decryptor: RSAJWEDecryptor()
                ),
                .init(
                    family: .hpke,
                    encryptor: HPKEJWEEncryptor(),
                    decryptor: HPKEJWEDecryptor()
                ),
                .init(
                    family: .aes,
                    encryptor: AESJWEEncryptor(),
                    decryptor: AESJWEDecryptor()
                ),
                .init(
                    family: .pbes2,
                    encryptor: PasswordBasedJWEEncryptor(),
                    decryptor: PasswordBasedJWEDecryptor()
                )
            ]
        ),
        multiEncryptor: MultiEncryptor(),
        multiDecryptor: MultiDecryptor()
    )
    
    /// The default `JWEEncryptionModule` instance with a predefined set of encryption providers, were ECDH-1PU and ECDH-ES
    /// use a master ephemeral key for multiple recipients.
    public static let defaultWithMasterEphemeralKey: JWEEncryptionModule = .init(
        registeredEncryptions: Set(
            [
                .init(
                    family: .aes,
                    encryptor: AESJWEEncryptor(),
                    decryptor: AESJWEDecryptor()
                ),
                .init(
                    family: .direct,
                    encryptor: DirectJWEEncryptor(),
                    decryptor: DirectJWEDecryptor()
                ),
                .init(
                    family: .ecdh1pu,
                    encryptor: ECDH1PUJWEEncryptor(masterEphemeralKey: true),
                    decryptor: ECDH1PUJWEDecryptor()
                ),
                .init(
                    family: .ecdhes,
                    encryptor: ECDHJWEEncryptor(masterEphemeralKey: true),
                    decryptor: ECDHJWEDecryptor()
                ),
                .init(
                    family: .rsa,
                    encryptor: RSAJWEEncryptor(),
                    decryptor: RSAJWEDecryptor()
                ),
                .init(
                    family: .hpke,
                    encryptor: HPKEJWEEncryptor(),
                    decryptor: HPKEJWEDecryptor()
                ),
                .init(
                    family: .aes,
                    encryptor: AESJWEEncryptor(),
                    decryptor: AESJWEDecryptor()
                ),
            ]
        ),
        multiEncryptor: MultiEncryptor(),
        multiDecryptor: MultiDecryptor()
    )
}
