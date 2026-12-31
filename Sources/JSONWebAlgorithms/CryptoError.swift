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

#if canImport(CommonCrypto)
import CommonCrypto
#endif
import Foundation

/// `CryptoError` is an enumeration representing various errors that can occur in cryptographic operations.
public enum CryptoError: LocalizedError {
    /// Error indicating that the initialization vector is missing for an operation that requires it.
    case missingInitializationVector

    /// Error indicating that the authentication tag is missing for an operation that requires it.
    case missingAuthenticationTag

    /// Error indicating that additional authenticated data is missing for an operation that requires it.
    case missingAdditionalAuthenticatingData

    /// Error indicating that the octet sequence key is missing.
    case missingOctetSequenceKey

    /// Error indicating that the PBES2 salt input or salt count is missing for PBES2 operations.
    case missingPBS2SaltInputOrCount

    /// Error indicating that the size of the initialization vector is incorrect.
    /// - Parameter sizeInBits: The size of the IV in bits.
    case initializationVectorWrongSize(sizeInBits: Int)

    /// Error indicating that decryption failed because the authentication tag does not match.
    case decryptionFailedAuthenticationTagDoesntMatch

    /// Error indicating that unwrapping of an RSA key failed.
    case failedRSAKeyUnwrap

    /// Error indicating that a specified SHA variant for PBES2 is not available or unsupported.
    case unavailablePBES2ShaVariant

    /// Error indicating that a PBES2 iteration count is lower than 1.
    case invalidPBES2IterationCount(Int)

    /// Error indicating that an RSA key is invalid.
    case invalidRSAKey

    /// Error indicating that the provided key is not a valid private key.
    case notValidPrivateKey

    /// Error indicating that the provided key is not a valid public key.
    case notValidPublicKey

    /// Error indicating that the specified algorithm is not supported.
    /// - Parameter alg: The algorithm that is not supported.
    case algorithmNotSupported(alg: String)

    /// Error related to the underlying security layer, potentially including an internal status and error.
    /// - Parameters:
    ///   - internalStatus: Optional internal status code.
    ///   - internalError: Optional internal error.
    case securityLayerError(internalStatus: Int?, internalError: Error?)

    /// Error indicating that a signature is invalid.
    case invalidSignature

    /// Error indicating that required arguments are missing for an operation.
    /// - Parameter arguments: The names of the missing arguments.
    case missingArguments([String])

    /// Error indicating that key generation is not possible for the specified type and curve.
    /// - Parameters:
    ///   - type: The key type.
    ///   - curve: Optional curve name, if applicable.
    case cannotGenerateKeyForTypeAndCurve(type: String, curve: String?)
    
    case keyFormatNotSupported(format: String, supportedFormats: [String])

    /// Error indicating that the algorithm exists in this library but the operating system version running it does not provide it.
    /// ML-DSA needs iOS 26, macOS 26, watchOS 26, tvOS 26 or visionOS 26 on Apple platforms.
    /// HPKE needs iOS 17, macOS 14, watchOS 10, tvOS 17 or visionOS 1 on Apple platforms.
    /// - Parameter alg: The algorithm that is not available.
    case algorithmNotAvailableOnThisOSVersion(alg: String)

    /// Error indicating that the key is for a different algorithm than the one it is being used with.
    /// An AKP key names its algorithm in `alg` and can only be used with that one.
    /// A key used with HPKE that names an algorithm in `alg` can only be used with that one.
    /// - Parameters:
    ///   - expected: The algorithm being used.
    ///   - found: The algorithm the key names in `alg`, if any.
    case keyAlgorithmMismatch(expected: String, found: String?)

    /// Error indicating that the pre-shared key for HPKE cannot be used: the key and its identifier
    /// were not both given, the identifier is empty or the key is shorter than 32 bytes.
    case invalidPresharedKey

    /// Error indicating that a key returned a signature, shared secret or key of the wrong size.
    /// - Parameters:
    ///   - alg: The algorithm of the operation.
    ///   - expectedLength: The length in bytes the algorithm needs.
    ///   - found: The length in bytes the key returned.
    case invalidKeyOutput(alg: String, expectedLength: Int, found: Int)

    /// Error indicating that RSA key data, such as the export of a `SecKey` or a key given as `Data`, could not be read.
    /// The data is read as a swift-crypto RSA key from DER, which accepts keys of 1024 bits or more, and then
    /// with CryptoSwift's `RSA(rawRepresentation:)`.
    /// - Parameter errors: The error each of the two gave, in that order.
    case rsaKeyDataNotReadable(errors: [Error])
#if canImport(CommonCrypto)
    case commonCryptoError(status: CCStatus)
#endif
}
