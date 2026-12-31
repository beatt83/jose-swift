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

import CryptoKeys
import Foundation
import JSONWebKey
import P256K
import libsecp256k1

/// `ES256KVerifier` provides methods to verify signatures using the ES256K algorithm.
public struct ES256KVerifier: Verifier {
    
#if swift(>=6.0)
    /// Indicates whether to retry verification with the R and S bytes reversed when the signature is not valid as is.
    ///
    /// Raw big-endian R || S signatures and regular DER signatures verify without this flag. Enable it to
    /// verify signatures whose R and S bytes are reversed: the Bouncy Castle / Nimbus DER signatures this
    /// flag was created for, and raw signatures produced with `ES256KSigner.invertedBytesR_S`, which was
    /// the default raw output of earlier versions of this library.
    nonisolated(unsafe) public static var bouncyCastleFailSafe = false
#else
    /// Indicates whether to retry verification with the R and S bytes reversed when the signature is not valid as is.
    ///
    /// Raw big-endian R || S signatures and regular DER signatures verify without this flag. Enable it to
    /// verify signatures whose R and S bytes are reversed: the Bouncy Castle / Nimbus DER signatures this
    /// flag was created for, and raw signatures produced with `ES256KSigner.invertedBytesR_S`, which was
    /// the default raw output of earlier versions of this library.
    public static var bouncyCastleFailSafe = false
#endif
    /// The algorithm used for verification.
    public var algorithm: String { SigningAlgorithm.ES256K.rawValue }
    
    /// Verifies the given data and signature using the provided public key.
    /// - Parameters:
    ///   - data: The data that was signed.
    ///   - signature: The signature to be verified.
    ///   - key: The `JWK` containing the public key to use for verification.
    /// - Throws: An error if the public key is not valid or if the verification process fails.
    /// - Returns: A boolean value indicating whether the signature is valid.
    public func verify(data: Data, signature: Data, key: (any KeyRepresentable)?) throws -> Bool {
        if let verificationKey = key?.roleKey as? any VerificationKey {
            return try verificationKey.verifyIfSupported(signature, for: data, using: .ecdsaSHA256, curve: .secp256k1)
        }
        return try verify(data: data, signature: signature, jwk: key?.jwk)
    }

    private func verify(data: Data, signature: Data, jwk key: JWK?) throws -> Bool {
        guard let x = key?.x, let y = key?.y else { throw CryptoError.notValidPublicKey }
        let publicKey = try P256K.Signing.PublicKey(dataRepresentation: [0x04] + x + y, format: .uncompressed)
        let hash = SHA256.hash(data: data)
        let objSignature = try getSignature(signature).normalize
        guard publicKey.isValidSignature(objSignature, for: hash) else {
            guard ES256KVerifier.bouncyCastleFailSafe else {
                return false
            }
            let bcSignature = try transcodeBCSignatureToBitcoin(signature: signature)
            return publicKey.isValidSignature(bcSignature, for: hash)
        }
        return true
    }
    
    // This function helps transcode the signature from bouncy castle to bitcoin
    private func transcodeBCSignatureToBitcoin(signature: Data) throws -> P256K.Signing.ECDSASignature {
        let signature = try getSignature(signature)
        let signatureInvertedRS = invertR_S(signatureData: signature.compactRepresentation)
        return try .init(compactRepresentation: signatureInvertedRS).normalize
    }
}

private func getSignature(_ data: Data) throws -> P256K.Signing.ECDSASignature {
    // Only the compact (big-endian R || S) and DER encodings are used. The meaning of
    // `dataRepresentation` is not the same across secp256k1.swift versions.
    // The length is checked here because not every secp256k1.swift version checks it.
    if data.count == 64, let signature = try? P256K.Signing.ECDSASignature(compactRepresentation: data) {
        return signature
    } else if let signature = try? P256K.Signing.ECDSASignature(derRepresentation: data) {
        return signature
    } else {
        throw CryptoError.invalidSignature
    }
}

private extension P256K.Signing.ECDSASignature {
    /// Convert a signature into a normal signature.
    var normalize: P256K.Signing.ECDSASignature {
        get throws {
            let context = P256K.Context.rawRepresentation
            var signature = secp256k1_ecdsa_signature()
            var resultSignature = secp256k1_ecdsa_signature()

            // Go through the compact (big-endian R || S) encoding to fill the internal
            // libsecp256k1 structure, never copy raw bytes into it.
            guard secp256k1_ecdsa_signature_parse_compact(
                context,
                &signature,
                Array(compactRepresentation)
            ) != 0 else {
                throw CryptoError.invalidSignature
            }

            guard secp256k1_ecdsa_signature_normalize(
                context,
                &resultSignature,
                &signature
            ) != 0 else {
                return self
            }

            var normalizedData = [UInt8](repeating: 0, count: 64)
            guard secp256k1_ecdsa_signature_serialize_compact(
                context,
                &normalizedData,
                &resultSignature
            ) != 0 else {
                throw CryptoError.invalidSignature
            }
            return try P256K.Signing.ECDSASignature(compactRepresentation: normalizedData)
        }
    }
}
