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

/// A protocol for validating a specific claim within a JWT.
/// Conforming types implement logic to verify that a claim in the provided JWT string meets expected criteria.
public protocol ClaimValidator {
    /// Indicates whether the claim is required.
    var required: Bool { get }
    
    /// Validates the claim in the provided JWT string.
    ///
    /// - Parameter jwtString: The JWT string containing the claim to be validated.
    /// - Throws: An error if the claim is missing (when required) or does not meet the validation criteria.
    func isValid(_ jwtString: String) async throws

    /// Validates the claim in a JWT whose payload has already been verified or decrypted.
    ///
    /// `JWT.verify` calls this method with the verified JWT. For an encrypted JWT, `jwt.payload` holds the
    /// decrypted claims, while `jwt.jwtString` is still the encrypted compact string. Implement this method
    /// to read claims from `jwt.payload` so that encrypted JWTs are validated too.
    ///
    /// The default implementation calls `isValid(_ jwtString:)` with `jwt.jwtString`.
    ///
    /// - Parameter jwt: The verified JWT, with its signed or decrypted payload.
    /// - Throws: An error if the claim is missing (when required) or does not meet the validation criteria.
    func isValid(_ jwt: JWT) async throws
}

public extension ClaimValidator {
    /// Validates the claim by calling `isValid(_ jwtString:)` with `jwt.jwtString`.
    ///
    /// For an encrypted JWT the compact string does not expose the claims, so validators that read claims
    /// should implement this method and use `jwt.payload` instead.
    ///
    /// - Parameter jwt: The verified JWT, with its signed or decrypted payload.
    func isValid(_ jwt: JWT) async throws {
        try await isValid(jwt.jwtString)
    }
}
